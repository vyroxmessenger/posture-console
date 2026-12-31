from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from .audit import log as audit
from .branding import PRODUCT_NAME, PRODUCT_TAGLINE, PRODUCT_VERSION
from .config import settings
from .db import get_db
from .models import Alert, AwsAccount, Finding, Report, Scan, User
from .report import build_report
from .scanners import CHECKS, CHECKS_BY_ID, run_scan
from .security import (
    can,
    client_ip,
    create_token,
    current_user,
    encrypt_secret,
    hash_password,
    require,
    verify_password,
)

router = APIRouter()
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


# ---------------------------------------------------------------- auth

class LoginIn(BaseModel):
    email: str
    password: str


@router.get("/meta")
def meta():
    return {
        "product_name": PRODUCT_NAME,
        "tagline": PRODUCT_TAGLINE,
        "version": PRODUCT_VERSION,
        "checks": CHECKS,
        "public_demo": settings.PUBLIC_DEMO,
    }


@router.post("/auth/demo-login")
def demo_login(request: Request, db: Session = Depends(get_db)):
    """Read-only sign-in to the public demo workspace. No credential is typed and
    no password ever reaches the browser; the account is a viewer, so it cannot
    scan, connect accounts or change anything."""
    if not settings.PUBLIC_DEMO:
        raise HTTPException(status_code=404, detail="The public demo is not enabled on this deployment")
    user = db.query(User).filter(User.email == settings.PUBLIC_DEMO_EMAIL).first()
    if not user:
        raise HTTPException(status_code=404, detail="Demo account is not seeded")
    audit(db, user.email, user.role, "auth.demo_login", target=user.email,
          detail="public demo visitor", ip=client_ip(request))
    return {
        "token": create_token(user),
        "user": {"id": user.id, "email": user.email, "name": user.name, "role": user.role},
    }


@router.post("/auth/login")
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)):
    user = db.query(User).filter(func.lower(User.email) == body.email.strip().lower()).first()
    ip = client_ip(request)
    if not user or not verify_password(body.password, user.password_hash):
        audit(db, body.email, "", "auth.login_failed", target=body.email, detail="bad credentials", ip=ip)
        raise HTTPException(status_code=401, detail="Wrong email or password")
    if not user.is_active:
        audit(db, user.email, user.role, "auth.login_blocked", target=user.email, detail="account disabled", ip=ip)
        raise HTTPException(status_code=403, detail="This account is disabled")
    audit(db, user.email, user.role, "auth.login", target=user.email, detail="signed in", ip=ip)
    return {
        "token": create_token(user),
        "user": {"id": user.id, "email": user.email, "name": user.name, "role": user.role},
    }


@router.get("/auth/me")
def me(user: User = Depends(current_user)):
    return {"id": user.id, "email": user.email, "name": user.name, "role": user.role}


# ---------------------------------------------------------------- users / RBAC

class UserIn(BaseModel):
    email: str
    name: str = ""
    password: str
    role: str = "viewer"


class UserPatch(BaseModel):
    role: Optional[str] = None
    is_active: Optional[bool] = None
    password: Optional[str] = None


@router.get("/users")
def list_users(user: User = Depends(require("users:read")), db: Session = Depends(get_db)):
    rows = db.query(User).order_by(User.created_at).all()
    return [
        {"id": u.id, "email": u.email, "name": u.name, "role": u.role, "is_active": u.is_active,
         "created_at": u.created_at.isoformat() if u.created_at else None}
        for u in rows
    ]


@router.post("/users")
def create_user(body: UserIn, request: Request, user: User = Depends(require("users:write")), db: Session = Depends(get_db)):
    if body.role not in ("admin", "analyst", "viewer"):
        raise HTTPException(status_code=400, detail="role must be admin, analyst or viewer")
    if db.query(User).filter(func.lower(User.email) == body.email.lower()).first():
        raise HTTPException(status_code=409, detail="A user with that email already exists")
    if len(body.password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters")
    new = User(email=body.email.strip(), name=body.name.strip(), role=body.role,
               password_hash=hash_password(body.password))
    db.add(new)
    db.commit()
    audit(db, user.email, user.role, "user.created", target=new.email, detail=f"role {new.role}", ip=client_ip(request))
    return {"id": new.id, "email": new.email, "role": new.role}


@router.patch("/users/{user_id}")
def patch_user(user_id: str, body: UserPatch, request: Request, user: User = Depends(require("users:write")), db: Session = Depends(get_db)):
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    changes = []
    if body.role:
        if body.role not in ("admin", "analyst", "viewer"):
            raise HTTPException(status_code=400, detail="role must be admin, analyst or viewer")
        target.role = body.role
        changes.append(f"role={body.role}")
    if body.is_active is not None:
        if target.id == user.id and not body.is_active:
            raise HTTPException(status_code=400, detail="You cannot disable your own account")
        target.is_active = body.is_active
        changes.append(f"active={body.is_active}")
    if body.password:
        if len(body.password) < 8:
            raise HTTPException(status_code=400, detail="Password must be at least 8 characters")
        target.password_hash = hash_password(body.password)
        changes.append("password reset")
    db.commit()
    audit(db, user.email, user.role, "user.updated", target=target.email, detail=", ".join(changes), ip=client_ip(request))
    return {"id": target.id, "email": target.email, "role": target.role, "is_active": target.is_active}


# ---------------------------------------------------------------- accounts

class AccountIn(BaseModel):
    name: str
    access_key_id: str
    secret_access_key: str
    region: str = "us-east-1"
    regions: Optional[list] = None
    verify: bool = True


@router.get("/accounts")
def list_accounts(user: User = Depends(require("findings:read")), db: Session = Depends(get_db)):
    rows = db.query(AwsAccount).order_by(AwsAccount.created_at).all()
    out = []
    for a in rows:
        out.append({
            "id": a.id,
            "name": a.name,
            "account_number": a.account_number,
            "region": a.region,
            "regions": a.regions or [a.region],
            "is_demo": a.is_demo,
            "status": a.status,
            "status_detail": a.status_detail,
            "last_scan_at": a.last_scan_at.isoformat() if a.last_scan_at else None,
            "created_at": a.created_at.isoformat() if a.created_at else None,
        })
    return out


@router.post("/accounts")
def connect_account(body: AccountIn, request: Request, user: User = Depends(require("accounts:manage")), db: Session = Depends(get_db)):
    """Store a read-only AWS credential. With verify=True the credential is used
    for a real sts:GetCallerIdentity call before it is saved."""
    if not body.access_key_id.strip() or not body.secret_access_key.strip():
        raise HTTPException(status_code=400, detail="Access key ID and secret are both required")

    account = AwsAccount(
        name=body.name.strip() or "AWS account",
        region=body.region or "us-east-1",
        regions=body.regions or [body.region or "us-east-1"],
        access_key_id=body.access_key_id.strip(),
        secret_encrypted=encrypt_secret(body.secret_access_key.strip()),
        created_by=user.email,
    )

    if body.verify:
        try:
            import boto3
            from botocore.config import Config as BotoConfig

            client = boto3.client(
                "sts",
                region_name=account.region,
                aws_access_key_id=account.access_key_id,
                aws_secret_access_key=body.secret_access_key.strip(),
                config=BotoConfig(connect_timeout=8, read_timeout=12, retries={"max_attempts": 1}),
            )
            ident = client.get_caller_identity()
            account.account_number = str(ident.get("Account", ""))
            account.status = "connected"
            account.status_detail = f"verified as {ident.get('Arn', '')}"
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(
                status_code=400,
                detail=f"AWS rejected the credential: {exc}. Nothing was saved.",
            )

    db.add(account)
    db.commit()
    audit(db, user.email, user.role, "account.connected", target=account.name,
          detail=f"account {account.account_number} region {account.region}", ip=client_ip(request))
    return {"id": account.id, "name": account.name, "account_number": account.account_number}


@router.delete("/accounts/{account_id}")
def delete_account(account_id: str, request: Request, user: User = Depends(require("accounts:manage")), db: Session = Depends(get_db)):
    account = db.query(AwsAccount).filter(AwsAccount.id == account_id).first()
    if not account:
        raise HTTPException(status_code=404, detail="Account not found")
    db.query(Finding).filter(Finding.account_id == account_id).delete()
    db.query(Alert).filter(Alert.account_id == account_id).delete()
    db.query(Scan).filter(Scan.account_id == account_id).delete()
    db.query(Report).filter(Report.account_id == account_id).delete()
    name = account.name
    db.delete(account)
    db.commit()
    audit(db, user.email, user.role, "account.disconnected", target=name, detail="credentials deleted", ip=client_ip(request))
    return {"deleted": True}


# ---------------------------------------------------------------- scans

@router.post("/accounts/{account_id}/scan")
def start_scan(account_id: str, request: Request, user: User = Depends(require("scans:run")), db: Session = Depends(get_db)):
    account = db.query(AwsAccount).filter(AwsAccount.id == account_id).first()
    if not account:
        raise HTTPException(status_code=404, detail="Account not found")
    scan = run_scan(db, account, triggered_by=user.email)
    audit(db, user.email, user.role, "scan.run", target=account.name,
          detail=f"scan {scan.id} status {scan.status} findings {scan.findings_count}", ip=client_ip(request))
    if scan.status == "failed":
        raise HTTPException(status_code=502, detail=scan.error or "Scan failed")
    return scan_detail(scan)


def scan_detail(scan: Scan):
    return {
        "id": scan.id,
        "account_id": scan.account_id,
        "status": scan.status,
        "started_at": scan.started_at.isoformat() if scan.started_at else None,
        "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
        "findings_count": scan.findings_count,
        "resources_scanned": scan.resources_scanned,
        "score": scan.score,
        "checks": scan.checks_run or [],
        "notes": scan.notes or [],
        "error": scan.error,
        "triggered_by": scan.triggered_by,
    }


@router.get("/scans")
def list_scans(account_id: Optional[str] = None, limit: int = 25, user: User = Depends(require("findings:read")), db: Session = Depends(get_db)):
    q = db.query(Scan)
    if account_id:
        q = q.filter(Scan.account_id == account_id)
    rows = q.order_by(Scan.started_at.desc()).limit(limit).all()
    return [scan_detail(s) for s in rows]


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str, user: User = Depends(require("findings:read")), db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan_detail(scan)


# ---------------------------------------------------------------- findings

def finding_out(f: Finding):
    return {
        "id": f.id,
        "scan_id": f.scan_id,
        "account_id": f.account_id,
        "check_id": f.check_id,
        "check_name": CHECKS_BY_ID.get(f.check_id, {}).get("name", f.check_id),
        "title": f.title,
        "severity": f.severity,
        "service": f.service,
        "resource_type": f.resource_type,
        "resource_id": f.resource_id,
        "region": f.region,
        "description": f.description,
        "remediation": f.remediation,
        "evidence": f.evidence or {},
        "status": f.status,
        "is_demo": f.is_demo,
        "first_seen": f.first_seen.isoformat() if f.first_seen else None,
        "last_seen": f.last_seen.isoformat() if f.last_seen else None,
    }


@router.get("/findings")
def list_findings(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    account_id: Optional[str] = None,
    check_id: Optional[str] = None,
    q: Optional[str] = None,
    limit: int = 200,
    user: User = Depends(require("findings:read")),
    db: Session = Depends(get_db),
):
    query = db.query(Finding)
    if severity:
        query = query.filter(Finding.severity.in_(severity.split(",")))
    if status:
        query = query.filter(Finding.status == status)
    if account_id:
        query = query.filter(Finding.account_id == account_id)
    if check_id:
        query = query.filter(Finding.check_id == check_id)
    if q:
        like = f"%{q}%"
        query = query.filter(or_(Finding.title.ilike(like), Finding.resource_id.ilike(like), Finding.description.ilike(like)))
    rows = query.order_by(Finding.last_seen.desc()).limit(min(limit, 500)).all()
    rows.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.title))
    return [finding_out(f) for f in rows]


class FindingPatch(BaseModel):
    status: str


@router.patch("/findings/{finding_id}")
def patch_finding(finding_id: str, body: FindingPatch, request: Request, user: User = Depends(require("findings:write")), db: Session = Depends(get_db)):
    if body.status not in ("open", "resolved", "suppressed"):
        raise HTTPException(status_code=400, detail="status must be open, resolved or suppressed")
    f = db.query(Finding).filter(Finding.id == finding_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found")
    before = f.status
    f.status = body.status
    db.commit()
    audit(db, user.email, user.role, "finding.status_changed", target=f.resource_id,
          detail=f"{f.check_id}: {before} -> {body.status}", ip=client_ip(request))
    return finding_out(f)


# ---------------------------------------------------------------- alerts

@router.get("/alerts")
def list_alerts(status: Optional[str] = None, limit: int = 50, user: User = Depends(require("findings:read")), db: Session = Depends(get_db)):
    q = db.query(Alert)
    if status:
        q = q.filter(Alert.status == status)
    rows = q.order_by(Alert.created_at.desc()).limit(limit).all()
    return [
        {
            "id": a.id,
            "finding_id": a.finding_id,
            "account_id": a.account_id,
            "severity": a.severity,
            "title": a.title,
            "detail": a.detail,
            "status": a.status,
            "created_at": a.created_at.isoformat() if a.created_at else None,
            "acknowledged_by": a.acknowledged_by,
            "acknowledged_at": a.acknowledged_at.isoformat() if a.acknowledged_at else None,
        }
        for a in rows
    ]


@router.post("/alerts/{alert_id}/ack")
def ack_alert(alert_id: str, request: Request, user: User = Depends(require("alerts:manage")), db: Session = Depends(get_db)):
    a = db.query(Alert).filter(Alert.id == alert_id).first()
    if not a:
        raise HTTPException(status_code=404, detail="Alert not found")
    a.status = "acknowledged"
    a.acknowledged_by = user.email
    a.acknowledged_at = datetime.utcnow()
    db.commit()
    audit(db, user.email, user.role, "alert.acknowledged", target=a.title, detail=a.id, ip=client_ip(request))
    return {"id": a.id, "status": a.status}


# ---------------------------------------------------------------- reports

class ReportIn(BaseModel):
    account_id: str
    title: Optional[str] = None


@router.get("/reports")
def list_reports(user: User = Depends(require("findings:read")), db: Session = Depends(get_db)):
    rows = db.query(Report).order_by(Report.created_at.desc()).limit(50).all()
    return [
        {
            "id": r.id,
            "account_id": r.account_id,
            "scan_id": r.scan_id,
            "title": r.title,
            "created_at": r.created_at.isoformat() if r.created_at else None,
            "created_by": r.created_by,
            "score": r.score,
            "summary": r.summary or {},
            "is_demo": r.is_demo,
        }
        for r in rows
    ]


@router.post("/reports")
def create_report(body: ReportIn, request: Request, user: User = Depends(require("reports:generate")), db: Session = Depends(get_db)):
    account = db.query(AwsAccount).filter(AwsAccount.id == body.account_id).first()
    if not account:
        raise HTTPException(status_code=404, detail="Account not found")
    scan = (
        db.query(Scan)
        .filter(Scan.account_id == account.id, Scan.status == "completed")
        .order_by(Scan.finished_at.desc())
        .first()
    )
    if not scan:
        raise HTTPException(status_code=400, detail="Run a scan on this account first: a report is built from a scan.")
    findings = [finding_out(f) for f in db.query(Finding).filter(Finding.scan_id == scan.id).all()]
    built = build_report(account, scan, findings, user.email)
    report = Report(
        account_id=account.id,
        scan_id=scan.id,
        title=body.title or f"Posture report - {account.name}",
        created_by=user.email,
        score=built["summary"]["score"],
        summary=built["summary"],
        is_demo=account.is_demo,
        file_path=built["path"],
    )
    db.add(report)
    db.commit()
    audit(db, user.email, user.role, "report.generated", target=report.title,
          detail=f"report {report.id} from scan {scan.id}", ip=client_ip(request))
    return {"id": report.id, "title": report.title, "score": report.score, "summary": report.summary}


@router.get("/reports/{report_id}/download")
def download_report(report_id: str, user: User = Depends(require("findings:read")), db: Session = Depends(get_db)):
    r = db.query(Report).filter(Report.id == report_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="Report not found")
    import os

    if not os.path.exists(r.file_path):
        raise HTTPException(status_code=410, detail="The report file is no longer on disk. Generate it again.")
    return FileResponse(r.file_path, media_type="text/html",
                        filename=f"posture-report-{r.id}.html")


# ---------------------------------------------------------------- audit log

@router.get("/audit")
def list_audit(limit: int = 200, action: Optional[str] = None, user: User = Depends(require("audit:read")), db: Session = Depends(get_db)):
    from .models import AuditLog

    q = db.query(AuditLog)
    if action:
        q = q.filter(AuditLog.action.ilike(f"%{action}%"))
    rows = q.order_by(AuditLog.ts.desc()).limit(min(limit, 500)).all()
    return [
        {
            "id": a.id,
            "ts": a.ts.isoformat() if a.ts else None,
            "actor": a.actor,
            "actor_role": a.actor_role,
            "action": a.action,
            "target": a.target,
            "detail": a.detail,
            "ip": a.ip,
        }
        for a in rows
    ]


# ---------------------------------------------------------------- dashboard

@router.get("/dashboard")
def dashboard(account_id: Optional[str] = None, user: User = Depends(require("findings:read")), db: Session = Depends(get_db)):
    accounts = db.query(AwsAccount).order_by(AwsAccount.created_at).all()
    account_ids = [a.id for a in accounts]
    if account_id:
        account_ids = [account_id]

    findings = (
        db.query(Finding).filter(Finding.account_id.in_(account_ids)).all() if account_ids else []
    )
    open_findings = [f for f in findings if f.status == "open"]

    counts = {sev: len([f for f in open_findings if f.severity == sev]) for sev in ("critical", "high", "medium", "low")}
    by_check = {}
    for f in open_findings:
        by_check.setdefault(f.check_id, 0)
        by_check[f.check_id] += 1
    by_service = {}
    for f in open_findings:
        by_service.setdefault(f.service or "other", 0)
        by_service[f.service or "other"] += 1

    scans = (
        db.query(Scan).filter(Scan.account_id.in_(account_ids), Scan.status == "completed").order_by(Scan.finished_at.asc()).all()
        if account_ids else []
    )
    latest_by_account = {}
    for s in scans:
        latest_by_account[s.account_id] = s
    scores = [s.score for s in latest_by_account.values() if s.score is not None]
    score = round(sum(scores) / len(scores)) if scores else None

    history = [{"at": s.finished_at.isoformat(), "score": s.score, "account_id": s.account_id} for s in scans[-20:]]

    recent = sorted(open_findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.last_seen or datetime.min))[:8]
    alerts = (
        db.query(Alert).filter(Alert.account_id.in_(account_ids)).order_by(Alert.created_at.desc()).limit(8).all()
        if account_ids else []
    )

    return {
        "score": score,
        "counts": counts,
        "open_total": len(open_findings),
        "resolved_total": len([f for f in findings if f.status == "resolved"]),
        "suppressed_total": len([f for f in findings if f.status == "suppressed"]),
        "by_check": [
            {"check_id": k, "name": CHECKS_BY_ID.get(k, {}).get("name", k), "count": v}
            for k, v in sorted(by_check.items(), key=lambda kv: -kv[1])
        ],
        "by_service": [{"service": k, "count": v} for k, v in sorted(by_service.items(), key=lambda kv: -kv[1])],
        "recent_findings": [finding_out(f) for f in recent],
        "alerts": [
            {"id": a.id, "title": a.title, "severity": a.severity, "status": a.status,
             "created_at": a.created_at.isoformat() if a.created_at else None, "finding_id": a.finding_id}
            for a in alerts
        ],
        "accounts": [
            {"id": a.id, "name": a.name, "is_demo": a.is_demo, "last_scan_at": a.last_scan_at.isoformat() if a.last_scan_at else None,
             "account_number": a.account_number, "status": a.status}
            for a in accounts
        ],
        "score_history": history,
        "last_scan": scan_detail(max(scans, key=lambda s: s.finished_at)) if scans else None,
        "has_demo": any(a.is_demo for a in accounts),
        "has_real": any(not a.is_demo for a in accounts),
        "role": user.role,
    }
