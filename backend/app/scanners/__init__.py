"""Check registry and scan runner."""
from datetime import datetime

from sqlalchemy.orm import Session

from ..models import Alert, Finding, Scan

CHECKS = [
    {
        "id": "s3_public",
        "name": "S3 buckets that allow public access",
        "service": "S3",
        "severity": "critical",
        "why": "Anyone on the internet can read the objects in the bucket.",
    },
    {
        "id": "sg_open",
        "name": "Security groups open to 0.0.0.0/0",
        "service": "EC2",
        "severity": "high",
        "why": "Ingress from every address on the internet exposes the attached resources.",
    },
    {
        "id": "iam_user_mfa",
        "name": "IAM console users without MFA",
        "service": "IAM",
        "severity": "high",
        "why": "A stolen password alone is enough to sign in to the console.",
    },
    {
        "id": "iam_wildcard",
        "name": "Policies granting wildcard action on all resources",
        "service": "IAM",
        "severity": "high",
        "why": "A single compromised principal gets full control of the account.",
    },
    {
        "id": "root_access_keys",
        "name": "Root account access keys exist",
        "service": "IAM",
        "severity": "critical",
        "why": "Root keys cannot be scoped down and are the most valuable credential in the account.",
    },
    {
        "id": "ebs_unencrypted",
        "name": "Unencrypted EBS volumes",
        "service": "EC2",
        "severity": "medium",
        "why": "Snapshots and volumes are readable at rest if the underlying storage is exposed.",
    },
    {
        "id": "cloudtrail_off",
        "name": "CloudTrail is not logging",
        "service": "CloudTrail",
        "severity": "high",
        "why": "Without a multi-region trail there is no audit record of API activity.",
    },
    {
        "id": "guardduty_off",
        "name": "GuardDuty threat detection not enabled",
        "service": "GuardDuty",
        "severity": "high",
        "why": "Without threat detection, hostile API activity is never surfaced.",
    },
    {
        "id": "iam_password_policy",
        "name": "Account password policy is weak or missing",
        "service": "IAM",
        "severity": "medium",
        "why": "Short, simple passwords are the easiest route into the console.",
    },
    {
        "id": "s3_default_encryption",
        "name": "S3 buckets without default encryption",
        "service": "S3",
        "severity": "low",
        "why": "New objects land unencrypted unless the bucket encrypts by default.",
    },
    {
        "id": "ebs_default_encryption",
        "name": "EBS encryption by default is off",
        "service": "EC2",
        "severity": "medium",
        "why": "Every new volume in the region is created unencrypted.",
    },
    {
        "id": "rds_public",
        "name": "RDS instances publicly accessible",
        "service": "RDS",
        "severity": "critical",
        "why": "The database gets a public endpoint reachable from the internet.",
    },
]

CHECKS_BY_ID = {c["id"]: c for c in CHECKS}
SEVERITY_WEIGHT = {"critical": 10, "high": 6, "medium": 3, "low": 1}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _current_findings(db: Session, account_id: str) -> dict:
    """Current finding per (check, resource) for the account, whatever its status."""
    rows = (
        db.query(Finding)
        .filter(Finding.account_id == account_id)
        .order_by(Finding.last_seen.desc())
        .all()
    )
    out = {}
    for f in rows:
        out.setdefault((f.check_id, f.resource_id), f)
    return out


def run_scan(db: Session, account, triggered_by: str = "") -> Scan:
    """Run every check against the account and persist the results."""
    from . import aws as aws_scanner
    from . import demo as demo_scanner

    scan = Scan(account_id=account.id, status="running", triggered_by=triggered_by)
    db.add(scan)
    db.commit()

    existing = _current_findings(db, account.id)

    try:
        if account.is_demo:
            result = demo_scanner.scan(account)
        else:
            result = aws_scanner.scan(account)
    except Exception as exc:  # noqa: BLE001 - a failed scan must be recorded, not raised
        scan.status = "failed"
        scan.finished_at = datetime.utcnow()
        scan.error = f"{type(exc).__name__}: {exc}"
        db.commit()
        return scan

    findings = result["findings"]
    checks_run = result["checks"]
    notes = result.get("notes", [])

    seen = set()
    new_alerts = []
    for item in findings:
        key = (item["check_id"], item["resource_id"])
        seen.add(key)
        prior = existing.get(key)
        if prior:
            # one row per issue: refresh it instead of adding a duplicate
            reopened = prior.status == "resolved"
            prior.scan_id = scan.id
            prior.title = item["title"]
            prior.severity = item["severity"]
            prior.service = item.get("service") or CHECKS_BY_ID[item["check_id"]]["service"]
            prior.resource_type = item.get("resource_type", "")
            prior.region = item.get("region", "")
            prior.description = item.get("description", "")
            prior.remediation = item.get("remediation", "")
            prior.evidence = item.get("evidence", {})
            prior.last_seen = datetime.utcnow()
            if reopened:
                prior.status = "open"
                if prior.severity in ("critical", "high"):
                    new_alerts.append(prior)
            continue

        finding = Finding(
            scan_id=scan.id,
            account_id=account.id,
            check_id=item["check_id"],
            title=item["title"],
            severity=item["severity"],
            service=item.get("service") or CHECKS_BY_ID[item["check_id"]]["service"],
            resource_type=item.get("resource_type", ""),
            resource_id=item["resource_id"],
            region=item.get("region", ""),
            description=item.get("description", ""),
            remediation=item.get("remediation", ""),
            evidence=item.get("evidence", {}),
            status="open",
            is_demo=bool(account.is_demo),
            first_seen=datetime.utcnow(),
            last_seen=datetime.utcnow(),
        )
        db.add(finding)
        db.flush()
        if finding.severity in ("critical", "high"):
            new_alerts.append(finding)

    # issues the new scan did not find are closed out
    for key, prior in existing.items():
        if key not in seen and prior.status == "open":
            prior.status = "resolved"
            prior.last_seen = datetime.utcnow()

    for finding in new_alerts:
        db.add(
            Alert(
                finding_id=finding.id,
                account_id=account.id,
                severity=finding.severity,
                title=finding.title,
                detail=f"{finding.resource_id} in {finding.region or 'global'}",
            )
        )

    passed = len([c for c in checks_run if c["status"] == "pass"])
    evaluated = len([c for c in checks_run if c["status"] in ("pass", "fail")])
    score = round(100 * passed / evaluated) if evaluated else None

    scan.status = "completed"
    scan.finished_at = datetime.utcnow()
    scan.checks_run = checks_run
    scan.findings_count = len(findings)
    scan.resources_scanned = result.get("resources_scanned", 0)
    scan.score = score
    scan.notes = notes
    account.last_scan_at = scan.finished_at
    account.status = "connected"
    db.commit()
    return scan
