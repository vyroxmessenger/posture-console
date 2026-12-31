import os

from sqlalchemy.orm import Session

from .audit import log as audit
from .config import settings
from .models import AwsAccount, User
from .scanners import run_scan
from .security import hash_password

DEMO_ACCOUNT_NAME = "Demo workspace (sample data)"


def seed(db: Session):
    if db.query(User).count() == 0:
        db.add(
            User(email=settings.ADMIN_EMAIL, name="Admin", role="admin",
                 password_hash=hash_password(settings.ADMIN_PASSWORD))
        )
        audit(db, "system", "", "system.seed", target="users", detail="initial admin created")
    if settings.DEMO_USERS and settings.DEMO_PASSWORD:
        for email, name, role in (
            ("analyst@example.com", "Security analyst", "analyst"),
            ("viewer@example.com", "Read-only viewer", "viewer"),
        ):
            if not db.query(User).filter(User.email == email).first():
                db.add(User(email=email, name=name, role=role,
                            password_hash=hash_password(settings.DEMO_PASSWORD)))
    if settings.PUBLIC_DEMO:
        if not db.query(User).filter(User.email == settings.PUBLIC_DEMO_EMAIL).first():
            # a public demo visitor: read-only, and only ever sees the sample workspace
            db.add(User(email=settings.PUBLIC_DEMO_EMAIL, name="Demo visitor", role="viewer",
                        password_hash=hash_password(os.urandom(24).hex())))
    db.commit()

    if settings.SEED_DEMO:
        existing = db.query(AwsAccount).filter(AwsAccount.is_demo.is_(True)).first()
        if not existing:
            account = AwsAccount(
                name=DEMO_ACCOUNT_NAME,
                account_number="123456789012",
                region="us-east-1",
                regions=["us-east-1"],
                is_demo=True,
                status="demo",
                status_detail="Sample workspace. Findings are generated from built-in sample data.",
                created_by="system",
            )
            db.add(account)
            db.commit()
            scan = run_scan(db, account, triggered_by="system")
            audit(db, "system", "", "system.demo_seeded", target=account.name,
                  detail=f"sample scan {scan.id} with {scan.findings_count} findings")
