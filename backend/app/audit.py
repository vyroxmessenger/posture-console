from sqlalchemy.orm import Session

from .models import AuditLog


def log(db: Session, actor: str, role: str, action: str, target: str = "", detail: str = "", ip: str = ""):
    entry = AuditLog(
        actor=actor or "system",
        actor_role=role or "",
        action=action,
        target=target,
        detail=detail,
        ip=ip,
    )
    db.add(entry)
    db.commit()
    return entry
