import uuid
from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
)

from .db import Base


def new_id(prefix: str) -> str:
    return prefix + uuid.uuid4().hex[:14]


def now():
    return datetime.utcnow()


class User(Base):
    __tablename__ = "users"
    id = Column(String(40), primary_key=True, default=lambda: new_id("usr_"))
    email = Column(String(255), unique=True, nullable=False, index=True)
    name = Column(String(120), default="")
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), default="viewer", nullable=False)  # admin | analyst | viewer
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=now)


class AwsAccount(Base):
    __tablename__ = "aws_accounts"
    id = Column(String(40), primary_key=True, default=lambda: new_id("acct_"))
    name = Column(String(120), nullable=False)
    account_number = Column(String(20), default="")
    region = Column(String(30), default="us-east-1")
    regions = Column(JSON, default=list)
    access_key_id = Column(String(64), default="")
    secret_encrypted = Column(Text, default="")
    is_demo = Column(Boolean, default=False, nullable=False)
    status = Column(String(30), default="connected")
    status_detail = Column(Text, default="")
    created_at = Column(DateTime, default=now)
    created_by = Column(String(255), default="")
    last_scan_at = Column(DateTime, nullable=True)


class Scan(Base):
    __tablename__ = "scans"
    id = Column(String(40), primary_key=True, default=lambda: new_id("scan_"))
    account_id = Column(String(40), ForeignKey("aws_accounts.id"), index=True)
    started_at = Column(DateTime, default=now)
    finished_at = Column(DateTime, nullable=True)
    status = Column(String(20), default="running")  # running | completed | failed
    triggered_by = Column(String(255), default="")
    checks_run = Column(JSON, default=list)      # [{"id":..., "name":..., "status":"pass|fail|error", "findings":n}]
    findings_count = Column(Integer, default=0)
    resources_scanned = Column(Integer, default=0)
    score = Column(Integer, nullable=True)
    error = Column(Text, default="")
    notes = Column(JSON, default=list)           # checks that could not run, with the reason


class Finding(Base):
    __tablename__ = "findings"
    id = Column(String(40), primary_key=True, default=lambda: new_id("fnd_"))
    scan_id = Column(String(40), ForeignKey("scans.id"), index=True)
    account_id = Column(String(40), ForeignKey("aws_accounts.id"), index=True)
    check_id = Column(String(60), index=True)
    title = Column(String(255))
    severity = Column(String(20), index=True)  # critical | high | medium | low
    service = Column(String(30))
    resource_type = Column(String(60))
    resource_id = Column(String(400), index=True)
    region = Column(String(30), default="")
    description = Column(Text, default="")
    remediation = Column(Text, default="")
    evidence = Column(JSON, default=dict)
    status = Column(String(20), default="open", index=True)  # open | resolved | suppressed
    is_demo = Column(Boolean, default=False, nullable=False)
    first_seen = Column(DateTime, default=now)
    last_seen = Column(DateTime, default=now)


class Alert(Base):
    __tablename__ = "alerts"
    id = Column(String(40), primary_key=True, default=lambda: new_id("alr_"))
    finding_id = Column(String(40), ForeignKey("findings.id"), index=True)
    account_id = Column(String(40), index=True)
    severity = Column(String(20))
    title = Column(String(255))
    detail = Column(Text, default="")
    status = Column(String(20), default="open")  # open | acknowledged
    created_at = Column(DateTime, default=now)
    acknowledged_by = Column(String(255), default="")
    acknowledged_at = Column(DateTime, nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(String(40), primary_key=True, default=lambda: new_id("aud_"))
    ts = Column(DateTime, default=now, index=True)
    actor = Column(String(255), default="system")
    actor_role = Column(String(20), default="")
    action = Column(String(80), index=True)
    target = Column(String(255), default="")
    detail = Column(Text, default="")
    ip = Column(String(64), default="")


class Report(Base):
    __tablename__ = "reports"
    id = Column(String(40), primary_key=True, default=lambda: new_id("rpt_"))
    account_id = Column(String(40), index=True)
    scan_id = Column(String(40), default="")
    title = Column(String(255), default="")
    created_at = Column(DateTime, default=now)
    created_by = Column(String(255), default="")
    score = Column(Integer, nullable=True)
    summary = Column(JSON, default=dict)
    is_demo = Column(Boolean, default=False)
    file_path = Column(String(400), default="")
