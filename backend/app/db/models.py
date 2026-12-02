"""
ORM models for LogSHIELD.

Tables: users, logs, alerts, threat_intelligence, predictions, reports,
settings, audit_logs, saved_searches, bookmarks.
"""
import enum
import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship

from app.db.database import Base


def gen_uuid() -> str:
    return str(uuid.uuid4())


class UserRole(str, enum.Enum):
    ADMIN = "administrator"
    ANALYST = "security_analyst"
    VIEWER = "viewer"


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class User(Base):
    __tablename__ = "users"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    email = Column(String(255), unique=True, nullable=False, index=True)
    username = Column(String(100), unique=True, nullable=False, index=True)
    hashed_password = Column(String(255), nullable=False)
    full_name = Column(String(255), nullable=True)
    role = Column(Enum(UserRole), nullable=False, default=UserRole.VIEWER)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    audit_logs = relationship("AuditLog", back_populates="user")
    saved_searches = relationship("SavedSearch", back_populates="user")
    bookmarks = relationship("Bookmark", back_populates="user")


class LogEntry(Base):
    """Normalized representation of any ingested log line, regardless of source."""

    __tablename__ = "logs"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    timestamp = Column(DateTime, nullable=False, index=True)
    hostname = Column(String(255), nullable=True, index=True)
    source_ip = Column(String(45), nullable=True, index=True)
    destination_ip = Column(String(45), nullable=True, index=True)
    username = Column(String(255), nullable=True, index=True)
    action = Column(String(255), nullable=True)
    protocol = Column(String(50), nullable=True)
    status = Column(String(50), nullable=True)
    severity = Column(Enum(Severity), default=Severity.INFO, index=True)
    event_type = Column(String(100), nullable=True, index=True)
    source_type = Column(String(50), nullable=True)  # syslog, apache, nginx, ssh, firewall, evtx, csv, json, manual
    raw_message = Column(Text, nullable=True)
    parsed_fields = Column(JSON, nullable=True)
    ingested_at = Column(DateTime, default=datetime.utcnow)

    alerts = relationship("Alert", back_populates="log_entry")


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    log_id = Column(UUID(as_uuid=False), ForeignKey("logs.id"), nullable=True)
    title = Column(String(255), nullable=False)
    attack_type = Column(String(100), nullable=False, index=True)
    severity = Column(Enum(Severity), nullable=False, index=True)
    confidence_score = Column(Float, default=0.0)   # 0-1 model confidence
    risk_score = Column(Integer, default=0)          # 0-100 composite risk
    reason = Column(Text, nullable=True)
    suggested_mitigation = Column(Text, nullable=True)
    mitre_technique = Column(String(50), nullable=True)
    source_ip = Column(String(45), nullable=True, index=True)
    status = Column(String(50), default="open")       # open, investigating, resolved, false_positive
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    resolved_at = Column(DateTime, nullable=True)

    log_entry = relationship("LogEntry", back_populates="alerts")


class ThreatIntelligence(Base):
    __tablename__ = "threat_intelligence"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    ip_address = Column(String(45), nullable=False, index=True)
    country = Column(String(100), nullable=True)
    isp = Column(String(255), nullable=True)
    asn = Column(String(255), nullable=True)
    reputation_score = Column(Integer, nullable=True)   # 0-100
    is_blacklisted = Column(Boolean, default=False)
    known_malware = Column(JSON, nullable=True)
    related_cves = Column(JSON, nullable=True)
    related_mitre_techniques = Column(JSON, nullable=True)
    source = Column(String(100), nullable=True)  # abuseipdb, otx, urlhaus, phishtank
    last_checked = Column(DateTime, default=datetime.utcnow)


class Prediction(Base):
    """ML model output for a given log entry, kept separately from alerts
    so raw model scores can be inspected/audited independently."""

    __tablename__ = "predictions"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    log_id = Column(UUID(as_uuid=False), ForeignKey("logs.id"), nullable=True)
    model_name = Column(String(100), nullable=False)  # isolation_forest, random_forest, xgboost
    is_anomaly = Column(Boolean, default=False)
    anomaly_score = Column(Float, nullable=True)
    predicted_class = Column(String(100), nullable=True)
    probability = Column(Float, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class Report(Base):
    __tablename__ = "reports"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    title = Column(String(255), nullable=False)
    report_type = Column(String(50), nullable=False)   # pdf, csv, excel, json
    period = Column(String(50), nullable=True)          # weekly, monthly, custom
    generated_by = Column(UUID(as_uuid=False), ForeignKey("users.id"), nullable=True)
    file_path = Column(String(500), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class Setting(Base):
    __tablename__ = "settings"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    key = Column(String(100), unique=True, nullable=False)
    value = Column(JSON, nullable=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    user_id = Column(UUID(as_uuid=False), ForeignKey("users.id"), nullable=True)
    action = Column(String(255), nullable=False)
    details = Column(JSON, nullable=True)
    ip_address = Column(String(45), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)

    user = relationship("User", back_populates="audit_logs")


class SavedSearch(Base):
    __tablename__ = "saved_searches"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    user_id = Column(UUID(as_uuid=False), ForeignKey("users.id"), nullable=False)
    name = Column(String(255), nullable=False)
    query = Column(JSON, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User", back_populates="saved_searches")


class Bookmark(Base):
    __tablename__ = "bookmarks"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    user_id = Column(UUID(as_uuid=False), ForeignKey("users.id"), nullable=False)
    log_id = Column(UUID(as_uuid=False), ForeignKey("logs.id"), nullable=False)
    note = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User", back_populates="bookmarks")


class BlockedIP(Base):
    """Tracks IPs LogSHIELD (or an analyst) has decided should be blocked.

    LogSHIELD does not control a firewall directly - this table is the
    source of truth an external system (a script, cron job, or the n8n
    workflow's example Cloudflare node) can poll or be notified about to
    actually apply the block on real infrastructure.
    """

    __tablename__ = "blocked_ips"

    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    ip_address = Column(String(45), nullable=False, unique=True, index=True)
    reason = Column(Text, nullable=True)
    alert_id = Column(UUID(as_uuid=False), ForeignKey("alerts.id"), nullable=True)
    blocked_by = Column(UUID(as_uuid=False), ForeignKey("users.id"), nullable=True)
    status = Column(String(20), default="pending")  # pending, applied, removed
    created_at = Column(DateTime, default=datetime.utcnow)
    applied_at = Column(DateTime, nullable=True)
