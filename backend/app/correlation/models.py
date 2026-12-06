import uuid
from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


def _utc_now() -> datetime:
    return datetime.now(UTC)


class SuppressionRule(Base):
    """Deterministic false-positive suppression rule for known benign telemetry."""

    __tablename__ = "suppression_rules"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    source_pattern: Mapped[str] = mapped_column(String(80), default="")
    src_ip: Mapped[str] = mapped_column(String(64), default="")
    keyword: Mapped[str] = mapped_column(String(120), default="")
    reason: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)


class Incident(Base):
    """Correlated multi-alert security incident clustered by shared entities."""

    __tablename__ = "incidents"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    title: Mapped[str] = mapped_column(String(200))
    severity: Mapped[str] = mapped_column(String(24), default="medium", index=True)
    status: Mapped[str] = mapped_column(String(24), default="open", index=True)
    primary_host: Mapped[str] = mapped_column(String(120), default="")
    primary_user: Mapped[str] = mapped_column(String(120), default="")
    primary_ip: Mapped[str] = mapped_column(String(64), default="")
    alert_count: Mapped[int] = mapped_column(Integer, default=0)
    triage_summary: Mapped[str] = mapped_column(Text, default="")
    confidence: Mapped[float] = mapped_column(Float, default=0.8)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)


class SecurityAlert(Base):
    """Normalized SIEM/EDR/CloudTrail/IdP alert telemetry."""

    __tablename__ = "security_alerts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    source: Mapped[str] = mapped_column(String(64), index=True)
    event_time: Mapped[str] = mapped_column(String(32), index=True)
    title: Mapped[str] = mapped_column(String(200))
    severity: Mapped[str] = mapped_column(String(24), default="medium", index=True)
    host: Mapped[str] = mapped_column(String(120), default="", index=True)
    username: Mapped[str] = mapped_column(String(120), default="", index=True)
    src_ip: Mapped[str] = mapped_column(String(64), default="", index=True)
    raw_log: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(24), default="new", index=True)
    suppressed_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    incident_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)
