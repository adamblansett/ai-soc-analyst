import uuid
from datetime import UTC, datetime

from sqlalchemy import DateTime, Float, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


def _utc_now() -> datetime:
    return datetime.now(UTC)


class IOCIndicator(Base):
    """Extracted and enriched Indicator of Compromise linked to an incident or raw log."""

    __tablename__ = "ioc_indicators"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    incident_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    ioc_type: Mapped[str] = mapped_column(String(24), index=True)
    value: Mapped[str] = mapped_column(String(240), index=True)
    reputation: Mapped[str] = mapped_column(String(24), default="unknown", index=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    intel_source: Mapped[str] = mapped_column(String(64), default="local-ti-cache")
    mitre_tactic: Mapped[str] = mapped_column(String(64), default="Discovery")
    mitre_technique: Mapped[str] = mapped_column(String(64), default="T1082")
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)
