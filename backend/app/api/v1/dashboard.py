from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.correlation.models import Incident, SecurityAlert
from app.enrichment.models import IOCIndicator
from app.playbooks.models import ContainmentPlaybook

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


class DashboardSummary(BaseModel):
    total_alerts: int
    new_alerts: int
    suppressed_alerts: int
    open_incidents: int
    malicious_iocs: int
    pending_playbooks: int
    executed_playbooks: int


@router.get("/summary", response_model=DashboardSummary)
async def get_dashboard_summary(db: AsyncSession = Depends(get_db)) -> DashboardSummary:
    """Return high-level SOC operations metrics."""
    alerts = list((await db.execute(select(SecurityAlert))).scalars().all())
    open_incidents = (
        await db.execute(
            select(func.count()).select_from(Incident).where(Incident.status == "open")
        )
    ).scalar_one()
    malicious_iocs = (
        await db.execute(
            select(func.count())
            .select_from(IOCIndicator)
            .where(IOCIndicator.reputation == "malicious")
        )
    ).scalar_one()
    playbooks = list((await db.execute(select(ContainmentPlaybook))).scalars().all())

    return DashboardSummary(
        total_alerts=len(alerts),
        new_alerts=sum(1 for a in alerts if a.status == "new"),
        suppressed_alerts=sum(1 for a in alerts if a.status == "suppressed"),
        open_incidents=open_incidents,
        malicious_iocs=malicious_iocs,
        pending_playbooks=sum(1 for p in playbooks if p.status == "pending"),
        executed_playbooks=sum(1 for p in playbooks if p.status == "executed"),
    )
