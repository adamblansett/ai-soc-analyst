from fastapi import HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.llm import LLMRequest, LLMRouter
from app.correlation.models import Incident, SecurityAlert
from app.enrichment.schemas import MitreTechniqueOut
from app.enrichment.service import extract_mitre_mappings


class TimelineEventOut(BaseModel):
    step: int
    event_time: str
    source: str
    alert_id: str
    title: str
    severity: str
    entities: list[str]
    evidence_snippet: str


class IncidentTimelineOut(BaseModel):
    incident_id: str
    title: str
    severity: str
    executive_summary: str
    entity_pivots: list[str]
    mitre_techniques: list[MitreTechniqueOut]
    events: list[TimelineEventOut]


async def build_incident_timeline(
    db: AsyncSession, incident_id: str, llm_router: LLMRouter
) -> IncidentTimelineOut:
    """Reconstruct a chronological, evidence-cited incident timeline."""
    incident = await db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )

    alerts = list(
        (
            await db.execute(
                select(SecurityAlert)
                .where(SecurityAlert.incident_id == incident_id)
                .order_by(SecurityAlert.event_time.asc())
            )
        )
        .scalars()
        .all()
    )

    events: list[TimelineEventOut] = []
    pivots: list[str] = []
    corpus_parts: list[str] = []

    for idx, alert in enumerate(alerts, start=1):
        entities = [
            val
            for val in (
                f"host:{alert.host}" if alert.host else "",
                f"user:{alert.username}" if alert.username else "",
                f"ip:{alert.src_ip}" if alert.src_ip else "",
            )
            if val
        ]
        for ent in entities:
            if ent not in pivots:
                pivots.append(ent)

        snippet = (alert.raw_log or alert.title)[:240]
        corpus_parts.append(f"{alert.title} {alert.raw_log}")
        events.append(
            TimelineEventOut(
                step=idx,
                event_time=alert.event_time,
                source=alert.source,
                alert_id=alert.id,
                title=alert.title,
                severity=alert.severity,
                entities=entities,
                evidence_snippet=snippet,
            )
        )

    mitre = extract_mitre_mappings("\n".join(corpus_parts))
    llm_resp = await llm_router.generate(
        LLMRequest(
            task="timeline_synthesis",
            system_prompt="Write a concise cited SOC timeline brief.",
            user_prompt=f"Incident {incident.title}: " + " -> ".join(e.title for e in events),
            context={"summary": "\n".join(corpus_parts)},
        )
    )

    return IncidentTimelineOut(
        incident_id=incident.id,
        title=incident.title,
        severity=incident.severity,
        executive_summary=llm_resp.content,
        entity_pivots=pivots,
        mitre_techniques=mitre,
        events=events,
    )
