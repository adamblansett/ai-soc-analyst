from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit_event
from app.core.config import Settings
from app.core.database import get_app_settings, get_db
from app.core.llm import LLMRouter
from app.core.telemetry import record_sigma_matches
from app.correlation.models import Incident, SecurityAlert, SuppressionRule
from app.correlation.schemas import (
    AlertCreate,
    AlertOut,
    CorrelationRunResult,
    IncidentOut,
    SigmaEvalRequest,
    SigmaEvalResponse,
    SuppressionRuleCreate,
    SuppressionRuleOut,
)
from app.correlation.service import ingest_alert, run_correlation
from app.correlation.sigma import BUILTIN_SIGMA_RULES, SigmaRuleSpec, evaluate_sigma_rules

router = APIRouter(tags=["correlation"])


@router.get("/alerts", response_model=list[AlertOut])
async def list_alerts(
    status_filter: str | None = None, db: AsyncSession = Depends(get_db)
) -> list[AlertOut]:
    """List ingested security alerts ordered newest first."""
    stmt = select(SecurityAlert).order_by(SecurityAlert.event_time.desc())
    if status_filter:
        stmt = stmt.where(SecurityAlert.status == status_filter)
    rows = list((await db.execute(stmt)).scalars().all())
    return [AlertOut.model_validate(r) for r in rows]


@router.post("/alerts/ingest", response_model=AlertOut, status_code=status.HTTP_201_CREATED)
async def create_alert(payload: AlertCreate, db: AsyncSession = Depends(get_db)) -> AlertOut:
    """Ingest and normalize a SIEM/EDR/cloud security alert."""
    alert = await ingest_alert(db, payload)
    return AlertOut.model_validate(alert)


@router.get("/alerts/sigma-rules", response_model=list[SigmaRuleSpec])
async def list_sigma_rules() -> list[SigmaRuleSpec]:
    """List built-in deterministic Sigma detection rules."""
    return list(BUILTIN_SIGMA_RULES)


@router.post("/alerts/evaluate-sigma", response_model=SigmaEvalResponse)
async def evaluate_sigma(payload: SigmaEvalRequest) -> SigmaEvalResponse:
    """Evaluate raw telemetry text against built-in and custom Sigma rules."""
    matches = evaluate_sigma_rules(
        payload.event_text,
        metadata={
            "source": payload.source,
            "host": payload.host,
            "username": payload.username,
            "src_ip": payload.src_ip,
        },
        custom_rules=payload.custom_rules,
    )
    if matches:
        record_sigma_matches(matches)
    return SigmaEvalResponse(matched_count=len(matches), matches=matches)


@router.get("/correlation/suppression-rules", response_model=list[SuppressionRuleOut])
async def list_suppression_rules(db: AsyncSession = Depends(get_db)) -> list[SuppressionRuleOut]:
    """List deterministic false-positive suppression rules."""
    rows = list(
        (await db.execute(select(SuppressionRule).order_by(SuppressionRule.name.asc())))
        .scalars()
        .all()
    )
    return [SuppressionRuleOut.model_validate(r) for r in rows]


@router.post(
    "/correlation/suppression-rules",
    response_model=SuppressionRuleOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_suppression_rule(
    payload: SuppressionRuleCreate, db: AsyncSession = Depends(get_db)
) -> SuppressionRuleOut:
    """Create a false-positive suppression rule."""
    existing = (
        await db.execute(
            select(SuppressionRule).where(SuppressionRule.name == payload.name.strip())
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Suppression rule '{payload.name}' already exists.",
        )
    rule = SuppressionRule(
        name=payload.name.strip(),
        source_pattern=payload.source_pattern.strip(),
        src_ip=payload.src_ip.strip(),
        keyword=payload.keyword.strip(),
        reason=payload.reason.strip(),
    )
    db.add(rule)
    await db.flush()
    await record_audit_event(
        db,
        actor="soc-analyst",
        action="suppression_rule_created",
        entity_type="suppression_rule",
        entity_id=rule.id,
        summary=f"Created false-positive suppression rule '{rule.name}'.",
    )
    await db.commit()
    await db.refresh(rule)
    return SuppressionRuleOut.model_validate(rule)


@router.post("/correlation/run", response_model=CorrelationRunResult)
async def correlate(request: Request, db: AsyncSession = Depends(get_db)) -> CorrelationRunResult:
    """Run false-positive suppression and entity-graph clustering across new alerts."""
    settings: Settings = get_app_settings(request)
    llm_router: LLMRouter = request.app.state.llm_router
    suppressed, correlated, created_count, incidents = await run_correlation(
        db,
        llm_router=llm_router,
        window_minutes=settings.correlation_window_minutes,
    )
    return CorrelationRunResult(
        suppressed_count=suppressed,
        correlated_alerts=correlated,
        incidents_created=created_count,
        incidents=[IncidentOut.model_validate(i) for i in incidents],
    )


@router.get("/incidents", response_model=list[IncidentOut])
async def list_incidents(db: AsyncSession = Depends(get_db)) -> list[IncidentOut]:
    """List correlated security incidents."""
    rows = list(
        (await db.execute(select(Incident).order_by(Incident.created_at.desc()))).scalars().all()
    )
    return [IncidentOut.model_validate(r) for r in rows]
