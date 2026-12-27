"""FastAPI endpoints for inspecting Celery Beat schedules and RBAC-gated manual task dispatch."""

from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.database import get_app_settings, get_db
from app.workers.celery_app import WORKER_SCHEDULES
from app.workers.tasks import (
    check_stale_incidents_sla_task,
    evaluate_sigma_alerts_task,
    run_audit_chain_integrity_check,
    run_sigma_alert_evaluation_sweep,
    run_stale_incident_sla_check,
    run_stix_taxii_sync_sweep,
    sync_stix_taxii_feed_task,
    verify_audit_chain_task,
)

router = APIRouter(prefix="/workers", tags=["workers"])

ALLOWED_WORKER_ROLES = frozenset({"admin", "soc_admin", "soc_lead"})


class WorkerScheduleOut(BaseModel):
    task_key: str
    beat_name: str
    task_name: str
    interval_seconds: int
    schedule_display: str
    description: str


class WorkerSchedulesResponse(BaseModel):
    always_eager: bool
    count: int
    schedules: list[WorkerScheduleOut]


class WorkerRunResponse(BaseModel):
    task_key: str
    task_name: str
    execution_mode: str
    status: str
    triggered_by: str
    role: str
    task_id: str | None = None
    result: dict[str, Any] | None = None


def require_worker_rbac(
    x_soc_role: str | None = Header(default=None, alias="X-SOC-Role"),
    x_soc_actor: str | None = Header(default=None, alias="X-SOC-Actor"),
) -> tuple[str, str]:
    """Enforce RBAC for manual worker task execution via X-SOC-Role header."""
    role = (x_soc_role or "").strip().lower()
    if role not in ALLOWED_WORKER_ROLES:
        allowed = ", ".join(sorted(ALLOWED_WORKER_ROLES))
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"RBAC denied: X-SOC-Role must be one of [{allowed}].",
        )
    actor = (x_soc_actor or "").strip() or f"{role}-operator"
    return role, actor


@router.get("/schedules", response_model=WorkerSchedulesResponse)
async def list_worker_schedules(request: Request) -> WorkerSchedulesResponse:
    """List all configured Celery Beat periodic SOC tasks and schedules."""
    settings: Settings = get_app_settings(request)
    items = [
        WorkerScheduleOut(
            task_key=spec.task_key,
            beat_name=spec.beat_name,
            task_name=spec.task_name,
            interval_seconds=spec.interval_seconds,
            schedule_display=spec.schedule_display,
            description=spec.description,
        )
        for spec in WORKER_SCHEDULES.values()
    ]
    return WorkerSchedulesResponse(
        always_eager=settings.celery_task_always_eager,
        count=len(items),
        schedules=items,
    )


@router.post("/tasks/{task_key}/run", response_model=WorkerRunResponse)
async def run_worker_task(
    task_key: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
    principal: tuple[str, str] = Depends(require_worker_rbac),
) -> WorkerRunResponse:
    """Manually trigger one of the 4 scheduled SOC worker tasks (RBAC protected)."""
    spec = WORKER_SCHEDULES.get(task_key)
    if spec is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Unknown worker task_key '{task_key}'.",
        )

    role, actor = principal
    settings: Settings = get_app_settings(request)

    if settings.celery_task_always_eager:
        result: dict[str, Any]
        if task_key == "stix_taxii_sync":
            result = await run_stix_taxii_sync_sweep(db, actor=actor)
        elif task_key == "sigma_alert_sweep":
            result = await run_sigma_alert_evaluation_sweep(db, actor=actor)
        elif task_key == "sla_escalation_check":
            result = await run_stale_incident_sla_check(
                db,
                p1_max_age_minutes=settings.sla_p1_max_age_minutes,
                p2_max_age_minutes=settings.sla_p2_max_age_minutes,
                actor=actor,
            )
        else:
            result = await run_audit_chain_integrity_check(db, actor=actor)

        return WorkerRunResponse(
            task_key=spec.task_key,
            task_name=spec.task_name,
            execution_mode="eager_inline",
            status="completed",
            triggered_by=actor,
            role=role,
            result=result,
        )

    celery_map = {
        "stix_taxii_sync": sync_stix_taxii_feed_task,
        "sigma_alert_sweep": evaluate_sigma_alerts_task,
        "sla_escalation_check": check_stale_incidents_sla_task,
        "audit_chain_verify": verify_audit_chain_task,
    }
    async_result = celery_map[task_key].delay(actor=actor, database_url=settings.database_url)
    return WorkerRunResponse(
        task_key=spec.task_key,
        task_name=spec.task_name,
        execution_mode="celery_async",
        status="queued",
        triggered_by=actor,
        role=role,
        task_id=str(async_result.id),
    )
