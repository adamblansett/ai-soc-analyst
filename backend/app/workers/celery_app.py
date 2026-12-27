"""Celery application and Celery Beat schedule configuration for SOC sweeps."""

from dataclasses import dataclass

from celery import Celery
from celery.schedules import crontab

from app.core.config import Settings, get_settings


@dataclass(frozen=True)
class WorkerScheduleSpec:
    """Declarative metadata for a scheduled SOC background task."""

    task_key: str
    beat_name: str
    task_name: str
    interval_seconds: int
    schedule_display: str
    description: str


WORKER_SCHEDULES: dict[str, WorkerScheduleSpec] = {
    "stix_taxii_sync": WorkerScheduleSpec(
        task_key="stix_taxii_sync",
        beat_name="soc-stix-taxii-feed-sync",
        task_name="app.workers.tasks.sync_stix_taxii_feed_task",
        interval_seconds=900,
        schedule_display="*/15 * * * *",
        description=(
            "Periodic STIX/TAXII 2.1 threat feed sync sweep into local TI cache & IOC store."
        ),
    ),
    "sigma_alert_sweep": WorkerScheduleSpec(
        task_key="sigma_alert_sweep",
        beat_name="soc-sigma-alert-sweep",
        task_name="app.workers.tasks.evaluate_sigma_alerts_task",
        interval_seconds=300,
        schedule_display="*/5 * * * *",
        description=(
            "Continuous Sigma rule (SIGMA-001..SIGMA-004) evaluation sweep over active alerts."
        ),
    ),
    "sla_escalation_check": WorkerScheduleSpec(
        task_key="sla_escalation_check",
        beat_name="soc-stale-incident-sla-check",
        task_name="app.workers.tasks.check_stale_incidents_sla_task",
        interval_seconds=300,
        schedule_display="*/5 * * * *",
        description=(
            "Stale unacknowledged P1 (critical) / P2 (high) incident SLA escalation check."
        ),
    ),
    "audit_chain_verify": WorkerScheduleSpec(
        task_key="audit_chain_verify",
        beat_name="soc-audit-chain-integrity-check",
        task_name="app.workers.tasks.verify_audit_chain_task",
        interval_seconds=600,
        schedule_display="*/10 * * * *",
        description="Scheduled SHA-256 audit-chain integrity verification and gauge refresh.",
    ),
}


def build_celery_app(settings: Settings | None = None) -> Celery:
    """Instantiate and configure the Celery app with Beat schedules."""
    cfg = settings or get_settings()
    app = Celery(
        "ai_soc_analyst",
        broker=cfg.resolved_celery_broker_url,
        backend=cfg.resolved_celery_result_backend,
        include=["app.workers.tasks"],
    )
    app.conf.update(
        task_always_eager=cfg.celery_task_always_eager,
        task_eager_propagates=True,
        task_serializer="json",
        result_serializer="json",
        accept_content=["json"],
        timezone="UTC",
        enable_utc=True,
        worker_hijack_root_logger=False,
        beat_schedule={
            WORKER_SCHEDULES["stix_taxii_sync"].beat_name: {
                "task": WORKER_SCHEDULES["stix_taxii_sync"].task_name,
                "schedule": crontab(minute="*/15"),
            },
            WORKER_SCHEDULES["sigma_alert_sweep"].beat_name: {
                "task": WORKER_SCHEDULES["sigma_alert_sweep"].task_name,
                "schedule": float(WORKER_SCHEDULES["sigma_alert_sweep"].interval_seconds),
            },
            WORKER_SCHEDULES["sla_escalation_check"].beat_name: {
                "task": WORKER_SCHEDULES["sla_escalation_check"].task_name,
                "schedule": float(WORKER_SCHEDULES["sla_escalation_check"].interval_seconds),
            },
            WORKER_SCHEDULES["audit_chain_verify"].beat_name: {
                "task": WORKER_SCHEDULES["audit_chain_verify"].task_name,
                "schedule": float(WORKER_SCHEDULES["audit_chain_verify"].interval_seconds),
            },
        },
    )
    return app


celery_app = build_celery_app()
