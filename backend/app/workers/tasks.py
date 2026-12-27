"""Scheduled SOC Celery tasks and inline-executable async sweep implementations."""

import asyncio
from collections.abc import Coroutine
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit_event, verify_audit_chain
from app.core.config import get_settings
from app.core.database import create_engine_and_sessionmaker, init_db
from app.core.telemetry import (
    record_sigma_matches,
    record_worker_run,
    set_audit_chain_health,
)
from app.correlation.models import Incident, SecurityAlert
from app.correlation.sigma import evaluate_sigma_rules, highest_severity
from app.enrichment.service import sync_stix_bundle
from app.playbooks.models import ContainmentPlaybook
from app.workers.celery_app import celery_app

DEFAULT_SCHEDULED_STIX_BUNDLE: dict[str, Any] = {
    "type": "bundle",
    "id": "bundle--a150c000-1200-4000-8000-000000000001",
    "objects": [
        {
            "type": "indicator",
            "id": "indicator--a150c000-1200-4000-8000-000000000011",
            "name": "TAXII C2 Relay IPv4",
            "description": "Periodic TAXII 2.1 feed indicator for active C2 relay infrastructure.",
            "pattern": "[ipv4-addr:value = '198.51.100.42']",
            "labels": ["malicious-activity", "c2"],
            "confidence": 95,
            "x_mitre_technique": "T1071",
            "kill_chain_phases": [
                {"kill_chain_name": "lockheed-martin", "phase_name": "command-and-control"}
            ],
        },
        {
            "type": "indicator",
            "id": "indicator--a150c000-1200-4000-8000-000000000012",
            "name": "TAXII Beacon Domain",
            "description": "Periodic TAXII 2.1 malware staging domain indicator.",
            "pattern": "[domain-name:value = 'beacon.cobalt-sync.xyz']",
            "labels": ["malware", "c2"],
            "confidence": 92,
            "x_mitre_technique": "T1041",
            "kill_chain_phases": [
                {"kill_chain_name": "lockheed-martin", "phase_name": "exfiltration"}
            ],
        },
        {
            "type": "indicator",
            "id": "indicator--a150c000-1200-4000-8000-000000000013",
            "name": "TAXII Active Exploit CVE",
            "description": "Actively exploited vulnerability tracked by SOC threat intel feed.",
            "pattern": "[vulnerability:name = 'CVE-2026-4410']",
            "labels": ["malicious-activity"],
            "confidence": 88,
            "x_mitre_technique": "T1190",
            "kill_chain_phases": [
                {"kill_chain_name": "lockheed-martin", "phase_name": "initial-access"}
            ],
        },
    ],
}


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _run_coro_sync[T](coro: Coroutine[Any, Any, T]) -> T:
    """Execute an async coroutine safely from sync Celery tasks (even inside pytest-asyncio)."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)

    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


async def run_stix_taxii_sync_sweep(
    db: AsyncSession,
    *,
    feed_name: str = "Scheduled TAXII 2.1 Feed",
    bundle: dict[str, Any] | None = None,
    actor: str = "celery-beat",
) -> dict[str, Any]:
    """Run periodic STIX/TAXII 2.1 threat feed sync sweep into the IOC store and TI cache."""
    resolved_bundle = bundle or DEFAULT_SCHEDULED_STIX_BUNDLE
    try:
        parsed_count, stored = await sync_stix_bundle(
            db,
            bundle=resolved_bundle,
            feed_name=feed_name,
            actor=actor,
        )
        record_worker_run("stix_taxii_sync", "success")
        return {
            "task_key": "stix_taxii_sync",
            "feed_name": feed_name,
            "parsed_count": parsed_count,
            "synced_count": len(stored),
            "indicator_values": [ind.value for ind in stored],
            "checked_at": _utc_now().isoformat(),
        }
    except Exception:
        record_worker_run("stix_taxii_sync", "error")
        raise


async def run_sigma_alert_evaluation_sweep(
    db: AsyncSession,
    *,
    actor: str = "celery-beat",
) -> dict[str, Any]:
    """Evaluate active security alerts against SIGMA-001..SIGMA-004 and annotate matches."""
    try:
        alerts = list(
            (
                await db.execute(
                    select(SecurityAlert)
                    .where(SecurityAlert.status != "suppressed")
                    .order_by(SecurityAlert.created_at.desc())
                )
            )
            .scalars()
            .all()
        )
        matched_alerts = 0
        updated_alerts = 0
        matched_rule_ids: set[str] = set()

        for alert in alerts:
            matches = evaluate_sigma_rules(
                f"{alert.title} {alert.raw_log}",
                metadata={
                    "source": alert.source,
                    "host": alert.host,
                    "username": alert.username,
                    "src_ip": alert.src_ip,
                },
            )
            if not matches:
                continue
            matched_alerts += 1
            for match in matches:
                matched_rule_ids.add(match.rule_id)

            new_matches = [m for m in matches if f"[SIGMA:{m.rule_id}" not in alert.raw_log]
            if new_matches:
                record_sigma_matches(new_matches)
                for match in new_matches:
                    alert.severity = highest_severity(alert.severity, match.severity)
                tags = " ".join(f"[SIGMA:{m.rule_id} {m.mitre_technique}]" for m in new_matches)
                alert.raw_log = f"{alert.raw_log} {tags}".strip()
                updated_alerts += 1

        await record_audit_event(
            db,
            actor=actor,
            action="sigma_sweep_completed",
            entity_type="worker_sweep",
            entity_id="sigma_alert_sweep",
            summary=(
                f"Sigma sweep scanned {len(alerts)} alerts; matched {matched_alerts} "
                f"(newly annotated {updated_alerts})."
            ),
            metadata={
                "scanned_alerts": len(alerts),
                "matched_alerts": matched_alerts,
                "updated_alerts": updated_alerts,
                "matched_rule_ids": sorted(matched_rule_ids),
            },
        )
        await db.commit()
        record_worker_run("sigma_alert_sweep", "success")
        return {
            "task_key": "sigma_alert_sweep",
            "scanned_alerts": len(alerts),
            "matched_alerts": matched_alerts,
            "updated_alerts": updated_alerts,
            "matched_rule_ids": sorted(matched_rule_ids),
            "checked_at": _utc_now().isoformat(),
        }
    except Exception:
        record_worker_run("sigma_alert_sweep", "error")
        raise


async def run_stale_incident_sla_check(
    db: AsyncSession,
    *,
    p1_max_age_minutes: int | None = None,
    p2_max_age_minutes: int | None = None,
    actor: str = "celery-beat",
) -> dict[str, Any]:
    """Check open unacknowledged P1 (critical) and P2 (high) incidents for SLA breaches."""
    settings = get_settings()
    p1_limit = (
        p1_max_age_minutes if p1_max_age_minutes is not None else settings.sla_p1_max_age_minutes
    )
    p2_limit = (
        p2_max_age_minutes if p2_max_age_minutes is not None else settings.sla_p2_max_age_minutes
    )

    try:
        open_p1_p2 = list(
            (
                await db.execute(
                    select(Incident)
                    .where(
                        Incident.status == "open",
                        Incident.severity.in_(["critical", "high"]),
                    )
                    .order_by(Incident.created_at.asc())
                )
            )
            .scalars()
            .all()
        )
        decided_incident_ids = set(
            (
                await db.execute(
                    select(ContainmentPlaybook.incident_id).where(
                        ContainmentPlaybook.status.in_(["approved", "executed", "rejected"])
                    )
                )
            )
            .scalars()
            .all()
        )

        now = _utc_now()
        escalated: list[dict[str, Any]] = []
        for inc in open_p1_p2:
            if inc.id in decided_incident_ids:
                continue
            priority = "P1" if inc.severity == "critical" else "P2"
            threshold = p1_limit if priority == "P1" else p2_limit
            age_minutes = (now - _ensure_utc(inc.created_at)).total_seconds() / 60.0
            if age_minutes < threshold:
                continue

            if "[SLA-ESCALATED]" not in inc.triage_summary:
                inc.triage_summary = (
                    f"{inc.triage_summary} [SLA-ESCALATED: {priority} unacknowledged "
                    f"{round(age_minutes, 1)}m > {threshold}m]"
                ).strip()
            await record_audit_event(
                db,
                actor=actor,
                action="sla_breach_escalated",
                entity_type="incident",
                entity_id=inc.id,
                summary=(
                    f"Escalated stale unacknowledged {priority} incident '{inc.title}' "
                    f"(age {round(age_minutes, 1)}m >= {threshold}m SLA)."
                ),
                metadata={
                    "priority": priority,
                    "severity": inc.severity,
                    "age_minutes": round(age_minutes, 2),
                    "threshold_minutes": threshold,
                },
            )
            escalated.append(
                {
                    "incident_id": inc.id,
                    "title": inc.title,
                    "priority": priority,
                    "severity": inc.severity,
                    "age_minutes": round(age_minutes, 2),
                    "threshold_minutes": threshold,
                }
            )

        if escalated:
            await db.commit()
        record_worker_run("sla_escalation_check", "success")
        return {
            "task_key": "sla_escalation_check",
            "checked_incidents": len(open_p1_p2),
            "breached_count": len(escalated),
            "escalated_incidents": escalated,
            "p1_max_age_minutes": p1_limit,
            "p2_max_age_minutes": p2_limit,
            "checked_at": now.isoformat(),
        }
    except Exception:
        record_worker_run("sla_escalation_check", "error")
        raise


async def run_audit_chain_integrity_check(
    db: AsyncSession,
    *,
    actor: str = "celery-beat",
) -> dict[str, Any]:
    """Verify SHA-256 audit-chain integrity and update live Prometheus health gauge."""
    try:
        verification = await verify_audit_chain(db)
        is_valid = bool(verification["valid"])
        total_entries = int(verification["total_entries"])
        set_audit_chain_health(valid=is_valid, total_entries=total_entries)

        if is_valid:
            await record_audit_event(
                db,
                actor=actor,
                action="audit_chain_verified",
                entity_type="audit_chain",
                entity_id="ledger",
                summary=f"Scheduled SHA-256 audit chain verified across {total_entries} entries.",
                metadata={"verified_entries": total_entries},
            )
            await db.commit()
            post_check = await verify_audit_chain(db)
            set_audit_chain_health(
                valid=bool(post_check["valid"]),
                total_entries=int(post_check["total_entries"]),
            )
            record_worker_run("audit_chain_verify", "success")
            return {
                "task_key": "audit_chain_verify",
                "valid": bool(post_check["valid"]),
                "total_entries": int(post_check["total_entries"]),
                "latest_hash": post_check["latest_hash"],
                "broken_at_sequence": post_check["broken_at_sequence"],
                "checked_at": _utc_now().isoformat(),
            }

        record_worker_run("audit_chain_verify", "tampered")
        return {
            "task_key": "audit_chain_verify",
            "valid": False,
            "total_entries": total_entries,
            "latest_hash": verification["latest_hash"],
            "broken_at_sequence": verification["broken_at_sequence"],
            "checked_at": _utc_now().isoformat(),
        }
    except Exception:
        record_worker_run("audit_chain_verify", "error")
        raise


async def _with_db_session(
    database_url: str | None,
    fn: Any,
    **kwargs: Any,
) -> dict[str, Any]:
    resolved_url = database_url or get_settings().database_url
    engine, session_factory = create_engine_and_sessionmaker(resolved_url)
    try:
        await init_db(engine)
        async with session_factory() as db:
            result: dict[str, Any] = await fn(db, **kwargs)
            return result
    finally:
        await engine.dispose()


@celery_app.task(name="app.workers.tasks.sync_stix_taxii_feed_task")
def sync_stix_taxii_feed_task(
    feed_name: str = "Scheduled TAXII 2.1 Feed",
    bundle: dict[str, Any] | None = None,
    actor: str = "celery-beat",
    database_url: str | None = None,
) -> dict[str, Any]:
    """Celery task wrapper for periodic STIX/TAXII 2.1 threat feed sync sweep."""
    return _run_coro_sync(
        _with_db_session(
            database_url,
            run_stix_taxii_sync_sweep,
            feed_name=feed_name,
            bundle=bundle,
            actor=actor,
        )
    )


@celery_app.task(name="app.workers.tasks.evaluate_sigma_alerts_task")
def evaluate_sigma_alerts_task(
    actor: str = "celery-beat",
    database_url: str | None = None,
) -> dict[str, Any]:
    """Celery task wrapper for continuous Sigma rule alert evaluation sweep."""
    return _run_coro_sync(
        _with_db_session(
            database_url,
            run_sigma_alert_evaluation_sweep,
            actor=actor,
        )
    )


@celery_app.task(name="app.workers.tasks.check_stale_incidents_sla_task")
def check_stale_incidents_sla_task(
    p1_max_age_minutes: int | None = None,
    p2_max_age_minutes: int | None = None,
    actor: str = "celery-beat",
    database_url: str | None = None,
) -> dict[str, Any]:
    """Celery task wrapper for stale unacknowledged P1/P2 incident SLA escalation check."""
    return _run_coro_sync(
        _with_db_session(
            database_url,
            run_stale_incident_sla_check,
            p1_max_age_minutes=p1_max_age_minutes,
            p2_max_age_minutes=p2_max_age_minutes,
            actor=actor,
        )
    )


@celery_app.task(name="app.workers.tasks.verify_audit_chain_task")
def verify_audit_chain_task(
    actor: str = "celery-beat",
    database_url: str | None = None,
) -> dict[str, Any]:
    """Celery task wrapper for SHA-256 audit-chain integrity verification."""
    return _run_coro_sync(
        _with_db_session(
            database_url,
            run_audit_chain_integrity_check,
            actor=actor,
        )
    )
