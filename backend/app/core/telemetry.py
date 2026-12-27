"""Prometheus telemetry registry, helpers, and live SOC gauge refreshers."""

import re
import time
from collections.abc import Sequence
from typing import Any

from prometheus_client import (
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import verify_audit_chain
from app.correlation.models import Incident, SecurityAlert
from app.correlation.sigma import BUILTIN_SIGMA_RULES, SigmaMatchOut
from app.enrichment.models import IOCIndicator
from app.playbooks.models import ContainmentPlaybook

PROMETHEUS_CONTENT_TYPE_004 = "text/plain; version=0.0.4; charset=utf-8"
REGISTRY = CollectorRegistry(auto_describe=True)

HTTP_REQUESTS_TOTAL = Counter(
    "soc_http_requests_total",
    "Total HTTP requests handled by the AI SOC Analyst API.",
    labelnames=("method", "path", "status_code"),
    registry=REGISTRY,
)

HTTP_REQUEST_DURATION_SECONDS = Histogram(
    "soc_http_request_duration_seconds",
    "HTTP request latency in seconds for the AI SOC Analyst API.",
    labelnames=("method", "path"),
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
    registry=REGISTRY,
)

SIGMA_MATCHES_TOTAL = Counter(
    "soc_sigma_matches_total",
    "Total Sigma rule matches recorded during ingestion, evaluation, and sweeps.",
    labelnames=("rule_id", "severity"),
    registry=REGISTRY,
)

SIGMA_RULES_LOADED = Gauge(
    "soc_sigma_rules_loaded",
    "Number of built-in deterministic Sigma rules loaded in the engine.",
    registry=REGISTRY,
)
SIGMA_RULES_LOADED.set(float(len(BUILTIN_SIGMA_RULES)))

SIGMA_ALERTS_MATCHED_GAUGE = Gauge(
    "soc_sigma_alerts_matched",
    "Live count of persisted security alerts matched by one or more Sigma rules.",
    registry=REGISTRY,
)

IOC_ENRICHED_GAUGE = Gauge(
    "soc_iocs_enriched",
    "Live count of enriched IOC indicators grouped by reputation.",
    labelnames=("reputation",),
    registry=REGISTRY,
)

IOC_ENRICHMENT_EVENTS_TOTAL = Counter(
    "soc_ioc_enrichment_events_total",
    "Total IOC indicators enriched or synced via extraction and STIX/TAXII feeds.",
    labelnames=("source",),
    registry=REGISTRY,
)

PLAYBOOK_EVENTS_TOTAL = Counter(
    "soc_containment_playbooks_total",
    "Total HITL containment playbook lifecycle events and 409 gate blocks.",
    labelnames=("action", "outcome"),
    registry=REGISTRY,
)

PLAYBOOKS_BY_STATUS_GAUGE = Gauge(
    "soc_containment_playbooks_by_status",
    "Live count of containment playbooks grouped by HITL status.",
    labelnames=("status",),
    registry=REGISTRY,
)

INCIDENTS_OPEN_GAUGE = Gauge(
    "soc_incidents_open",
    "Live count of open security incidents grouped by severity.",
    labelnames=("severity",),
    registry=REGISTRY,
)

WORKER_RUNS_TOTAL = Counter(
    "soc_worker_runs_total",
    "Total scheduled and manual Celery worker task executions.",
    labelnames=("task_key", "status"),
    registry=REGISTRY,
)

WORKER_LAST_RUN_TIMESTAMP = Gauge(
    "soc_worker_last_run_timestamp_seconds",
    "Unix timestamp of the most recent worker execution per task_key.",
    labelnames=("task_key",),
    registry=REGISTRY,
)

AUDIT_CHAIN_VALID_GAUGE = Gauge(
    "soc_audit_chain_valid",
    "Live SHA-256 audit-chain integrity health gauge (1=valid, 0=tampered/broken).",
    registry=REGISTRY,
)

AUDIT_CHAIN_ENTRIES_GAUGE = Gauge(
    "soc_audit_chain_entries_total",
    "Live count of immutable SHA-256 hash-chained SOC audit entries.",
    registry=REGISTRY,
)

_UUID_SEGMENT_RE = re.compile(
    r"/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?=/|$)"
)
_HEX_ID_SEGMENT_RE = re.compile(r"/[0-9a-fA-F]{24,64}(?=/|$)")


def normalize_metrics_path(path: str) -> str:
    """Collapse dynamic UUID/ID segments to keep Prometheus label cardinality bounded."""
    normalized = _UUID_SEGMENT_RE.sub("/{id}", path)
    normalized = _HEX_ID_SEGMENT_RE.sub("/{id}", normalized)
    return normalized


def record_http_request(
    method: str, path: str, status_code: int, duration_seconds: float
) -> None:
    """Record HTTP request count and latency observation."""
    label_path = normalize_metrics_path(path)
    HTTP_REQUESTS_TOTAL.labels(
        method=method.upper(),
        path=label_path,
        status_code=str(status_code),
    ).inc()
    HTTP_REQUEST_DURATION_SECONDS.labels(
        method=method.upper(),
        path=label_path,
    ).observe(max(duration_seconds, 0.0))


def record_sigma_matches(matches: Sequence[SigmaMatchOut]) -> None:
    """Increment Sigma rule match counters for every matched rule."""
    for match in matches:
        SIGMA_MATCHES_TOTAL.labels(rule_id=match.rule_id, severity=match.severity).inc()


def record_ioc_enrichment(count: int, source: str) -> None:
    """Increment IOC enrichment counter by the number of stored indicators."""
    if count > 0:
        IOC_ENRICHMENT_EVENTS_TOTAL.labels(source=source).inc(count)


def record_playbook_event(action: str, outcome: str) -> None:
    """Increment HITL containment playbook counter for lifecycle events and 409 blocks."""
    PLAYBOOK_EVENTS_TOTAL.labels(action=action, outcome=outcome).inc()


def record_worker_run(task_key: str, status: str) -> None:
    """Increment worker execution counter and update last-run Unix timestamp."""
    WORKER_RUNS_TOTAL.labels(task_key=task_key, status=status).inc()
    WORKER_LAST_RUN_TIMESTAMP.labels(task_key=task_key).set(time.time())


def set_audit_chain_health(*, valid: bool, total_entries: int) -> None:
    """Update live SHA-256 audit-chain health and entry count gauges."""
    AUDIT_CHAIN_VALID_GAUGE.set(1.0 if valid else 0.0)
    AUDIT_CHAIN_ENTRIES_GAUGE.set(float(total_entries))


async def refresh_live_gauges(db: AsyncSession) -> dict[str, Any]:
    """Query live database state to update Sigma, IOC, Playbook, Incident, and Audit gauges."""
    SIGMA_RULES_LOADED.set(float(len(BUILTIN_SIGMA_RULES)))

    sigma_matched_alerts = (
        await db.execute(
            select(func.count())
            .select_from(SecurityAlert)
            .where(SecurityAlert.raw_log.contains("[SIGMA:"))
        )
    ).scalar_one()
    SIGMA_ALERTS_MATCHED_GAUGE.set(float(sigma_matched_alerts))

    ioc_rows = (
        await db.execute(
            select(IOCIndicator.reputation, func.count()).group_by(IOCIndicator.reputation)
        )
    ).all()
    ioc_counts: dict[str, int] = {"malicious": 0, "suspicious": 0, "benign": 0}
    for rep, cnt in ioc_rows:
        ioc_counts[str(rep)] = int(cnt)
    for rep, cnt in ioc_counts.items():
        IOC_ENRICHED_GAUGE.labels(reputation=rep).set(float(cnt))

    pb_rows = (
        await db.execute(
            select(ContainmentPlaybook.status, func.count()).group_by(ContainmentPlaybook.status)
        )
    ).all()
    pb_counts: dict[str, int] = {"pending": 0, "approved": 0, "rejected": 0, "executed": 0}
    for pb_status, cnt in pb_rows:
        pb_counts[str(pb_status)] = int(cnt)
    for pb_status, cnt in pb_counts.items():
        PLAYBOOKS_BY_STATUS_GAUGE.labels(status=pb_status).set(float(cnt))

    inc_rows = (
        await db.execute(
            select(Incident.severity, func.count())
            .where(Incident.status == "open")
            .group_by(Incident.severity)
        )
    ).all()
    inc_counts: dict[str, int] = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    for sev, cnt in inc_rows:
        inc_counts[str(sev)] = int(cnt)
    for sev, cnt in inc_counts.items():
        INCIDENTS_OPEN_GAUGE.labels(severity=sev).set(float(cnt))

    audit_status = await verify_audit_chain(db)
    set_audit_chain_health(
        valid=bool(audit_status["valid"]),
        total_entries=int(audit_status["total_entries"]),
    )

    return {
        "sigma_matched_alerts": int(sigma_matched_alerts),
        "ioc_counts": ioc_counts,
        "playbook_counts": pb_counts,
        "open_incidents": inc_counts,
        "audit_chain": audit_status,
    }


def render_prometheus_metrics() -> tuple[bytes, str]:
    """Serialize the Prometheus registry in text exposition format 0.0.4."""
    return generate_latest(REGISTRY), PROMETHEUS_CONTENT_TYPE_004
