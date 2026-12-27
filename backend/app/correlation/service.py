from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit_event
from app.core.llm import LLMRequest, LLMRouter
from app.core.telemetry import record_sigma_matches
from app.correlation.models import Incident, SecurityAlert, SuppressionRule
from app.correlation.schemas import AlertCreate
from app.correlation.sigma import evaluate_sigma_rules, highest_severity

_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _parse_iso(ts: str) -> datetime | None:
    cleaned = ts.strip().replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(cleaned)
    except ValueError:
        return None


def _matches_suppression(alert: SecurityAlert, rule: SuppressionRule) -> bool:
    if not rule.enabled:
        return False
    checks: list[bool] = []
    if rule.source_pattern:
        checks.append(rule.source_pattern.lower() in alert.source.lower())
    if rule.src_ip:
        checks.append(rule.src_ip.strip() == alert.src_ip.strip())
    if rule.keyword:
        haystack = f"{alert.title} {alert.raw_log}".lower()
        checks.append(rule.keyword.lower() in haystack)
    return bool(checks) and all(checks)


async def ingest_alert(
    db: AsyncSession, payload: AlertCreate, actor: str = "siem-collector"
) -> SecurityAlert:
    """Normalize, evaluate Sigma rules against, and store an incoming security alert."""
    matches = evaluate_sigma_rules(
        f"{payload.title} {payload.raw_log}",
        metadata={
            "source": payload.source,
            "host": payload.host,
            "username": payload.username,
            "src_ip": payload.src_ip,
        },
    )
    resolved_severity: str = payload.severity
    raw_log = payload.raw_log.strip()
    if matches:
        record_sigma_matches(matches)
        for m in matches:
            resolved_severity = highest_severity(resolved_severity, m.severity)
        sigma_tags = " ".join(f"[SIGMA:{m.rule_id} {m.mitre_technique}]" for m in matches)
        raw_log = f"{raw_log} {sigma_tags}".strip()

    alert = SecurityAlert(
        source=payload.source.strip(),
        event_time=payload.event_time.strip(),
        title=payload.title.strip(),
        severity=resolved_severity,
        host=payload.host.strip(),
        username=payload.username.strip(),
        src_ip=payload.src_ip.strip(),
        raw_log=raw_log,
        status="new",
    )
    db.add(alert)
    await db.flush()
    await record_audit_event(
        db,
        actor=actor,
        action="alert_ingested",
        entity_type="security_alert",
        entity_id=alert.id,
        summary=f"Ingested {alert.severity.upper()} {alert.source} alert: {alert.title}",
        metadata={
            "host": alert.host,
            "user": alert.username,
            "src_ip": alert.src_ip,
            "sigma_matches": [m.rule_id for m in matches],
        },
    )
    await db.commit()
    await db.refresh(alert)
    return alert


async def run_correlation(
    db: AsyncSession,
    llm_router: LLMRouter,
    window_minutes: int = 120,
    actor: str = "soc-correlator",
) -> tuple[int, int, int, list[Incident]]:
    """Suppress benign false positives and cluster remaining alerts by shared entities."""
    rules = list(
        (await db.execute(select(SuppressionRule).where(SuppressionRule.enabled.is_(True))))
        .scalars()
        .all()
    )
    pending_alerts = list(
        (
            await db.execute(
                select(SecurityAlert)
                .where(SecurityAlert.status == "new", SecurityAlert.incident_id.is_(None))
                .order_by(SecurityAlert.event_time.asc())
            )
        )
        .scalars()
        .all()
    )

    suppressed_count = 0
    actionable: list[SecurityAlert] = []
    for alert in pending_alerts:
        matched_rule = next((r for r in rules if _matches_suppression(alert, r)), None)
        if matched_rule is not None:
            alert.status = "suppressed"
            alert.suppressed_by = matched_rule.name
            suppressed_count += 1
            await record_audit_event(
                db,
                actor=actor,
                action="alert_suppressed",
                entity_type="security_alert",
                entity_id=alert.id,
                summary=(
                    f"Suppressed false-positive alert '{alert.title}' "
                    f"via '{matched_rule.name}'."
                ),
            )
        else:
            actionable.append(alert)

    # Cluster actionable alerts via entity-graph overlap (host, user, or src_ip within window)
    clusters: list[list[SecurityAlert]] = []
    for alert in actionable:
        a_time = _parse_iso(alert.event_time)
        a_entities = {
            e
            for e in (
                f"host:{alert.host.lower()}" if alert.host else "",
                f"user:{alert.username.lower()}" if alert.username else "",
                f"ip:{alert.src_ip}" if alert.src_ip else "",
            )
            if e
        }

        placed = False
        for cluster in clusters:
            cluster_entities = {
                e
                for member in cluster
                for e in (
                    f"host:{member.host.lower()}" if member.host else "",
                    f"user:{member.username.lower()}" if member.username else "",
                    f"ip:{member.src_ip}" if member.src_ip else "",
                )
                if e
            }
            if not (a_entities & cluster_entities):
                continue
            within_window = True
            if a_time is not None:
                c_times = [_parse_iso(m.event_time) for m in cluster]
                valid_times = [t for t in c_times if t is not None]
                if valid_times:
                    min_diff = min(abs((a_time - t).total_seconds()) / 60.0 for t in valid_times)
                    within_window = min_diff <= window_minutes
            if within_window:
                cluster.append(alert)
                placed = True
                break
        if not placed:
            clusters.append([alert])

    created_incidents: list[Incident] = []
    for cluster in clusters:
        max_sev = max(cluster, key=lambda a: _SEVERITY_RANK.get(a.severity, 1)).severity
        primary_host = next((a.host for a in cluster if a.host), "")
        primary_user = next((a.username for a in cluster if a.username), "")
        primary_ip = next((a.src_ip for a in cluster if a.src_ip), "")
        joined_titles = "; ".join(a.title for a in cluster)

        llm_resp = await llm_router.generate(
            LLMRequest(
                task="incident_triage",
                system_prompt="Summarize correlated SOC alerts concisely for incident triage.",
                user_prompt=joined_titles,
                context={"summary": f"{joined_titles} {' '.join(a.raw_log for a in cluster)}"},
            )
        )

        inc_title = (
            cluster[0].title
            if len(cluster) == 1
            else f"Correlated Case: {cluster[0].title} (+{len(cluster) - 1})"
        )
        incident = Incident(
            title=inc_title,
            severity=max_sev,
            status="open",
            primary_host=primary_host,
            primary_user=primary_user,
            primary_ip=primary_ip,
            alert_count=len(cluster),
            triage_summary=llm_resp.content,
            confidence=0.88 if len(cluster) > 1 else 0.78,
        )
        db.add(incident)
        await db.flush()
        created_incidents.append(incident)

        for alert in cluster:
            alert.incident_id = incident.id
            alert.status = "correlated"

        await record_audit_event(
            db,
            actor=actor,
            action="incident_correlated",
            entity_type="incident",
            entity_id=incident.id,
            summary=(
                f"Correlated {len(cluster)} alerts into {incident.severity.upper()} incident "
                f"'{incident.title}'."
            ),
            metadata={"alert_ids": [a.id for a in cluster]},
        )

    await db.commit()
    all_incidents = list(
        (await db.execute(select(Incident).order_by(Incident.created_at.desc()))).scalars().all()
    )
    return suppressed_count, len(actionable), len(created_incidents), all_incidents
