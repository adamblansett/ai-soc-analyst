from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import update

from app.core.config import Settings
from app.core.models import AuditLog
from app.correlation.models import Incident, SecurityAlert
from app.main import create_app
from app.workers.celery_app import celery_app
from app.workers.tasks import (
    check_stale_incidents_sla_task,
    evaluate_sigma_alerts_task,
    sync_stix_taxii_feed_task,
    verify_audit_chain_task,
)


def _make_test_settings(
    tmp_path: Path,
    *,
    db_name: str = "soc_v12_test.db",
    rate_limit: int = 120,
    sla_p1_max_age_minutes: int = 15,
    sla_p2_max_age_minutes: int = 60,
) -> Settings:
    db_file = tmp_path / db_name
    return Settings(
        app_env="development",
        database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        auto_seed_demo_data=True,
        llm_default_provider="mock",
        celery_task_always_eager=True,
        rate_limit_requests_per_minute=rate_limit,
        sla_p1_max_age_minutes=sla_p1_max_age_minutes,
        sla_p2_max_age_minutes=sla_p2_max_age_minutes,
    )


@pytest.mark.asyncio
async def test_worker_schedules_rbac_and_all_four_sweeps(tmp_path: Path) -> None:
    settings = _make_test_settings(tmp_path, db_name="workers_rbac.db")
    test_app = create_app(settings)

    async with (
        test_app.router.lifespan_context(test_app),
        AsyncClient(transport=ASGITransport(app=test_app), base_url="http://test") as client,
    ):
        # Verify v1.2.0 version metadata
        health = await client.get("/api/v1/health")
        assert health.status_code == 200
        assert health.json()["version"] == "1.2.0"

        # 1. Inspect Celery Beat schedules
        sched_res = await client.get("/api/v1/workers/schedules")
        assert sched_res.status_code == 200
        sched_body = sched_res.json()
        assert sched_body["always_eager"] is True
        assert sched_body["count"] == 4
        keys = {item["task_key"] for item in sched_body["schedules"]}
        assert keys == {
            "stix_taxii_sync",
            "sigma_alert_sweep",
            "sla_escalation_check",
            "audit_chain_verify",
        }

        # 2. Verify RBAC protection on manual run endpoint
        no_role = await client.post("/api/v1/workers/tasks/stix_taxii_sync/run")
        assert no_role.status_code == 403

        viewer_role = await client.post(
            "/api/v1/workers/tasks/stix_taxii_sync/run",
            headers={"X-SOC-Role": "viewer"},
        )
        assert viewer_role.status_code == 403

        unknown_task = await client.post(
            "/api/v1/workers/tasks/does_not_exist/run",
            headers={"X-SOC-Role": "soc_admin"},
        )
        assert unknown_task.status_code == 404

        admin_headers = {"X-SOC-Role": "soc_admin", "X-SOC-Actor": "lead.analyst"}

        # 3. Task 1: STIX/TAXII 2.1 threat feed sync sweep
        stix_run = await client.post(
            "/api/v1/workers/tasks/stix_taxii_sync/run",
            headers=admin_headers,
        )
        assert stix_run.status_code == 200
        stix_data = stix_run.json()
        assert stix_data["execution_mode"] == "eager_inline"
        assert stix_data["status"] == "completed"
        assert stix_data["triggered_by"] == "lead.analyst"
        assert stix_data["result"]["synced_count"] == 3
        assert "198.51.100.42" in stix_data["result"]["indicator_values"]

        # 4. Task 2: Continuous Sigma alert evaluation sweep (SIGMA-001..SIGMA-004)
        async with test_app.state.session_factory() as db:
            db.add(
                SecurityAlert(
                    source="aws-cloudtrail",
                    event_time="2026-12-27T10:00:00Z",
                    title="Unexpected IAM policy change",
                    severity="low",
                    host="aws-prod-01",
                    username="ci-bot",
                    src_ip="198.51.100.42",
                    raw_log="AttachRolePolicy AdministratorAccess granted to ci-bot",
                    status="new",
                )
            )
            await db.commit()

        sigma_run = await client.post(
            "/api/v1/workers/tasks/sigma_alert_sweep/run",
            headers=admin_headers,
        )
        assert sigma_run.status_code == 200
        sigma_res = sigma_run.json()["result"]
        assert sigma_res["scanned_alerts"] >= 4
        assert sigma_res["updated_alerts"] >= 1
        assert "SIGMA-001" in sigma_res["matched_rule_ids"]
        assert "SIGMA-003" in sigma_res["matched_rule_ids"]

        # 5. Task 3: Stale unacknowledged P1/P2 incident SLA escalation check
        async with test_app.state.session_factory() as db:
            stale_p1 = Incident(
                title="Unacknowledged Ransomware Staging on dc-01",
                severity="critical",
                status="open",
                primary_host="dc-01",
                primary_user="admin",
                primary_ip="198.51.100.42",
                alert_count=3,
                triage_summary="Initial EDR ransomware staging alert.",
                confidence=0.95,
                created_at=datetime.now(UTC) - timedelta(minutes=45),
            )
            stale_p2 = Incident(
                title="Unacknowledged Credential Spray on vpn-gw",
                severity="high",
                status="open",
                primary_host="vpn-gw",
                primary_user="ops",
                primary_ip="45.155.205.91",
                alert_count=2,
                triage_summary="Sustained VPN brute force.",
                confidence=0.85,
                created_at=datetime.now(UTC) - timedelta(minutes=95),
            )
            db.add_all([stale_p1, stale_p2])
            await db.commit()

        sla_run = await client.post(
            "/api/v1/workers/tasks/sla_escalation_check/run",
            headers={"X-SOC-Role": "soc_lead"},
        )
        assert sla_run.status_code == 200
        sla_res = sla_run.json()["result"]
        assert sla_res["breached_count"] == 2
        priorities = {item["priority"] for item in sla_res["escalated_incidents"]}
        assert priorities == {"P1", "P2"}

        # 6. Task 4: SHA-256 audit-chain integrity verification
        audit_run = await client.post(
            "/api/v1/workers/tasks/audit_chain_verify/run",
            headers=admin_headers,
        )
        assert audit_run.status_code == 200
        audit_res = audit_run.json()["result"]
        assert audit_res["valid"] is True
        assert audit_res["total_entries"] >= 5


@pytest.mark.asyncio
async def test_celery_offline_eager_dispatch_all_tasks(tmp_path: Path) -> None:
    """Verify all 4 Celery tasks execute offline via task_always_eager without Redis."""
    settings = _make_test_settings(tmp_path, db_name="eager_celery.db")
    test_app = create_app(settings)

    async with test_app.router.lifespan_context(test_app):
        assert celery_app.conf.task_always_eager is True
        assert len(celery_app.conf.beat_schedule) == 4

        stix_eager = sync_stix_taxii_feed_task.delay(database_url=settings.database_url)
        assert stix_eager.successful()
        assert stix_eager.result["synced_count"] == 3

        sigma_eager = evaluate_sigma_alerts_task.delay(database_url=settings.database_url)
        assert sigma_eager.successful()
        assert sigma_eager.result["scanned_alerts"] >= 3

        sla_eager = check_stale_incidents_sla_task.delay(
            p1_max_age_minutes=0,
            p2_max_age_minutes=0,
            database_url=settings.database_url,
        )
        assert sla_eager.successful()
        assert sla_eager.result["breached_count"] >= 1

        audit_eager = verify_audit_chain_task.delay(database_url=settings.database_url)
        assert audit_eager.successful()
        assert audit_eager.result["valid"] is True


@pytest.mark.asyncio
async def test_prometheus_metrics_rate_limit_exemption_and_live_tamper_gauge(
    tmp_path: Path,
) -> None:
    """Verify /metrics 0.0.4 exposition, rate-limit exemption, counters, and live tamper gauge."""
    settings = _make_test_settings(tmp_path, db_name="metrics_tamper.db", rate_limit=3)
    test_app = create_app(settings)

    async with (
        test_app.router.lifespan_context(test_app),
        AsyncClient(transport=ASGITransport(app=test_app), base_url="http://test") as client,
    ):
        # Trigger a HITL 409 block so playbook metrics include blocked_409
        pbs = (await client.get("/api/v1/playbooks")).json()
        pb_id = pbs[0]["id"]
        blocked = await client.post(
            f"/api/v1/playbooks/{pb_id}/execute",
            json={"analyst": "soc-lead"},
        )
        assert blocked.status_code == 409

        # Trigger Sigma evaluation to populate soc_sigma_matches_total
        sigma_eval = await client.post(
            "/api/v1/alerts/evaluate-sigma",
            json={"event_text": "powershell.exe -EncodedCommand SQBFAFgA c2-drop beacon"},
        )
        assert sigma_eval.status_code == 200

        # Next normal API request exceeds rate_limit=3 -> 429 Too Many Requests
        limited = await client.get("/api/v1/incidents")
        assert limited.status_code == 429
        assert limited.headers["retry-after"] == "60"

        # Root /metrics MUST remain exempt from rate limiting and return Prometheus 0.0.4
        for _ in range(3):
            metrics_res = await client.get("/metrics")
            assert metrics_res.status_code == 200
            assert "text/plain" in metrics_res.headers["content-type"]
            assert "version=0.0.4" in metrics_res.headers["content-type"]

        body = metrics_res.text
        assert "soc_http_requests_total" in body
        assert "soc_http_request_duration_seconds_bucket" in body
        assert "soc_sigma_matches_total" in body
        assert "soc_sigma_rules_loaded 4.0" in body
        assert "soc_iocs_enriched{" in body
        assert (
            'soc_containment_playbooks_total{action="isolate_host",outcome="blocked_409"}' in body
        )
        assert "soc_worker_runs_total" in body
        assert "soc_audit_chain_valid 1.0" in body

        # Tamper directly with an audit_logs entry to verify live tamper detection on /metrics
        async with test_app.state.session_factory() as db:
            await db.execute(
                update(AuditLog)
                .where(AuditLog.sequence_num == 1)
                .values(summary="TAMPERED BY ADVERSARY")
            )
            await db.commit()

        tampered_metrics = await client.get("/metrics")
        assert tampered_metrics.status_code == 200
        assert "soc_audit_chain_valid 0.0" in tampered_metrics.text

        # Confirm audit worker also flags tampering without corrupting broken_at_sequence
        tamper_worker = verify_audit_chain_task.delay(database_url=settings.database_url)
        assert tamper_worker.successful()
        assert tamper_worker.result["valid"] is False
        assert tamper_worker.result["broken_at_sequence"] == 1
