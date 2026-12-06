from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.config import Settings
from app.core.pii import redact_pii
from app.main import create_app


def _make_test_settings(tmp_path: Path) -> Settings:
    db_file = tmp_path / "soc_test.db"
    return Settings(
        app_env="development",
        database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        auto_seed_demo_data=True,
        llm_default_provider="mock",
    )


def test_pii_redaction_scrubs_emails_ips_and_tokens() -> None:
    raw = "User alice@acme.example logged in from 185.220.101.45 with Bearer secret_token_123456"
    res = redact_pii(raw)
    assert "[REDACTED_EMAIL]" in res.redacted_text
    assert "[REDACTED_IP]" in res.redacted_text
    assert "[REDACTED_TOKEN]" in res.redacted_text
    assert res.redactions_count == 3


@pytest.mark.asyncio
async def test_correlation_suppression_enrichment_and_timeline(tmp_path: Path) -> None:
    test_app = create_app(_make_test_settings(tmp_path))
    async with test_app.router.lifespan_context(test_app), AsyncClient(
        transport=ASGITransport(app=test_app), base_url="http://test"
    ) as client:
        summary = await client.get("/api/v1/dashboard/summary")
        assert summary.status_code == 200
        assert summary.json()["total_alerts"] == 4

        # Ingest a second alert sharing src_ip 45.155.205.91 so correlation clusters them
        ingest_res = await client.post(
            "/api/v1/alerts/ingest",
            json={
                "source": "okta-idp",
                "event_time": "2026-12-05T14:25:00Z",
                "title": "Admin IAM role escalation attempt",
                "severity": "critical",
                "host": "aws-prod-iam",
                "username": "svc-deploy",
                "src_ip": "45.155.205.91",
                "raw_log": "IAM role assumption from 45.155.205.91 using CVE-2026-2201.",
            },
        )
        assert ingest_res.status_code == 201

        corr_res = await client.post("/api/v1/correlation/run")
        assert corr_res.status_code == 200
        corr_data = corr_res.json()
        # Internal nessus alert from 10.0.4.25 suppressed; 2 alerts clustered into 1 incident
        assert corr_data["suppressed_count"] == 1
        assert corr_data["correlated_alerts"] == 2
        assert corr_data["incidents_created"] == 1

        newest_inc_id = corr_data["incidents"][0]["id"]
        enrich_res = await client.post(f"/api/v1/enrichment/incidents/{newest_inc_id}")
        assert enrich_res.status_code == 200
        enrich_data = enrich_res.json()
        assert len(enrich_data["extracted_iocs"]) >= 1
        assert any(m["technique_id"] == "T1110" for m in enrich_data["mitre_mappings"])

        timeline_res = await client.get(f"/api/v1/incidents/{newest_inc_id}/timeline")
        assert timeline_res.status_code == 200
        tl = timeline_res.json()
        assert len(tl["events"]) == 2
        assert tl["events"][0]["step"] == 1
        assert "45.155.205.91" in tl["events"][0]["evidence_snippet"]


@pytest.mark.asyncio
async def test_playbook_hitl_approval_409_guard_and_audit_chain(tmp_path: Path) -> None:
    test_app = create_app(_make_test_settings(tmp_path))
    async with test_app.router.lifespan_context(test_app), AsyncClient(
        transport=ASGITransport(app=test_app), base_url="http://test"
    ) as client:
        incidents = (await client.get("/api/v1/incidents")).json()
        inc_id = incidents[0]["id"]

        prop_res = await client.post(
            "/api/v1/playbooks/propose",
            json={
                "incident_id": inc_id,
                "action_type": "block_egress_ip",
                "target": "185.220.101.45",
                "rationale": "Block outbound C2 traffic.",
            },
        )
        assert prop_res.status_code == 201
        pb_id = prop_res.json()["id"]
        assert prop_res.json()["dry_run_diff"]["dry_run_verified"] is True

        # Unapproved playbook execution must return 409 Conflict
        blocked_exec = await client.post(
            f"/api/v1/playbooks/{pb_id}/execute",
            json={"analyst": "soc-lead", "notes": "Attempting unapproved exec"},
        )
        assert blocked_exec.status_code == 409

        # Rejecting another playbook blocks execution with 409 too
        prop_reject = await client.post(
            "/api/v1/playbooks/propose",
            json={
                "incident_id": inc_id,
                "action_type": "revoke_idp_sessions",
                "target": "j.miller@acme.example",
            },
        )
        rej_id = prop_reject.json()["id"]
        rej_res = await client.post(
            f"/api/v1/playbooks/{rej_id}/reject",
            json={"analyst": "soc-lead", "notes": "False alarm on account"},
        )
        assert rej_res.status_code == 200
        assert rej_res.json()["status"] == "rejected"

        exec_rejected = await client.post(
            f"/api/v1/playbooks/{rej_id}/execute",
            json={"analyst": "soc-lead"},
        )
        assert exec_rejected.status_code == 409

        # Approve and execute the valid playbook
        app_res = await client.post(
            f"/api/v1/playbooks/{pb_id}/approve",
            json={"analyst": "soc-lead", "notes": "Verified C2 IOC"},
        )
        assert app_res.status_code == 200
        assert app_res.json()["status"] == "approved"

        exec_ok = await client.post(
            f"/api/v1/playbooks/{pb_id}/execute",
            json={"analyst": "soc-lead"},
        )
        assert exec_ok.status_code == 200
        assert exec_ok.json()["status"] == "executed"

        audit_verify = await client.get("/api/v1/audit/verify")
        assert audit_verify.status_code == 200
        assert audit_verify.json()["valid"] is True
        assert audit_verify.json()["total_entries"] >= 5
