from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.config import Settings
from app.main import create_app


def _make_test_settings(tmp_path: Path) -> Settings:
    db_file = tmp_path / "soc_v11_test.db"
    return Settings(
        app_env="development",
        database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        auto_seed_demo_data=True,
        llm_default_provider="mock",
    )


@pytest.mark.asyncio
async def test_stix_sync_and_sigma_rule_evaluation(tmp_path: Path) -> None:
    test_app = create_app(_make_test_settings(tmp_path))
    async with (
        test_app.router.lifespan_context(test_app),
        AsyncClient(transport=ASGITransport(app=test_app), base_url="http://test") as client,
    ):
        rules_res = await client.get("/api/v1/alerts/sigma-rules")
        assert rules_res.status_code == 200
        assert len(rules_res.json()) >= 4

        stix_bundle = {
            "type": "bundle",
            "id": "bundle--11111111-1111-1111-1111-111111111111",
            "objects": [
                {
                    "type": "indicator",
                    "id": "indicator--22222222-2222-2222-2222-222222222222",
                    "name": "AlienVault OTX C2",
                    "pattern": "[ipv4-addr:value = '203.0.113.77']",
                    "labels": ["malicious-activity", "c2"],
                    "confidence": 94,
                    "x_mitre_technique": "T1071",
                    "kill_chain_phases": [
                        {"kill_chain_name": "lockheed-martin", "phase_name": "command-and-control"}
                    ],
                },
                {
                    "type": "indicator",
                    "id": "indicator--33333333-3333-3333-3333-333333333333",
                    "name": "ThreatFox Malware Domain",
                    "pattern": "[domain-name:value = 'dropper.bad-infra.org']",
                    "labels": ["malware"],
                    "confidence": 91,
                },
            ],
        }
        sync_res = await client.post(
            "/api/v1/enrichment/stix-sync",
            json={"feed_name": "AbuseCH TAXII", "bundle": stix_bundle},
        )
        assert sync_res.status_code == 201
        sync_body = sync_res.json()
        assert sync_body["parsed_count"] == 2
        assert sync_body["synced_count"] == 2

        # Cached STIX indicator is immediately used by standard IOC extraction
        extract_res = await client.post(
            "/api/v1/enrichment/extract",
            json={"text": "Outbound TCP beacon observed to 203.0.113.77"},
        )
        assert extract_res.status_code == 201
        extracted = extract_res.json()
        assert any(
            ind["value"] == "203.0.113.77" and ind["reputation"] == "malicious"
            for ind in extracted
        )

        # Sigma evaluation promotes severity and annotates ingested alert raw_log
        alert_res = await client.post(
            "/api/v1/alerts/ingest",
            json={
                "source": "crowdstrike-edr",
                "event_time": "2026-12-06T12:00:00Z",
                "title": "Suspicious PowerShell Launch",
                "severity": "low",
                "host": "ws-finance-02",
                "username": "bob",
                "src_ip": "203.0.113.77",
                "raw_log": "powershell.exe -EncodedCommand SQBFAFgA FromBase64String",
            },
        )
        assert alert_res.status_code == 201
        alert = alert_res.json()
        assert alert["severity"] == "high"
        assert "[SIGMA:SIGMA-001" in alert["raw_log"]

        eval_res = await client.post(
            "/api/v1/alerts/evaluate-sigma",
            json={
                "event_text": "AWS AttachRolePolicy AdministratorAccess granted",
                "source": "aws-cloudtrail",
            },
        )
        assert eval_res.status_code == 200
        assert eval_res.json()["matched_count"] >= 1
        assert eval_res.json()["matches"][0]["rule_id"] == "SIGMA-003"
