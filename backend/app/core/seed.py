from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.audit import record_audit_event
from app.core.config import Settings
from app.correlation.models import Incident, SecurityAlert, SuppressionRule
from app.enrichment.models import IOCIndicator
from app.playbooks.models import ContainmentPlaybook


async def seed_demo_data(
    session_factory: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    """Idempotently populate realistic SIEM/EDR/IdP alerts, suppression rules, and an incident."""
    async with session_factory() as db:
        alert_count = (
            await db.execute(select(func.count()).select_from(SecurityAlert))
        ).scalar_one()
        if alert_count > 0:
            return

        rules = [
            SuppressionRule(
                name="internal-vuln-scanner",
                source_pattern="network-ids",
                src_ip="10.0.4.25",
                keyword="nessus",
                reason="Authorized weekly internal vulnerability scanner.",
            ),
            SuppressionRule(
                name="synthetic-health-probe",
                source_pattern="waf",
                src_ip="",
                keyword="/healthz probe",
                reason="Known synthetic uptime probe.",
            ),
        ]
        db.add_all(rules)

        inc = Incident(
            title="Correlated Case: IdP Impossible Travel & Encoded PowerShell C2 (+1)",
            severity="critical",
            status="open",
            primary_host="ws-fin-042",
            primary_user="j.miller@acme.example",
            primary_ip="185.220.101.45",
            alert_count=2,
            triage_summary=(
                "Suspicious execution and outbound C2 beacon indicator; recommend host "
                "isolation and egress IP block pending analyst approval."
            ),
            confidence=0.92,
        )
        db.add(inc)
        await db.flush()

        alerts = [
            SecurityAlert(
                source="okta-idp",
                event_time="2026-12-05T14:02:00Z",
                title="Impossible travel & MFA fatigue alert",
                severity="high",
                host="ws-fin-042",
                username="j.miller@acme.example",
                src_ip="185.220.101.45",
                raw_log=(
                    "IdP login from 185.220.101.45 for j.miller@acme.example "
                    "followed by MFA push approval."
                ),
                status="correlated",
                incident_id=inc.id,
            ),
            SecurityAlert(
                source="crowdstrike-edr",
                event_time="2026-12-05T14:09:30Z",
                title="Encoded PowerShell C2 beacon to external domain",
                severity="critical",
                host="ws-fin-042",
                username="j.miller@acme.example",
                src_ip="185.220.101.45",
                raw_log=(
                    "powershell.exe -EncodedCommand SQBFAFgA outbound C2 connection to "
                    "c2-drop.evil-infra.xyz (185.220.101.45) exploiting CVE-2026-1142."
                ),
                status="correlated",
                incident_id=inc.id,
            ),
            SecurityAlert(
                source="network-ids",
                event_time="2026-12-05T14:15:00Z",
                title="Port sweep detected from internal host",
                severity="low",
                host="srv-app-01",
                username="",
                src_ip="10.0.4.25",
                raw_log="Authorized weekly nessus scan from 10.0.4.25.",
                status="new",
            ),
            SecurityAlert(
                source="cloudtrail",
                event_time="2026-12-05T14:22:00Z",
                title="Brute force IAM console login spike",
                severity="high",
                host="aws-prod-iam",
                username="svc-deploy",
                src_ip="45.155.205.91",
                raw_log="42 failed login attempts against IAM role svc-deploy from 45.155.205.91.",
                status="new",
            ),
        ]
        db.add_all(alerts)

        iocs = [
            IOCIndicator(
                incident_id=inc.id,
                ioc_type="ip",
                value="185.220.101.45",
                reputation="malicious",
                confidence=0.96,
                intel_source="Tor/C2 Exit Feed",
                mitre_tactic="Exfiltration",
                mitre_technique="T1041",
                notes="Observed in IdP login and EDR C2 beacon.",
            ),
            IOCIndicator(
                incident_id=inc.id,
                ioc_type="domain",
                value="c2-drop.evil-infra.xyz",
                reputation="malicious",
                confidence=0.98,
                intel_source="ThreatFox C2 Cache",
                mitre_tactic="Execution",
                mitre_technique="T1059",
                notes="Outbound PowerShell stage-2 beacon host.",
            ),
        ]
        db.add_all(iocs)

        playbook = ContainmentPlaybook(
            incident_id=inc.id,
            action_type="isolate_host",
            target="ws-fin-042",
            status="pending",
            blast_radius="Single endpoint network containment (management & EDR channel preserved)",
            dry_run_diff={
                "control_plane": "EDR Network Containment",
                "target": "ws-fin-042",
                "before": {"network_isolation": "disabled", "egress_policy": "allow_all"},
                "after": {"network_isolation": "enabled", "egress_policy": "edr_control_only"},
                "dry_run_verified": True,
            },
            rationale="Contain ws-fin-042 due to active PowerShell C2 beacon.",
        )
        db.add(playbook)
        await db.flush()

        await record_audit_event(
            db,
            actor="system-seed",
            action="demo_seeded",
            entity_type="workspace",
            entity_id=settings.app_slug,
            summary="Initialized sample SIEM/EDR alerts, suppression rules, IOCs, and playbooks.",
        )
        await db.commit()
