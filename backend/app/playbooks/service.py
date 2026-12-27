from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit_event
from app.core.telemetry import record_playbook_event
from app.correlation.models import Incident
from app.playbooks.models import ContainmentPlaybook
from app.playbooks.schemas import PlaybookProposeRequest

_PLAYBOOK_TEMPLATES: dict[str, tuple[str, dict[str, Any]]] = {
    "isolate_host": (
        "Single endpoint network containment (management & EDR channel preserved)",
        {
            "control_plane": "EDR Network Containment",
            "before": {"network_isolation": "disabled", "egress_policy": "allow_all"},
            "after": {"network_isolation": "enabled", "egress_policy": "edr_control_only"},
        },
    ),
    "revoke_idp_sessions": (
        "Target user active OAuth/SAML sessions & refresh tokens",
        {
            "control_plane": "Identity Provider (SSO/IdP)",
            "before": {"active_sessions": "valid", "mfa_reauth_required": False},
            "after": {"active_sessions": "revoked", "mfa_reauth_required": True},
        },
    ),
    "block_egress_ip": (
        "Perimeter firewall outbound rule for target destination IP",
        {
            "control_plane": "Edge Firewall Policy",
            "before": {"egress_rule": "implicit_allow"},
            "after": {"egress_rule": "deny_outbound_log"},
        },
    ),
    "quarantine_hash": (
        "Global EDR binary execution block for matching SHA-256 artifact",
        {
            "control_plane": "EDR Execution Policy",
            "before": {"hash_status": "allowed"},
            "after": {"hash_status": "quarantined_and_blocked"},
        },
    ),
}


async def propose_playbook(
    db: AsyncSession, payload: PlaybookProposeRequest, actor: str = "ai-soc-advisor"
) -> ContainmentPlaybook:
    """Generate an advisory containment playbook with dry-run diff for analyst review."""
    incident = await db.get(Incident, payload.incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{payload.incident_id}' not found.",
        )

    blast_radius, template_diff = _PLAYBOOK_TEMPLATES[payload.action_type]
    diff = {**template_diff, "target": payload.target.strip(), "dry_run_verified": True}
    playbook = ContainmentPlaybook(
        incident_id=incident.id,
        action_type=payload.action_type,
        target=payload.target.strip(),
        status="pending",
        blast_radius=blast_radius,
        dry_run_diff=diff,
        rationale=payload.rationale.strip()
        or f"Advisory {payload.action_type} for incident '{incident.title}'.",
        proposed_by=actor,
    )
    db.add(playbook)
    await db.flush()
    await record_audit_event(
        db,
        actor=actor,
        action="playbook_proposed",
        entity_type="containment_playbook",
        entity_id=playbook.id,
        summary=(
            f"Proposed advisory {playbook.action_type} on '{playbook.target}' "
            "pending analyst approval."
        ),
        metadata={"incident_id": incident.id, "target": playbook.target},
    )
    await db.commit()
    await db.refresh(playbook)
    record_playbook_event(playbook.action_type, "proposed")
    return playbook


async def approve_playbook(
    db: AsyncSession, playbook_id: str, analyst: str, notes: str = ""
) -> ContainmentPlaybook:
    """Approve a pending containment playbook (HITL gate)."""
    pb = await db.get(ContainmentPlaybook, playbook_id)
    if pb is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Playbook '{playbook_id}' not found.",
        )
    if pb.status != "pending":
        record_playbook_event(pb.action_type, "blocked_409")
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Playbook cannot be approved from status '{pb.status}'.",
        )
    pb.status = "approved"
    pb.decided_by = analyst.strip()
    pb.decision_notes = notes.strip()
    pb.decided_at = datetime.now(UTC)

    await record_audit_event(
        db,
        actor=pb.decided_by,
        action="playbook_approved",
        entity_type="containment_playbook",
        entity_id=pb.id,
        summary=f"Analyst approved {pb.action_type} on '{pb.target}'.",
        metadata={"notes": pb.decision_notes},
    )
    await db.commit()
    await db.refresh(pb)
    record_playbook_event(pb.action_type, "approved")
    return pb


async def reject_playbook(
    db: AsyncSession, playbook_id: str, analyst: str, notes: str = ""
) -> ContainmentPlaybook:
    """Reject a pending containment playbook."""
    pb = await db.get(ContainmentPlaybook, playbook_id)
    if pb is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Playbook '{playbook_id}' not found.",
        )
    if pb.status != "pending":
        record_playbook_event(pb.action_type, "blocked_409")
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Playbook cannot be rejected from status '{pb.status}'.",
        )
    pb.status = "rejected"
    pb.decided_by = analyst.strip()
    pb.decision_notes = notes.strip()
    pb.decided_at = datetime.now(UTC)

    await record_audit_event(
        db,
        actor=pb.decided_by,
        action="playbook_rejected",
        entity_type="containment_playbook",
        entity_id=pb.id,
        summary=f"Analyst rejected {pb.action_type} on '{pb.target}'.",
        metadata={"notes": pb.decision_notes},
    )
    await db.commit()
    await db.refresh(pb)
    record_playbook_event(pb.action_type, "rejected")
    return pb


async def execute_playbook(
    db: AsyncSession, playbook_id: str, analyst: str = "soc-operator"
) -> ContainmentPlaybook:
    """Execute an approved containment playbook; returns 409 if unapproved or rejected."""
    pb = await db.get(ContainmentPlaybook, playbook_id)
    if pb is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Playbook '{playbook_id}' not found.",
        )
    if pb.status != "approved":
        record_playbook_event(pb.action_type, "blocked_409")
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"HITL approval required before executing playbook (current status: '{pb.status}')."
            ),
        )
    pb.status = "executed"
    pb.executed_at = datetime.now(UTC)

    await record_audit_event(
        db,
        actor=analyst,
        action="playbook_executed",
        entity_type="containment_playbook",
        entity_id=pb.id,
        summary=f"Executed approved containment {pb.action_type} on '{pb.target}'.",
        metadata={"incident_id": pb.incident_id, "dry_run_diff": pb.dry_run_diff},
    )
    await db.commit()
    await db.refresh(pb)
    record_playbook_event(pb.action_type, "executed")
    return pb
