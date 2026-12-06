from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class PlaybookProposeRequest(BaseModel):
    incident_id: str
    action_type: Literal[
        "isolate_host",
        "revoke_idp_sessions",
        "block_egress_ip",
        "quarantine_hash",
    ]
    target: str = Field(min_length=2, max_length=180)
    rationale: str = Field(default="", max_length=500)


class PlaybookDecisionRequest(BaseModel):
    analyst: str = Field(min_length=2, max_length=120)
    notes: str = Field(default="", max_length=500)


class PlaybookOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    incident_id: str
    action_type: str
    target: str
    status: str
    blast_radius: str
    dry_run_diff: dict[str, Any]
    rationale: str
    proposed_by: str
    decided_by: str | None
    decision_notes: str
    decided_at: datetime | None
    executed_at: datetime | None
    created_at: datetime
