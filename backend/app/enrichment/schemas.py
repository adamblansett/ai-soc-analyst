from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ExtractIOCRequest(BaseModel):
    text: str = Field(min_length=3, max_length=8000)
    incident_id: str | None = None


class IOCIndicatorOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    incident_id: str | None
    ioc_type: str
    value: str
    reputation: str
    confidence: float
    intel_source: str
    mitre_tactic: str
    mitre_technique: str
    notes: str
    created_at: datetime


class MitreTechniqueOut(BaseModel):
    technique_id: str
    tactic: str
    name: str
    evidence: str


class IncidentEnrichmentResult(BaseModel):
    incident_id: str
    extracted_iocs: list[IOCIndicatorOut]
    mitre_mappings: list[MitreTechniqueOut]


class StixSyncRequest(BaseModel):
    feed_name: str = Field(default="TAXII Threat Feed", min_length=2, max_length=120)
    incident_id: str | None = None
    bundle: dict[str, Any]


class StixSyncResponse(BaseModel):
    feed_name: str
    parsed_count: int
    synced_count: int
    indicators: list[IOCIndicatorOut]
