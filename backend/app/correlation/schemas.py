from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.correlation.sigma import SigmaMatchOut, SigmaRuleSpec


class SuppressionRuleCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    source_pattern: str = Field(default="", max_length=80)
    src_ip: str = Field(default="", max_length=64)
    keyword: str = Field(default="", max_length=120)
    reason: str = Field(default="", max_length=300)


class SuppressionRuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    source_pattern: str
    src_ip: str
    keyword: str
    reason: str
    enabled: bool
    created_at: datetime


class AlertCreate(BaseModel):
    source: str = Field(min_length=2, max_length=64)
    event_time: str = Field(min_length=10, max_length=32)
    title: str = Field(min_length=3, max_length=200)
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    host: str = Field(default="", max_length=120)
    username: str = Field(default="", max_length=120)
    src_ip: str = Field(default="", max_length=64)
    raw_log: str = Field(default="", max_length=4000)


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    source: str
    event_time: str
    title: str
    severity: str
    host: str
    username: str
    src_ip: str
    raw_log: str
    status: str
    suppressed_by: str | None
    incident_id: str | None
    created_at: datetime


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    title: str
    severity: str
    status: str
    primary_host: str
    primary_user: str
    primary_ip: str
    alert_count: int
    triage_summary: str
    confidence: float
    created_at: datetime


class CorrelationRunResult(BaseModel):
    suppressed_count: int
    correlated_alerts: int
    incidents_created: int
    incidents: list[IncidentOut]


class SigmaEvalRequest(BaseModel):
    event_text: str = Field(min_length=2, max_length=8000)
    source: str = Field(default="", max_length=64)
    host: str = Field(default="", max_length=120)
    username: str = Field(default="", max_length=120)
    src_ip: str = Field(default="", max_length=64)
    custom_rules: list[SigmaRuleSpec] | None = None


class SigmaEvalResponse(BaseModel):
    matched_count: int
    matches: list[SigmaMatchOut]
