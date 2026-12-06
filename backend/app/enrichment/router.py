from fastapi import APIRouter, Depends, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.enrichment.models import IOCIndicator
from app.enrichment.schemas import (
    ExtractIOCRequest,
    IncidentEnrichmentResult,
    IOCIndicatorOut,
    StixSyncRequest,
    StixSyncResponse,
)
from app.enrichment.service import enrich_incident, extract_and_store_iocs, sync_stix_bundle

router = APIRouter(prefix="/enrichment", tags=["enrichment"])


@router.get("/iocs", response_model=list[IOCIndicatorOut])
async def list_iocs(
    incident_id: str | None = None, db: AsyncSession = Depends(get_db)
) -> list[IOCIndicatorOut]:
    """List extracted and enriched IOC indicators."""
    stmt = select(IOCIndicator).order_by(IOCIndicator.created_at.desc())
    if incident_id:
        stmt = stmt.where(IOCIndicator.incident_id == incident_id)
    rows = list((await db.execute(stmt)).scalars().all())
    return [IOCIndicatorOut.model_validate(r) for r in rows]


@router.post("/extract", response_model=list[IOCIndicatorOut], status_code=status.HTTP_201_CREATED)
async def extract_iocs(
    payload: ExtractIOCRequest, db: AsyncSession = Depends(get_db)
) -> list[IOCIndicatorOut]:
    """Extract and enrich IPv4, domain, hash, and CVE indicators from raw telemetry text."""
    stored, _ = await extract_and_store_iocs(
        db, text=payload.text, incident_id=payload.incident_id
    )
    return [IOCIndicatorOut.model_validate(s) for s in stored]


@router.post("/incidents/{incident_id}", response_model=IncidentEnrichmentResult)
async def enrich_incident_endpoint(
    incident_id: str, db: AsyncSession = Depends(get_db)
) -> IncidentEnrichmentResult:
    """Enrich all alerts belonging to an incident with threat intel and MITRE ATT&CK tags."""
    iocs, mitre = await enrich_incident(db, incident_id)
    return IncidentEnrichmentResult(
        incident_id=incident_id,
        extracted_iocs=[IOCIndicatorOut.model_validate(i) for i in iocs],
        mitre_mappings=mitre,
    )


@router.post("/stix-sync", response_model=StixSyncResponse, status_code=status.HTTP_201_CREATED)
async def sync_stix_feed(
    payload: StixSyncRequest, db: AsyncSession = Depends(get_db)
) -> StixSyncResponse:
    """Ingest a STIX 2.1 bundle into the local IOC indicator store and TI cache."""
    parsed_count, stored = await sync_stix_bundle(
        db,
        bundle=payload.bundle,
        feed_name=payload.feed_name,
        incident_id=payload.incident_id,
    )
    return StixSyncResponse(
        feed_name=payload.feed_name,
        parsed_count=parsed_count,
        synced_count=len(stored),
        indicators=[IOCIndicatorOut.model_validate(s) for s in stored],
    )
