from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.llm import LLMRouter
from app.timeline.service import IncidentTimelineOut, build_incident_timeline

router = APIRouter(tags=["timeline"])


@router.get("/incidents/{incident_id}/timeline", response_model=IncidentTimelineOut)
async def get_incident_timeline(
    incident_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> IncidentTimelineOut:
    """Reconstruct chronological incident steps with cited raw-log evidence."""
    llm_router: LLMRouter = request.app.state.llm_router
    return await build_incident_timeline(db, incident_id=incident_id, llm_router=llm_router)
