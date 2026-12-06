from fastapi import APIRouter, Depends, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.playbooks.models import ContainmentPlaybook
from app.playbooks.schemas import (
    PlaybookDecisionRequest,
    PlaybookOut,
    PlaybookProposeRequest,
)
from app.playbooks.service import (
    approve_playbook,
    execute_playbook,
    propose_playbook,
    reject_playbook,
)

router = APIRouter(prefix="/playbooks", tags=["playbooks"])


@router.get("", response_model=list[PlaybookOut])
async def list_playbooks(
    status_filter: str | None = None, db: AsyncSession = Depends(get_db)
) -> list[PlaybookOut]:
    """List containment playbooks ordered newest first."""
    stmt = select(ContainmentPlaybook).order_by(ContainmentPlaybook.created_at.desc())
    if status_filter:
        stmt = stmt.where(ContainmentPlaybook.status == status_filter)
    rows = list((await db.execute(stmt)).scalars().all())
    return [PlaybookOut.model_validate(r) for r in rows]


@router.post("/propose", response_model=PlaybookOut, status_code=status.HTTP_201_CREATED)
async def propose(
    payload: PlaybookProposeRequest, db: AsyncSession = Depends(get_db)
) -> PlaybookOut:
    """Propose an advisory containment playbook with dry-run diff."""
    pb = await propose_playbook(db, payload)
    return PlaybookOut.model_validate(pb)


@router.post("/{playbook_id}/approve", response_model=PlaybookOut)
async def approve(
    playbook_id: str, payload: PlaybookDecisionRequest, db: AsyncSession = Depends(get_db)
) -> PlaybookOut:
    """Approve a pending containment playbook."""
    pb = await approve_playbook(db, playbook_id, analyst=payload.analyst, notes=payload.notes)
    return PlaybookOut.model_validate(pb)


@router.post("/{playbook_id}/reject", response_model=PlaybookOut)
async def reject(
    playbook_id: str, payload: PlaybookDecisionRequest, db: AsyncSession = Depends(get_db)
) -> PlaybookOut:
    """Reject a pending containment playbook."""
    pb = await reject_playbook(db, playbook_id, analyst=payload.analyst, notes=payload.notes)
    return PlaybookOut.model_validate(pb)


@router.post("/{playbook_id}/execute", response_model=PlaybookOut)
async def execute(
    playbook_id: str, payload: PlaybookDecisionRequest, db: AsyncSession = Depends(get_db)
) -> PlaybookOut:
    """Execute a HITL-approved containment playbook."""
    pb = await execute_playbook(db, playbook_id, analyst=payload.analyst)
    return PlaybookOut.model_validate(pb)
