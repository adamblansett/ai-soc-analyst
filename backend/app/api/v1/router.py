from fastapi import APIRouter

from app.api.v1.audit import router as audit_router
from app.api.v1.dashboard import router as dashboard_router
from app.api.v1.health import router as health_router
from app.correlation.router import router as correlation_router
from app.enrichment.router import router as enrichment_router
from app.playbooks.router import router as playbooks_router
from app.timeline.router import router as timeline_router
from app.workers.router import router as workers_router

api_v1_router = APIRouter()
api_v1_router.include_router(health_router)
api_v1_router.include_router(dashboard_router)
api_v1_router.include_router(correlation_router)
api_v1_router.include_router(enrichment_router)
api_v1_router.include_router(timeline_router)
api_v1_router.include_router(playbooks_router)
api_v1_router.include_router(audit_router)
api_v1_router.include_router(workers_router)
