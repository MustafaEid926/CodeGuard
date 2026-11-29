from fastapi import APIRouter

from app.controllers.finding_controller import router as finding_router
from app.controllers.patch_controller import router as patch_router
from app.controllers.report_controller import router as report_router
from app.controllers.repository_controller import router as repository_router
from app.controllers.scan_controller import router as scan_router

api_router = APIRouter()
api_router.include_router(repository_router)
api_router.include_router(scan_router)
api_router.include_router(finding_router)
api_router.include_router(patch_router)
api_router.include_router(report_router)

__all__ = [
    "api_router",
    "finding_router",
    "patch_router",
    "report_router",
    "repository_router",
    "scan_router",
]