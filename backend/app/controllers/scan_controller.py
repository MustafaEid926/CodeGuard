from __future__ import annotations

from functools import lru_cache
import uuid

from fastapi import APIRouter, BackgroundTasks, Depends, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.models.patch import Patch
from app.models.report import Report
from app.models.scan import Scan
from app.models.vulnerability import Vulnerability
from app.schemas.common_schema import PaginatedResponse
from app.schemas.scan_schema import (
    ScanCreateRequest,
    ScanDetailResponse,
    ScanSummaryResponse,
)
from app.services import ScanService


router = APIRouter(prefix="/scans", tags=["Scans"])


@lru_cache(maxsize=1)
def get_scan_service() -> ScanService:
    """FastAPI dependency returning the configured ScanService."""
    return ScanService()


def _to_scan_detail(db: Session, scan: Scan) -> ScanDetailResponse:
    vuln_count = int(
        db.execute(
            select(func.count())
            .select_from(Vulnerability)
            .where(Vulnerability.scan_id == scan.id)
        ).scalar_one()
        or 0
    )
    patch_count = int(
        db.execute(
            select(func.count())
            .select_from(Patch)
            .where(Patch.scan_id == scan.id)
        ).scalar_one()
        or 0
    )
    report_exists = (
        db.execute(
            select(Report.id).where(Report.scan_id == scan.id)
        ).scalar_one_or_none()
        is not None
    )

    detail = ScanDetailResponse.model_validate(scan)
    detail.vulnerabilities_count = vuln_count
    detail.patches_count = patch_count
    detail.has_report = report_exists
    return detail


@router.post(
    "",
    response_model=ScanDetailResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Trigger an asynchronous CodeGuard security scan & remediation run",
)
def create_scan(
    request: ScanCreateRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    service: ScanService = Depends(get_scan_service),
) -> ScanDetailResponse:
    scan = service.create_scan(db, request=request)
    db.commit()

    background_tasks.add_task(service.execute_scan_background, scan.id)
    return _to_scan_detail(db, scan)


@router.get(
    "",
    response_model=PaginatedResponse[ScanSummaryResponse],
    summary="List security scans",
)
def list_scans(
    repository_id: uuid.UUID | None = Query(default=None),
    scan_status: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    service: ScanService = Depends(get_scan_service),
) -> PaginatedResponse[ScanSummaryResponse]:
    items, total = service.list_scans(
        db,
        repository_id=repository_id,
        status=scan_status,
        limit=limit,
        offset=offset,
    )
    return PaginatedResponse[ScanSummaryResponse](
        items=[ScanSummaryResponse.model_validate(s) for s in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{scan_id}",
    response_model=ScanDetailResponse,
    summary="Get security scan status and telemetry",
)
def get_scan(
    scan_id: uuid.UUID,
    db: Session = Depends(get_db),
    service: ScanService = Depends(get_scan_service),
) -> ScanDetailResponse:
    scan = service.get_scan(db, scan_id)
    return _to_scan_detail(db, scan)


@router.post(
    "/{scan_id}/cancel",
    response_model=ScanDetailResponse,
    summary="Cancel an in-progress or pending security scan",
)
def cancel_scan(
    scan_id: uuid.UUID,
    db: Session = Depends(get_db),
    service: ScanService = Depends(get_scan_service),
) -> ScanDetailResponse:
    scan = service.cancel_scan(db, scan_id)
    db.commit()
    return _to_scan_detail(db, scan)