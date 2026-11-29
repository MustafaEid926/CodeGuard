from __future__ import annotations

from functools import lru_cache
import uuid

from fastapi import APIRouter, Depends, Query
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.common_schema import PaginatedResponse
from app.schemas.report_schema import (
    ReportDetailResponse,
    ReportSummaryResponse,
)
from app.services import ReportService


router = APIRouter(prefix="/reports", tags=["Reports"])


@lru_cache(maxsize=1)
def get_report_service() -> ReportService:
    """FastAPI dependency returning the configured ReportService."""
    return ReportService()


@router.get(
    "",
    response_model=PaginatedResponse[ReportSummaryResponse],
    summary="List persisted security assessment reports",
)
def list_reports(
    validation_status: str | None = Query(default=None),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    service: ReportService = Depends(get_report_service),
) -> PaginatedResponse[ReportSummaryResponse]:
    items, total = service.list_reports(
        db,
        validation_status=validation_status,
        limit=limit,
        offset=offset,
    )
    return PaginatedResponse[ReportSummaryResponse](
        items=[ReportSummaryResponse.model_validate(r) for r in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/scans/{scan_id}",
    response_model=ReportDetailResponse,
    summary="Get complete evidence-based security report for a scan",
)
def get_report_by_scan(
    scan_id: uuid.UUID,
    db: Session = Depends(get_db),
    service: ReportService = Depends(get_report_service),
) -> ReportDetailResponse:
    return service.build_report_detail(db, scan_id)


@router.get(
    "/scans/{scan_id}/export",
    response_class=PlainTextResponse,
    summary="Export security assessment report as downloadable Markdown",
)
def export_report_markdown(
    scan_id: uuid.UUID,
    db: Session = Depends(get_db),
    service: ReportService = Depends(get_report_service),
) -> PlainTextResponse:
    markdown_content = service.export_report_markdown(db, scan_id)
    return PlainTextResponse(
        content=markdown_content,
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="codeguard-report-{scan_id}.md"'
        },
    )


@router.get(
    "/{report_id}",
    response_model=ReportSummaryResponse,
    summary="Get security report summary by report ID",
)
def get_report_by_id(
    report_id: uuid.UUID,
    db: Session = Depends(get_db),
    service: ReportService = Depends(get_report_service),
) -> ReportSummaryResponse:
    report = service.get_report_by_id(db, report_id)
    return ReportSummaryResponse.model_validate(report)