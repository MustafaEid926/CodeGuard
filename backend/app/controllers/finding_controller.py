from __future__ import annotations

from functools import lru_cache
from typing import Any
import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.common_schema import PaginatedResponse
from app.schemas.vulnerability_schema import (
    VulnerabilityDetailResponse,
    VulnerabilityStatusUpdateRequest,
    VulnerabilitySummaryResponse,
)
from app.services import FindingService


router = APIRouter(prefix="/findings", tags=["Findings"])


@lru_cache(maxsize=1)
def get_finding_service() -> FindingService:
    """FastAPI dependency returning the configured FindingService."""
    return FindingService()


@router.get(
    "",
    response_model=PaginatedResponse[VulnerabilitySummaryResponse],
    summary="List security findings with optional scan, severity, and triage filters",
)
def list_findings(
    scan_id: uuid.UUID | None = Query(default=None),
    severity: str | None = Query(default=None),
    finding_status: str | None = Query(default=None, alias="status"),
    include_false_positives: bool = Query(default=True),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    service: FindingService = Depends(get_finding_service),
) -> PaginatedResponse[VulnerabilitySummaryResponse]:
    items, total = service.list_findings(
        db,
        scan_id=scan_id,
        severity=severity,
        status=finding_status,
        include_false_positives=include_false_positives,
        limit=limit,
        offset=offset,
    )
    return PaginatedResponse[VulnerabilitySummaryResponse](
        items=[VulnerabilitySummaryResponse.model_validate(f) for f in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/scans/{scan_id}/summary",
    response_model=dict[str, Any],
    summary="Get severity and triage counts for a scan",
)
def get_scan_findings_summary(
    scan_id: uuid.UUID,
    db: Session = Depends(get_db),
    service: FindingService = Depends(get_finding_service),
) -> dict[str, Any]:
    return service.summarize_scan_findings(db, scan_id)


@router.get(
    "/{finding_id}",
    response_model=VulnerabilityDetailResponse,
    summary="Get full finding evidence and AI contextual analysis",
)
def get_finding(
    finding_id: uuid.UUID,
    db: Session = Depends(get_db),
    service: FindingService = Depends(get_finding_service),
) -> VulnerabilityDetailResponse:
    finding = service.get_finding(db, finding_id)
    return VulnerabilityDetailResponse.model_validate(finding)


@router.patch(
    "/{finding_id}/status",
    response_model=VulnerabilityDetailResponse,
    summary="Update triage status of a security finding",
)
def update_finding_status(
    finding_id: uuid.UUID,
    request: VulnerabilityStatusUpdateRequest,
    db: Session = Depends(get_db),
    service: FindingService = Depends(get_finding_service),
) -> VulnerabilityDetailResponse:
    finding = service.update_finding_status(db, finding_id, request=request)
    db.commit()
    return VulnerabilityDetailResponse.model_validate(finding)