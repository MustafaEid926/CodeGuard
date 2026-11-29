from __future__ import annotations

from functools import lru_cache
import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.common_schema import PaginatedResponse
from app.schemas.patch_schema import (
    PatchDetailResponse,
    PatchReviewRequest,
    PatchSummaryResponse,
)
from app.services import PatchService


router = APIRouter(prefix="/patches", tags=["Patches"])


@lru_cache(maxsize=1)
def get_patch_service() -> PatchService:
    """FastAPI dependency returning the configured PatchService."""
    return PatchService()


@router.get(
    "",
    response_model=PaginatedResponse[PatchSummaryResponse],
    summary="List generated security patches",
)
def list_patches(
    scan_id: uuid.UUID | None = Query(default=None),
    vulnerability_id: uuid.UUID | None = Query(default=None),
    review_status: str | None = Query(default=None),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    service: PatchService = Depends(get_patch_service),
) -> PaginatedResponse[PatchSummaryResponse]:
    items, total = service.list_patches(
        db,
        scan_id=scan_id,
        vulnerability_id=vulnerability_id,
        review_status=review_status,
        limit=limit,
        offset=offset,
    )
    return PaginatedResponse[PatchSummaryResponse](
        items=[PatchSummaryResponse.model_validate(p) for p in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{patch_id}",
    response_model=PatchDetailResponse,
    summary="Inspect unified diff, explanation, and citations for a patch",
)
def get_patch(
    patch_id: uuid.UUID,
    db: Session = Depends(get_db),
    service: PatchService = Depends(get_patch_service),
) -> PatchDetailResponse:
    patch = service.get_patch(db, patch_id)
    return PatchDetailResponse.model_validate(patch)


@router.post(
    "/{patch_id}/review",
    response_model=PatchDetailResponse,
    summary="Record a Human-in-the-Loop approval or rejection decision",
)
def review_patch(
    patch_id: uuid.UUID,
    request: PatchReviewRequest,
    db: Session = Depends(get_db),
    service: PatchService = Depends(get_patch_service),
) -> PatchDetailResponse:
    patch = service.review_patch(db, patch_id, request=request)
    db.commit()
    return PatchDetailResponse.model_validate(patch)