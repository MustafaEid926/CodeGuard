from __future__ import annotations

from functools import lru_cache
import uuid

from fastapi import APIRouter, Depends, File, Form, Query, Response, UploadFile, status
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.common_schema import PaginatedResponse
from app.schemas.repository_schema import (
    RepositoryDetailResponse,
    RepositoryGitImportRequest,
    RepositorySummaryResponse,
    RepositoryZipUploadMeta,
)
from app.services import RepositoryService, RepositoryValidationError


router = APIRouter(prefix="/repositories", tags=["Repositories"])


@lru_cache(maxsize=1)
def get_repository_service() -> RepositoryService:
    """FastAPI dependency returning the configured RepositoryService."""
    return RepositoryService()


@router.post(
    "/upload",
    response_model=RepositoryDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload and ingest a ZIP source code archive",
)
async def upload_repository_zip(
    project_id: uuid.UUID = Form(...),
    name: str | None = Form(default=None),
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    service: RepositoryService = Depends(get_repository_service),
) -> RepositoryDetailResponse:
    filename = (file.filename or "repository.zip").strip()
    if not filename.lower().endswith(".zip"):
        raise RepositoryValidationError(
            "Only '.zip' archive files are accepted for repository upload."
        )

    meta = RepositoryZipUploadMeta(project_id=project_id, name=name)
    zip_bytes = await file.read()

    repo = service.ingest_zip_upload(
        db,
        meta=meta,
        zip_bytes=zip_bytes,
        original_filename=filename,
    )
    db.commit()
    return RepositoryDetailResponse.model_validate(repo)


@router.post(
    "/import-git",
    response_model=RepositoryDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Import and shallow-clone a public HTTPS Git repository",
)
def import_git_repository(
    request: RepositoryGitImportRequest,
    db: Session = Depends(get_db),
    service: RepositoryService = Depends(get_repository_service),
) -> RepositoryDetailResponse:
    repo = service.import_git_repository(db, request=request)
    db.commit()
    return RepositoryDetailResponse.model_validate(repo)


@router.get(
    "",
    response_model=PaginatedResponse[RepositorySummaryResponse],
    summary="List ingested repositories",
)
def list_repositories(
    project_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    service: RepositoryService = Depends(get_repository_service),
) -> PaginatedResponse[RepositorySummaryResponse]:
    items, total = service.list_repositories(
        db,
        project_id=project_id,
        limit=limit,
        offset=offset,
    )
    return PaginatedResponse[RepositorySummaryResponse](
        items=[RepositorySummaryResponse.model_validate(r) for r in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{repository_id}",
    response_model=RepositoryDetailResponse,
    summary="Get repository details and extracted metadata",
)
def get_repository(
    repository_id: uuid.UUID,
    db: Session = Depends(get_db),
    service: RepositoryService = Depends(get_repository_service),
) -> RepositoryDetailResponse:
    repo = service.get_repository(db, repository_id)
    return RepositoryDetailResponse.model_validate(repo)


@router.delete(
    "/{repository_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete an ingested repository and its associated scans",
)
def delete_repository(
    repository_id: uuid.UUID,
    db: Session = Depends(get_db),
    service: RepositoryService = Depends(get_repository_service),
) -> Response:
    service.delete_repository(db, repository_id)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)