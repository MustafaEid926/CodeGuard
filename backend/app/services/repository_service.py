from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
import shutil
from typing import Any
import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.models.project import Project
from app.models.repository import Repository
from app.schemas.repository_schema import (
    RepositoryGitImportRequest,
    RepositoryZipUploadMeta,
)
from app.tools.repository_tool import RepositoryTool, RepositoryToolError


# ---------------------------------------------------------
# Service Exceptions
# ---------------------------------------------------------


class RepositoryServiceError(Exception):
    """Base exception for RepositoryService domain operations."""


class RepositoryNotFoundError(RepositoryServiceError):
    """Raised when a requested repository or parent project does not exist."""


class RepositoryValidationError(RepositoryServiceError):
    """Raised when repository upload/import inputs violate safety constraints."""


class RepositoryIngestionError(RepositoryServiceError):
    """Raised when ZIP extraction, Git cloning, or metadata inspection fails."""


# ---------------------------------------------------------
# Repository Service
# ---------------------------------------------------------


class RepositoryService:
    """
    Coordinates safe repository ingestion (ZIP upload or HTTPS Git clone),
    structural metadata extraction via RepositoryTool, and persistence in
    PostgreSQL (Blueprint Sections 6.2, 8.1, and 15).

    Security guarantees:
    - Verifies parent Project existence before ingesting any source code.
    - Enforces bounded archive size checks before invoking RepositoryTool.
    - Stores repositories in immutable storage paths; scans never mutate them.
    """

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        repository_tool: RepositoryTool | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._repository_tool = repository_tool or RepositoryTool(
            settings=self._settings
        )

    @property
    def repository_tool(self) -> RepositoryTool:
        return self._repository_tool

    # ---------------------------------------------------------
    # Ingestion Operations
    # ---------------------------------------------------------

    def ingest_zip_upload(
        self,
        db: Session,
        *,
        meta: RepositoryZipUploadMeta,
        zip_bytes: bytes,
        original_filename: str = "repository.zip",
    ) -> Repository:
        """
        Validate, extract, inspect, and persist an uploaded ZIP repository.
        """
        project = self._get_project_or_raise(db, meta.project_id)

        if not zip_bytes:
            raise RepositoryValidationError("Uploaded ZIP archive is empty.")

        max_bytes = self._settings.max_upload_size_mb * 1024 * 1024
        if len(zip_bytes) > max_bytes:
            raise RepositoryValidationError(
                f"Uploaded ZIP archive exceeds maximum allowed size of "
                f"{self._settings.max_upload_size_mb} MB."
            )

        derived_name = meta.name or self._derive_name_from_filename(original_filename)

        try:
            ingestion_info = self._invoke_zip_ingestion(
                zip_bytes=zip_bytes,
                original_filename=original_filename,
                repo_name=derived_name,
            )
        except RepositoryToolError as exc:
            raise RepositoryIngestionError(str(exc)) from exc
        except Exception as exc:
            raise RepositoryIngestionError(
                f"Failed to ingest uploaded ZIP archive '{original_filename}': {exc}"
            ) from exc

        return self._persist_repository(
            db,
            project=project,
            name=derived_name,
            source_type="zip_upload",
            source_url=None,
            default_branch=None,
            ingestion_info=ingestion_info,
        )

    def import_git_repository(
        self,
        db: Session,
        *,
        request: RepositoryGitImportRequest,
    ) -> Repository:
        """
        Safely shallow-clone an HTTPS Git repository, inspect its structure,
        and persist its metadata in PostgreSQL.
        """
        project = self._get_project_or_raise(db, request.project_id)
        derived_name = request.name or self._derive_name_from_url(request.source_url)

        try:
            ingestion_info = self._invoke_git_ingestion(
                source_url=request.source_url,
                branch=request.branch,
                repo_name=derived_name,
            )
        except RepositoryToolError as exc:
            raise RepositoryIngestionError(str(exc)) from exc
        except Exception as exc:
            raise RepositoryIngestionError(
                f"Failed to clone Git repository '{request.source_url}': {exc}"
            ) from exc

        return self._persist_repository(
            db,
            project=project,
            name=derived_name,
            source_type="git_url",
            source_url=request.source_url,
            default_branch=ingestion_info.get("default_branch") or request.branch,
            ingestion_info=ingestion_info,
        )

    # ---------------------------------------------------------
    # Query & Lifecycle Operations
    # ---------------------------------------------------------

    def get_repository(
        self,
        db: Session,
        repository_id: uuid.UUID,
    ) -> Repository:
        """Retrieve a single Repository by UUID or raise RepositoryNotFoundError."""
        repo = db.get(Repository, repository_id)
        if repo is None:
            raise RepositoryNotFoundError(
                f"Repository '{repository_id}' was not found."
            )
        return repo

    def list_repositories(
        self,
        db: Session,
        *,
        project_id: uuid.UUID | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> tuple[list[Repository], int]:
        """Return a paginated list of repositories and the total matching count."""
        base_stmt = select(Repository)
        count_stmt = select(func.count()).select_from(Repository)

        if project_id is not None:
            base_stmt = base_stmt.where(Repository.project_id == project_id)
            count_stmt = count_stmt.where(Repository.project_id == project_id)

        total = int(db.execute(count_stmt).scalar_one() or 0)
        items = list(
            db.execute(
                base_stmt.order_by(Repository.created_at.desc())
                .limit(limit)
                .offset(offset)
            )
            .scalars()
            .all()
        )
        return items, total

    def delete_repository(
        self,
        db: Session,
        repository_id: uuid.UUID,
        *,
        remove_storage_files: bool = True,
    ) -> None:
        """
        Delete a repository record (cascading scans/findings/patches/reports)
        and optionally clean up its stored directory on disk.
        """
        repo = self.get_repository(db, repository_id)
        storage_path = Path(repo.storage_path)

        db.delete(repo)
        db.flush()

        if remove_storage_files and storage_path.exists():
            resolved_storage = storage_path.resolve()
            allowed_root = self._settings.repository_storage_path.resolve()
            if resolved_storage.is_relative_to(allowed_root) and resolved_storage != allowed_root:
                shutil.rmtree(resolved_storage, ignore_errors=True)

    # ---------------------------------------------------------
    # Internal Persistence & Tool Adapter Helpers
    # ---------------------------------------------------------

    @staticmethod
    def _get_project_or_raise(db: Session, project_id: uuid.UUID) -> Project:
        project = db.get(Project, project_id)
        if project is None:
            raise RepositoryNotFoundError(f"Project '{project_id}' was not found.")
        return project

    def _persist_repository(
        self,
        db: Session,
        *,
        project: Project,
        name: str,
        source_type: str,
        source_url: str | None,
        default_branch: str | None,
        ingestion_info: dict[str, Any],
    ) -> Repository:
        storage_path = str(ingestion_info.get("storage_path", "")).strip()
        if not storage_path:
            raise RepositoryIngestionError(
                "RepositoryTool did not return a valid storage_path."
            )

        metadata_summary = dict(ingestion_info.get("metadata_summary") or {})
        primary_language = (
            ingestion_info.get("primary_language")
            or metadata_summary.get("primary_language")
        )
        total_files = int(
            ingestion_info.get("total_files")
            or metadata_summary.get("total_files")
            or 0
        )
        has_tests = bool(
            ingestion_info.get("has_tests")
            if "has_tests" in ingestion_info
            else metadata_summary.get("has_tests", False)
        )
        raw_frameworks = (
            ingestion_info.get("test_frameworks")
            or metadata_summary.get("test_frameworks")
            or []
        )
        test_frameworks = [str(fw) for fw in raw_frameworks]

        repo = Repository(
            project_id=project.id,
            name=name,
            source_type=source_type,
            source_url=source_url,
            storage_path=storage_path,
            default_branch=default_branch,
            primary_language=primary_language,
            total_files=total_files,
            has_tests=has_tests,
            test_frameworks=test_frameworks,
            metadata_summary=metadata_summary,
        )
        db.add(repo)
        db.flush()
        db.refresh(repo)
        return repo

    def _invoke_zip_ingestion(
        self,
        *,
        zip_bytes: bytes,
        original_filename: str,
        repo_name: str,
    ) -> dict[str, Any]:
        tool = self._repository_tool
        for method_name in ("ingest_zip_bytes", "ingest_zip", "extract_zip_archive"):
            fn: Callable[..., Any] | None = getattr(tool, method_name, None)
            if callable(fn):
                result = fn(
                    zip_bytes=zip_bytes,
                    filename=original_filename,
                    repo_name=repo_name,
                )
                return self._normalize_ingestion_result(result)

        raise RepositoryIngestionError(
            "Configured RepositoryTool does not expose a ZIP ingestion method."
        )

    def _invoke_git_ingestion(
        self,
        *,
        source_url: str,
        branch: str | None,
        repo_name: str,
    ) -> dict[str, Any]:
        tool = self._repository_tool
        for method_name in ("clone_git_repository", "ingest_git_url", "clone_repository"):
            fn: Callable[..., Any] | None = getattr(tool, method_name, None)
            if callable(fn):
                result = fn(
                    repo_url=source_url,
                    branch=branch,
                    repo_name=repo_name,
                )
                return self._normalize_ingestion_result(result)

        raise RepositoryIngestionError(
            "Configured RepositoryTool does not expose a Git clone ingestion method."
        )

    def _normalize_ingestion_result(self, raw: Any) -> dict[str, Any]:
        if hasattr(raw, "model_dump"):
            data = raw.model_dump()
        elif isinstance(raw, dict):
            data = dict(raw)
        elif isinstance(raw, Path):
            data = {"storage_path": str(raw)}
        else:
            raise RepositoryIngestionError(
                f"Unexpected RepositoryTool return type: {type(raw).__name__}"
            )

        storage_path = data.get("storage_path") or data.get("repository_path")
        if storage_path:
            data["storage_path"] = str(storage_path)
            if "metadata_summary" not in data:
                inspect_fn = getattr(
                    self._repository_tool,
                    "inspect_repository",
                    None,
                ) or getattr(
                    self._repository_tool,
                    "extract_repository_metadata",
                    None,
                )
                if callable(inspect_fn):
                    meta = inspect_fn(Path(storage_path))
                    data["metadata_summary"] = (
                        meta.model_dump() if hasattr(meta, "model_dump") else dict(meta)
                    )

        return data

    @staticmethod
    def _derive_name_from_filename(filename: str) -> str:
        stem = Path(filename).stem.strip()
        return stem[:200] if stem else f"repo-{uuid.uuid4().hex[:8]}"

    @staticmethod
    def _derive_name_from_url(source_url: str) -> str:
        tail = source_url.rstrip("/").rsplit("/", maxsplit=1)[-1]
        if tail.endswith(".git"):
            tail = tail[:-4]
        cleaned = tail.strip()
        return cleaned[:200] if cleaned else f"repo-{uuid.uuid4().hex[:8]}"