from __future__ import annotations

from collections.abc import Callable
import inspect
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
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
# Helpers
# ---------------------------------------------------------


def _to_json_safe(value: Any) -> Any:
    """Recursively convert Path/set/tuple/Pydantic values into PostgreSQL JSONB-safe types."""
    if hasattr(value, "model_dump"):
        return _to_json_safe(value.model_dump(mode="json"))
    if isinstance(value, Path):
        return _to_json_safe(str(value))
    if isinstance(value, str):
        return (
            value.replace("\x00", "")
            .encode("utf-8", errors="replace")
            .decode("utf-8")
        )
    if isinstance(value, dict):
        return {str(_to_json_safe(k)): _to_json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_to_json_safe(item) for item in value]
    return value


def _sanitize_slug(raw_name: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", raw_name).strip("._-")
    return slug[:120] if slug else "repository"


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
        except RepositoryIngestionError:
            raise
        except Exception as exc:
            raise RepositoryIngestionError(
                f"Failed to ingest uploaded ZIP archive '{original_filename}': {exc}"
            ) from exc

        try:
            return self._persist_repository(
                db,
                project=project,
                name=derived_name,
                source_type="git_url",
                source_url=request.source_url,
                default_branch=ingestion_info.get("default_branch") or request.branch,
                ingestion_info=ingestion_info,
            )
        except Exception:
            storage_path = ingestion_info.get("storage_path")
            if storage_path:
                resolved = Path(str(storage_path)).resolve()
                allowed_root = self._settings.repository_storage_path.resolve()
                if resolved.is_relative_to(allowed_root) and resolved != allowed_root:
                    shutil.rmtree(resolved, ignore_errors=True)
            raise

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
        except RepositoryIngestionError:
            raise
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
            if (
                resolved_storage.is_relative_to(allowed_root)
                and resolved_storage != allowed_root
            ):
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

        metadata_summary = _to_json_safe(
            dict(ingestion_info.get("metadata_summary") or {})
        )

        primary_language = (
            ingestion_info.get("primary_language")
            or metadata_summary.get("primary_language")
        )
        if not primary_language:
            languages = metadata_summary.get("languages")
            if isinstance(languages, dict) and languages:
                primary_language = max(
                    languages.items(),
                    key=lambda kv: int(kv[1]) if isinstance(kv[1], (int, float)) else 0,
                )[0]
            elif isinstance(languages, list) and languages:
                primary_language = str(languages[0])

        total_files = int(
            ingestion_info.get("total_files")
            or metadata_summary.get("total_files")
            or metadata_summary.get("file_count")
            or 0
        )

        raw_frameworks = (
            ingestion_info.get("test_frameworks")
            or metadata_summary.get("test_frameworks")
            or metadata_summary.get("detected_test_frameworks")
            or []
        )
        test_frameworks = [str(fw) for fw in raw_frameworks]

        if "has_tests" in ingestion_info:
            has_tests = bool(ingestion_info["has_tests"])
        elif "has_tests" in metadata_summary:
            has_tests = bool(metadata_summary["has_tests"])
        elif "tests_detected" in metadata_summary:
            has_tests = bool(metadata_summary["tests_detected"])
        else:
            has_tests = bool(test_frameworks)

        repo = Repository(
            project_id=project.id,
            name=name,
            source_type=source_type,
            source_url=source_url,
            storage_path=storage_path,
            default_branch=default_branch,
            primary_language=str(primary_language) if primary_language else None,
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

        # 1) Direct byte-ingestion adapters (e.g., custom stubs or future methods)
        for method_name in ("ingest_zip_bytes", "ingest_zip"):
            fn: Callable[..., Any] | None = getattr(tool, method_name, None)
            if callable(fn):
                result = fn(
                    zip_bytes=zip_bytes,
                    filename=original_filename,
                    repo_name=repo_name,
                )
                return self._normalize_ingestion_result(result)

        # 2) File-based RepositoryTool.extract_zip_archive(...)
        extract_fn: Callable[..., Any] | None = getattr(
            tool, "extract_zip_archive", None
        )
        if not callable(extract_fn):
            raise RepositoryIngestionError(
                "Configured RepositoryTool does not expose a ZIP ingestion method."
            )

        storage_root = self._settings.repository_storage_path
        storage_root.mkdir(parents=True, exist_ok=True)
        unique_slug = f"{_sanitize_slug(repo_name)}_{uuid.uuid4().hex[:8]}"
        dest_dir = storage_root / unique_slug

        with tempfile.TemporaryDirectory(prefix="codeguard_upload_") as tmp_dir:
            safe_zip_name = Path(original_filename).name or "repository.zip"
            if not safe_zip_name.lower().endswith(".zip"):
                safe_zip_name = f"{safe_zip_name}.zip"
            temp_zip_path = Path(tmp_dir) / safe_zip_name
            temp_zip_path.write_bytes(zip_bytes)

            result = self._call_extract_zip_archive(
                extract_fn,
                zip_path=temp_zip_path,
                dest_dir=dest_dir,
                unique_slug=unique_slug,
                original_filename=original_filename,
            )

        return self._normalize_ingestion_result(result, fallback_storage=dest_dir)

    @staticmethod
    def _call_extract_zip_archive(
        extract_fn: Callable[..., Any],
        *,
        zip_path: Path,
        dest_dir: Path,
        unique_slug: str,
        original_filename: str,
    ) -> Any:
        sig = inspect.signature(extract_fn)
        pos_args: list[Any] = []
        kwargs: dict[str, Any] = {}
        used_zip = False
        used_dest = False

        for param in sig.parameters.values():
            if param.kind in (
                inspect.Parameter.VAR_POSITIONAL,
                inspect.Parameter.VAR_KEYWORD,
            ):
                continue

            name_lower = param.name.lower()
            value: Any = inspect.Parameter.empty

            if name_lower in {
                "zip_path",
                "archive_path",
                "zip_file_path",
                "source_path",
                "source_zip",
                "file_path",
                "archive",
                "path",
            } or ("zip" in name_lower and "bytes" not in name_lower):
                value = zip_path
                used_zip = True
            elif name_lower in {
                "destination_dir",
                "destination_path",
                "destination",
                "target_dir",
                "target_path",
                "dest_dir",
                "output_dir",
                "extract_dir",
                "extract_to",
                "repository_dir",
            } or "dir" in name_lower:
                value = dest_dir
                used_dest = True
            elif name_lower in {
                "repo_name",
                "repository_name",
                "destination_name",
                "target_name",
                "name",
                "slug",
            }:
                value = unique_slug
                used_dest = True
            elif name_lower in {"filename", "original_filename"}:
                value = original_filename
            elif param.default is inspect.Parameter.empty:
                if not used_zip:
                    value = zip_path
                    used_zip = True
                elif not used_dest:
                    value = dest_dir
                    used_dest = True

            if value is not inspect.Parameter.empty:
                if param.kind == inspect.Parameter.POSITIONAL_ONLY:
                    pos_args.append(value)
                else:
                    kwargs[param.name] = value

        return extract_fn(*pos_args, **kwargs)

    @staticmethod
    def _build_safe_git_env() -> dict[str, str]:
        """
        Build a secret-free environment for git subprocesses while preserving
        essential OS variables (e.g., SystemRoot on Windows) required by
        Winsock/libcurl for DNS resolution (getaddrinfo).
        """
        allowed_os_keys = (
            "PATH",
            "SYSTEMROOT",
            "SystemRoot",
            "WINDIR",
            "windir",
            "COMSPEC",
            "ComSpec",
            "TEMP",
            "TMP",
            "USERPROFILE",
            "HOME",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
        )
        safe_env: dict[str, str] = {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ASKPASS": "echo",
            "GCM_INTERACTIVE": "never",
        }
        for key in allowed_os_keys:
            val = os.environ.get(key)
            if val:
                safe_env[key] = val
        return safe_env

    def _invoke_git_ingestion(
        self,
        *,
        source_url: str,
        branch: str | None,
        repo_name: str,
    ) -> dict[str, Any]:
        storage_root = self._settings.repository_storage_path
        storage_root.mkdir(parents=True, exist_ok=True)
        unique_slug = f"{_sanitize_slug(repo_name)}_{uuid.uuid4().hex[:8]}"
        dest_dir = storage_root / unique_slug

        cmd = [
            "git",
            "-c",
            "core.longpaths=true",
            "clone",
            "--depth",
            "1",
            "--single-branch",
        ]
        if branch:
            cmd.extend(["--branch", branch])
        cmd.extend(["--", source_url, str(dest_dir)])

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
                env=self._build_safe_git_env(),
            )
        except FileNotFoundError as exc:
            raise RepositoryIngestionError(
                "Git executable was not found on the server PATH."
            ) from exc
        except subprocess.TimeoutExpired as exc:
            _rmtree_force(dest_dir)
            raise RepositoryIngestionError(
                "Git clone timed out after 120 seconds."
            ) from exc

        if proc.returncode != 0 or not dest_dir.exists():
            _rmtree_force(dest_dir)
            stderr_msg = (proc.stderr or proc.stdout or "").strip()
            raise RepositoryIngestionError(
                f"Git clone failed: {stderr_msg or f'exit code {proc.returncode}'}"
            )

        return self._normalize_ingestion_result(dest_dir, fallback_storage=dest_dir)
    
    def _normalize_ingestion_result(
        self,
        raw: Any,
        *,
        fallback_storage: Path | None = None,
    ) -> dict[str, Any]:
        if raw is None:
            data: dict[str, Any] = {}
        elif hasattr(raw, "model_dump"):
            data = _to_json_safe(raw.model_dump(mode="json"))
        elif isinstance(raw, dict):
            data = _to_json_safe(dict(raw))
        elif isinstance(raw, (Path, str)):
            data = {"storage_path": str(raw)}
        else:
            raise RepositoryIngestionError(
                f"Unexpected RepositoryTool return type: {type(raw).__name__}"
            )

        storage_path = (
            data.get("storage_path")
            or data.get("repository_path")
            or data.get("root_path")
            or data.get("extracted_path")
            or (str(fallback_storage) if fallback_storage and fallback_storage.exists() else None)
        )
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
                    data["metadata_summary"] = _to_json_safe(meta)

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

    def _rmtree_force(path: Path) -> None:
        """Remove a directory tree reliably on Windows (handles read-only .git files and >260 char paths)."""
        import os
        import stat

        if not path.exists():
            return

        target: str | Path = path
        if os.name == "nt":
            resolved = str(path.resolve())
            if not resolved.startswith("\\\\?\\"):
                target = f"\\\\?\\{resolved}"

        def _on_error(func: Any, p: str, _exc_info: Any) -> None:
            try:
                os.chmod(p, stat.S_IWRITE)
                func(p)
            except OSError:
                pass

        shutil.rmtree(target, onerror=_on_error)