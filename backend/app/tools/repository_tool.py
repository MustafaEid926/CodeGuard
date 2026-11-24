from collections import Counter
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import shutil
import stat
from typing import Final
import uuid
import zipfile

from pydantic import BaseModel, ConfigDict, Field

from app.core.config import Settings, get_settings


# ---------------------------------------------------------
# Constants
# ---------------------------------------------------------

IGNORED_DIRECTORIES: Final[frozenset[str]] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        "dist",
        "build",
        ".next",
        ".nuxt",
        "coverage",
        ".idea",
        ".vscode",
        "target",
        "vendor",
    }
)

EXTENSION_TO_LANGUAGE: Final[dict[str, str]] = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".go": "go",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".cs": "csharp",
    ".php": "php",
    ".rb": "ruby",
    ".kt": "kotlin",
    ".swift": "swift",
    ".sql": "sql",
    ".sh": "shell",
    ".bash": "shell",
    ".html": "html",
    ".css": "css",
    ".scss": "scss",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".json": "json",
    ".xml": "xml",
    ".tf": "terraform",
}

SPECIAL_FILENAME_TO_LANGUAGE: Final[dict[str, str]] = {
    "dockerfile": "dockerfile",
    "makefile": "makefile",
}

DEFAULT_MAX_EXTRACTED_FILES: Final[int] = 10_000
DEFAULT_MAX_EXTRACTION_RATIO: Final[int] = 5
DEFAULT_MAX_FILE_READ_BYTES: Final[int] = 512 * 1024  # 512 KB
DEFAULT_MAX_TREE_ENTRIES: Final[int] = 500
STREAM_CHUNK_SIZE: Final[int] = 64 * 1024  # 64 KB


# ---------------------------------------------------------
# Exceptions
# ---------------------------------------------------------


class RepositoryToolError(Exception):
    """Base exception for repository tool operations."""


class RepositoryNotFoundError(RepositoryToolError):
    """Raised when a target repository directory does not exist."""


class PathTraversalError(RepositoryToolError):
    """Raised when a path escapes its allowed root directory."""


class UnsafeArchiveError(RepositoryToolError):
    """Raised when a ZIP archive violates security or size policies."""


class FileReadError(RepositoryToolError):
    """Raised when a file cannot be safely read as UTF-8 text."""


# ---------------------------------------------------------
# Structured Output Models
# ---------------------------------------------------------


class LanguageStats(BaseModel):
    """Detected programming language statistics within a repository."""

    model_config = ConfigDict(frozen=True)

    language: str
    file_count: int = Field(ge=1)
    percentage: float = Field(ge=0.0, le=100.0)


class RepositoryInspectionResult(BaseModel):
    """Structured metadata returned from inspecting a repository."""

    model_config = ConfigDict(frozen=True)

    root_path: str
    total_files: int = Field(ge=0)
    total_directories: int = Field(ge=0)
    total_size_bytes: int = Field(ge=0)
    detected_languages: list[LanguageStats]
    primary_language: str | None = None
    has_tests: bool = False
    test_frameworks: list[str] = Field(default_factory=list)
    file_tree: list[str] = Field(default_factory=list)
    tree_truncated: bool = False


class FileSnippetResult(BaseModel):
    """Controlled text slice read from a repository file."""

    model_config = ConfigDict(frozen=True)

    file_path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    total_lines: int = Field(ge=0)
    content: str


class ExtractedRepositoryResult(BaseModel):
    """Summary of a safely extracted repository ZIP archive."""

    model_config = ConfigDict(frozen=True)

    destination_path: str
    extracted_file_count: int = Field(ge=0)
    total_extracted_bytes: int = Field(ge=0)


# ---------------------------------------------------------
# Repository Tool
# ---------------------------------------------------------


class RepositoryTool:
    """
    Controlled repository inspection, archive extraction, file reading,
    and isolated temporary workspace management.

    Security guarantees:
    - All file paths are validated against their repository root.
    - Symlinks are never followed during inspection, extraction, or copying.
    - Original repositories are never modified in place.
    - ZIP extraction enforces size, file-count, and Zip Slip checks.
    """

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        temp_workspaces_root: Path | None = None,
        max_extracted_files: int = DEFAULT_MAX_EXTRACTED_FILES,
        max_extracted_size_bytes: int | None = None,
        max_file_read_bytes: int = DEFAULT_MAX_FILE_READ_BYTES,
    ) -> None:
        self._settings = settings or get_settings()
        self._storage_root = self._settings.repository_storage_path.resolve()
        self._temp_workspaces_root = (
            temp_workspaces_root.resolve()
            if temp_workspaces_root is not None
            else (self._storage_root / "_temp_workspaces").resolve()
        )
        self._max_upload_size_bytes = self._settings.max_upload_size_bytes
        self._max_extracted_files = max_extracted_files
        self._max_extracted_size_bytes = (
            max_extracted_size_bytes
            if max_extracted_size_bytes is not None
            else self._max_upload_size_bytes * DEFAULT_MAX_EXTRACTION_RATIO
        )
        self._max_file_read_bytes = max_file_read_bytes

    @property
    def temp_workspaces_root(self) -> Path:
        """Return the base directory used for isolated temporary workspaces."""
        return self._temp_workspaces_root

    # ---------------------------------------------------------
    # Path Validation
    # ---------------------------------------------------------

    def _validate_repository_root(self, repo_root: Path | str) -> Path:
        """Resolve and verify that the repository root exists and is a directory."""
        root = Path(repo_root)
        if not root.exists() or not root.is_dir():
            raise RepositoryNotFoundError(
                f"Repository directory does not exist: {repo_root}"
            )
        return root.resolve(strict=True)

    def resolve_safe_path(
        self,
        repo_root: Path | str,
        relative_path: Path | str,
        *,
        allow_root: bool = False,
    ) -> Path:
        """
        Resolve a path relative to repo_root and ensure it cannot escape
        the repository boundary via traversal or symlinks.
        """
        resolved_root = self._validate_repository_root(repo_root)
        raw_path = str(relative_path).strip()

        if not raw_path or "\x00" in raw_path:
            raise PathTraversalError("Invalid or empty relative path.")

        if PureWindowsPath(raw_path).drive:
            raise PathTraversalError(
                f"Drive-qualified paths are not permitted: {raw_path}"
            )

        normalized_rel = raw_path.replace("\\", "/")
        posix_rel = PurePosixPath(normalized_rel)

        if posix_rel.is_absolute():
            raise PathTraversalError(
                f"Absolute paths are not permitted: {raw_path}"
            )

        candidate = (resolved_root / Path(*posix_rel.parts)).resolve(strict=False)

        if not candidate.is_relative_to(resolved_root):
            raise PathTraversalError(
                f"Path escapes repository root: {relative_path}"
            )

        if candidate == resolved_root and not allow_root:
            raise PathTraversalError(
                "Target path must point to a resource inside the repository."
            )

        return candidate

    # ---------------------------------------------------------
    # Safe ZIP Extraction
    # ---------------------------------------------------------

    def extract_zip_archive(
        self,
        zip_path: Path | str,
        destination_dir: Path | str,
    ) -> ExtractedRepositoryResult:
        """
        Validate and extract a ZIP archive into an empty destination directory.

        Protects against:
        - Invalid or encrypted archives
        - Oversized uploads
        - Zip Slip path traversal
        - Symlinks and special filesystem entries
        - Zip bombs (checked via real streamed byte count, not archive headers)
        """
        archive_path = Path(zip_path)
        if not archive_path.exists() or not archive_path.is_file():
            raise UnsafeArchiveError(f"ZIP archive does not exist: {zip_path}")

        archive_size = archive_path.stat().st_size
        if archive_size > self._max_upload_size_bytes:
            raise UnsafeArchiveError(
                f"Archive size ({archive_size} bytes) exceeds limit "
                f"({self._max_upload_size_bytes} bytes)."
            )

        if not zipfile.is_zipfile(archive_path):
            raise UnsafeArchiveError("Provided file is not a valid ZIP archive.")

        dest_path = Path(destination_dir).resolve()
        existed_before = dest_path.exists()

        if existed_before:
            if not dest_path.is_dir():
                raise UnsafeArchiveError(
                    "Destination path exists and is not a directory."
                )
            if any(dest_path.iterdir()):
                raise UnsafeArchiveError(
                    "Destination directory must be empty before extraction."
                )
        else:
            dest_path.mkdir(parents=True, exist_ok=True)

        extracted_files = 0
        total_extracted_bytes = 0

        try:
            with zipfile.ZipFile(archive_path, mode="r") as zf:
                entries = zf.infolist()

                # Pre-validate all entries before writing anything to disk.
                validated_entries: list[tuple[zipfile.ZipInfo, Path]] = []
                file_counter = 0

                for info in entries:
                    target = self._validate_zip_entry(info, dest_path)
                    if not info.is_dir():
                        file_counter += 1
                        if file_counter > self._max_extracted_files:
                            raise UnsafeArchiveError(
                                f"Archive exceeds maximum file count "
                                f"({self._max_extracted_files})."
                            )
                    validated_entries.append((info, target))

                # Extract safely via bounded streaming.
                for info, target in validated_entries:
                    if info.is_dir():
                        target.mkdir(parents=True, exist_ok=True)
                        continue

                    target.parent.mkdir(parents=True, exist_ok=True)

                    with zf.open(info, mode="r") as src, target.open("wb") as dst:
                        while True:
                            chunk = src.read(STREAM_CHUNK_SIZE)
                            if not chunk:
                                break
                            total_extracted_bytes += len(chunk)
                            if total_extracted_bytes > self._max_extracted_size_bytes:
                                raise UnsafeArchiveError(
                                    "Extracted archive content exceeds maximum "
                                    f"allowed size ({self._max_extracted_size_bytes} bytes)."
                                )
                            dst.write(chunk)

                    extracted_files += 1

        except UnsafeArchiveError:
            self._cleanup_failed_extraction(dest_path, existed_before)
            raise
        except (zipfile.BadZipFile, OSError) as exc:
            self._cleanup_failed_extraction(dest_path, existed_before)
            raise UnsafeArchiveError(f"Failed to extract ZIP archive: {exc}") from exc

        return ExtractedRepositoryResult(
            destination_path=str(dest_path),
            extracted_file_count=extracted_files,
            total_extracted_bytes=total_extracted_bytes,
        )

    def _validate_zip_entry(
        self,
        info: zipfile.ZipInfo,
        dest_root: Path,
    ) -> Path:
        """Validate a single ZIP entry against Zip Slip, encryption, and symlinks."""
        if info.flag_bits & 0x1:
            raise UnsafeArchiveError(
                f"Encrypted archive entries are not supported: {info.filename}"
            )

        mode = info.external_attr >> 16
        if (
            stat.S_ISLNK(mode)
            or stat.S_ISFIFO(mode)
            or stat.S_ISBLK(mode)
            or stat.S_ISCHR(mode)
            or stat.S_ISSOCK(mode)
        ):
            raise UnsafeArchiveError(
                f"Unsupported special file or symlink in archive: {info.filename}"
            )

        raw_name = info.filename
        if not raw_name or "\x00" in raw_name:
            raise UnsafeArchiveError("Archive contains an invalid entry name.")

        if PureWindowsPath(raw_name).drive:
            raise UnsafeArchiveError(
                f"Drive-qualified path in archive: {raw_name}"
            )

        normalized = raw_name.replace("\\", "/")
        posix_path = PurePosixPath(normalized)

        if posix_path.is_absolute() or ".." in posix_path.parts:
            raise UnsafeArchiveError(
                f"Unsafe path traversal detected in archive entry: {raw_name}"
            )

        target = (dest_root / Path(*posix_path.parts)).resolve(strict=False)
        if not target.is_relative_to(dest_root):
            raise UnsafeArchiveError(
                f"Archive entry escapes destination directory: {raw_name}"
            )

        return target

    @staticmethod
    def _cleanup_failed_extraction(dest_path: Path, existed_before: bool) -> None:
        """Remove partially extracted artifacts after a failed extraction."""
        if not dest_path.exists():
            return
        if not existed_before:
            shutil.rmtree(dest_path, ignore_errors=True)
            return

        for child in dest_path.iterdir():
            if child.is_dir() and not child.is_symlink():
                shutil.rmtree(child, ignore_errors=True)
            else:
                child.unlink(missing_ok=True)

    # ---------------------------------------------------------
    # Repository Inspection
    # ---------------------------------------------------------

    def inspect_repository(
        self,
        repo_root: Path | str,
        *,
        max_tree_entries: int = DEFAULT_MAX_TREE_ENTRIES,
    ) -> RepositoryInspectionResult:
        """
        Inspect repository structure, size, programming languages, and test setup
        without executing any repository code or following symlinks.
        """
        resolved_root = self._validate_repository_root(repo_root)

        total_files = 0
        total_directories = 0
        total_size_bytes = 0
        language_counts: Counter[str] = Counter()
        file_tree: list[str] = []
        tree_truncated = False
        has_tests = False
        detected_frameworks: set[str] = set()

        for current_root, dirnames, filenames in os.walk(
            resolved_root,
            topdown=True,
            followlinks=False,
        ):
            current_path = Path(current_root)

            # Prune ignored directories and symlinked directories in place.
            kept_dirs: list[str] = []
            for dirname in sorted(dirnames):
                if dirname in IGNORED_DIRECTORIES:
                    continue
                dir_path = current_path / dirname
                if dir_path.is_symlink():
                    continue
                kept_dirs.append(dirname)
                total_directories += 1
                if dirname.lower() in {"test", "tests", "__tests__", "spec", "specs"}:
                    has_tests = True

            dirnames[:] = kept_dirs

            for filename in sorted(filenames):
                file_path = current_path / filename
                if file_path.is_symlink():
                    continue

                total_files += 1
                try:
                    total_size_bytes += file_path.stat().st_size
                except OSError:
                    pass

                rel_posix = file_path.relative_to(resolved_root).as_posix()

                if len(file_tree) < max_tree_entries:
                    file_tree.append(rel_posix)
                else:
                    tree_truncated = True

                language = self._detect_file_language(file_path)
                if language is not None:
                    language_counts[language] += 1

                if self._is_test_file(filename):
                    has_tests = True

                detected_frameworks.update(
                    self._detect_test_frameworks(file_path, filename)
                )

        total_lang_files = sum(language_counts.values())
        detected_languages: list[LanguageStats] = []

        if total_lang_files > 0:
            for lang, count in language_counts.most_common():
                percentage = round((count / total_lang_files) * 100.0, 2)
                detected_languages.append(
                    LanguageStats(
                        language=lang,
                        file_count=count,
                        percentage=percentage,
                    )
                )

        primary_language = (
            detected_languages[0].language if detected_languages else None
        )

        return RepositoryInspectionResult(
            root_path=str(resolved_root),
            total_files=total_files,
            total_directories=total_directories,
            total_size_bytes=total_size_bytes,
            detected_languages=detected_languages,
            primary_language=primary_language,
            has_tests=has_tests,
            test_frameworks=sorted(detected_frameworks),
            file_tree=file_tree,
            tree_truncated=tree_truncated,
        )

    @staticmethod
    def _detect_file_language(file_path: Path) -> str | None:
        """Map a file to a supported programming language identifier."""
        lower_name = file_path.name.lower()
        if lower_name in SPECIAL_FILENAME_TO_LANGUAGE:
            return SPECIAL_FILENAME_TO_LANGUAGE[lower_name]
        return EXTENSION_TO_LANGUAGE.get(file_path.suffix.lower())

    @staticmethod
    def _is_test_file(filename: str) -> bool:
        """Identify common test file naming conventions."""
        lower = filename.lower()
        return (
            lower.startswith("test_")
            or lower.endswith("_test.py")
            or lower.endswith("_test.go")
            or ".test." in lower
            or ".spec." in lower
            or lower.endswith("test.java")
        )

    @staticmethod
    def _detect_test_frameworks(file_path: Path, filename: str) -> set[str]:
        """Heuristically identify test frameworks from well-known config files."""
        frameworks: set[str] = set()
        lower = filename.lower()

        if lower in {"pytest.ini", "conftest.py"}:
            frameworks.add("pytest")
        elif lower.startswith("vitest.config."):
            frameworks.add("vitest")
        elif lower.startswith("jest.config."):
            frameworks.add("jest")
        elif lower == "pyproject.toml":
            content = RepositoryTool._safe_peek_text(file_path)
            if "pytest" in content:
                frameworks.add("pytest")
        elif lower == "package.json":
            content = RepositoryTool._safe_peek_text(file_path)
            for candidate in ("vitest", "jest", "mocha", "playwright"):
                if f'"{candidate}"' in content:
                    frameworks.add(candidate)

        return frameworks

    @staticmethod
    def _safe_peek_text(file_path: Path, max_bytes: int = 32_768) -> str:
        """Read a bounded prefix of a config file for lightweight inspection."""
        try:
            with file_path.open("rb") as f:
                raw = f.read(max_bytes)
            if b"\x00" in raw:
                return ""
            return raw.decode("utf-8", errors="ignore").lower()
        except OSError:
            return ""

    # ---------------------------------------------------------
    # Controlled File Reading
    # ---------------------------------------------------------

    def read_file(
        self,
        repo_root: Path | str,
        relative_path: Path | str,
    ) -> str:
        """
        Safely read a UTF-8 text file within a repository.

        Rejects symlinks escaping root, directories, binary files,
        and files larger than max_file_read_bytes.
        """
        target = self.resolve_safe_path(repo_root, relative_path)

        if not target.exists():
            raise FileReadError(f"File does not exist: {relative_path}")

        if not target.is_file():
            raise FileReadError(f"Path is not a regular file: {relative_path}")

        file_size = target.stat().st_size
        if file_size > self._max_file_read_bytes:
            raise FileReadError(
                f"File '{relative_path}' ({file_size} bytes) exceeds read limit "
                f"({self._max_file_read_bytes} bytes)."
            )

        try:
            raw_bytes = target.read_bytes()
        except OSError as exc:
            raise FileReadError(f"Unable to read file '{relative_path}': {exc}") from exc

        if b"\x00" in raw_bytes[:8192]:
            raise FileReadError(
                f"Binary files are not supported for text reading: {relative_path}"
            )

        try:
            return raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FileReadError(
                f"File '{relative_path}' is not valid UTF-8 text."
            ) from exc

    def read_file_snippet(
        self,
        repo_root: Path | str,
        relative_path: Path | str,
        start_line: int,
        end_line: int,
        *,
        context_lines: int = 0,
    ) -> FileSnippetResult:
        """
        Read a 1-indexed inclusive line range from a repository file,
        optionally expanded by surrounding context lines.
        """
        if start_line < 1 or end_line < start_line:
            raise ValueError(
                "start_line must be >= 1 and end_line must be >= start_line."
            )
        if context_lines < 0:
            raise ValueError("context_lines must be >= 0.")

        resolved_root = self._validate_repository_root(repo_root)
        target = self.resolve_safe_path(resolved_root, relative_path)
        content = self.read_file(resolved_root, relative_path)

        lines = content.splitlines()
        total_lines = len(lines)

        if total_lines == 0:
            return FileSnippetResult(
                file_path=target.relative_to(resolved_root).as_posix(),
                start_line=1,
                end_line=1,
                total_lines=0,
                content="",
            )

        effective_start = max(1, start_line - context_lines)
        effective_end = min(total_lines, end_line + context_lines)

        if effective_start > total_lines:
            raise ValueError(
                f"start_line ({start_line}) exceeds file length ({total_lines})."
            )

        snippet = "\n".join(lines[effective_start - 1 : effective_end])

        return FileSnippetResult(
            file_path=target.relative_to(resolved_root).as_posix(),
            start_line=effective_start,
            end_line=effective_end,
            total_lines=total_lines,
            content=snippet,
        )

    # ---------------------------------------------------------
    # Isolated Temporary Workspace Management
    # ---------------------------------------------------------

    def create_temporary_workspace(
        self,
        source_repo_root: Path | str,
        *,
        workspace_prefix: str = "ws",
        exclude_git: bool = True,
    ) -> Path:
        """
        Create an isolated temporary copy of a repository so patches and tests
        never mutate the original repository.

        Symlinks are intentionally skipped to prevent host file leakage.
        """
        resolved_source = self._validate_repository_root(source_repo_root)
        self._temp_workspaces_root.mkdir(parents=True, exist_ok=True)

        safe_prefix = "".join(
            ch for ch in workspace_prefix if ch.isalnum() or ch in {"-", "_"}
        ) or "ws"
        workspace_dir = self._temp_workspaces_root / f"{safe_prefix}_{uuid.uuid4().hex}"
        workspace_dir.mkdir(parents=True, exist_ok=False)

        try:
            for current_root, dirnames, filenames in os.walk(
                resolved_source,
                topdown=True,
                followlinks=False,
            ):
                current_path = Path(current_root)
                rel_dir = current_path.relative_to(resolved_source)
                target_dir = workspace_dir / rel_dir
                target_dir.mkdir(parents=True, exist_ok=True)

                filtered_dirs: list[str] = []
                for dirname in dirnames:
                    if exclude_git and dirname == ".git":
                        continue
                    if (current_path / dirname).is_symlink():
                        continue
                    filtered_dirs.append(dirname)
                dirnames[:] = filtered_dirs

                for filename in filenames:
                    src_file = current_path / filename
                    if src_file.is_symlink():
                        continue
                    shutil.copy2(src_file, target_dir / filename)
        except Exception:
            shutil.rmtree(workspace_dir, ignore_errors=True)
            raise

        return workspace_dir

    def cleanup_temporary_workspace(self, workspace_path: Path | str) -> None:
        """
        Safely delete a temporary workspace after verifying it resides
        strictly inside temp_workspaces_root.
        """
        resolved_base = self._temp_workspaces_root.resolve()
        resolved_target = Path(workspace_path).resolve()

        if (
            resolved_target == resolved_base
            or not resolved_target.is_relative_to(resolved_base)
        ):
            raise PathTraversalError(
                "Refusing to delete path outside temporary workspaces root: "
                f"{workspace_path}"
            )

        if resolved_target.exists():
            shutil.rmtree(resolved_target)