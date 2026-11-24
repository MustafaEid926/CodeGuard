from collections.abc import Mapping
from dataclasses import dataclass
import difflib
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.config import Settings, get_settings
from app.tools.repository_tool import (
    FileReadError,
    PathTraversalError,
    RepositoryTool,
)


# ---------------------------------------------------------
# Constants
# ---------------------------------------------------------

DEFAULT_MAX_DIFF_BYTES: Final[int] = 256 * 1024  # 256 KB
DEFAULT_MAX_CHANGED_LINES: Final[int] = 500
DEFAULT_MAX_LINE_OFFSET: Final[int] = 3

HUNK_HEADER_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?:\s.*)?$"
)
NO_NEWLINE_MARKER: Final[str] = r"\ No newline at end of file"


# ---------------------------------------------------------
# Exceptions
# ---------------------------------------------------------


class PatchToolError(Exception):
    """Base exception for patch validation and application operations."""


class PatchConfigurationError(PatchToolError):
    """Raised when PatchTool is initialized with invalid limits."""


class UnsafeWorkspaceError(PatchToolError):
    """Raised when a patch operation targets a path outside temporary workspaces."""


class PatchValidationError(PatchToolError):
    """Raised when a proposed patch violates structural or security rules."""


class PatchFormatError(PatchValidationError):
    """Raised when a unified diff cannot be parsed or is malformed."""


class PatchApplicationError(PatchToolError):
    """Raised when a syntactically valid diff cannot be applied to the target file."""


# ---------------------------------------------------------
# Structured Input / Output Models (Blueprint Section 15)
# ---------------------------------------------------------


class ProposedPatch(BaseModel):
    """
    Structured repair output produced by the Repair Agent (Blueprint Section 15).
    """

    model_config = ConfigDict(frozen=True)

    vulnerability_id: str = Field(min_length=1)
    file_path: str = Field(min_length=1)
    unified_diff: str = Field(min_length=1)
    explanation: str = Field(min_length=1)
    expected_security_improvement: str = Field(min_length=1)

    @field_validator(
        "vulnerability_id",
        "file_path",
        "explanation",
        "expected_security_improvement",
        mode="before",
    )
    @classmethod
    def strip_required_text(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip()
        return value


class PatchValidationResult(BaseModel):
    """Dry-run validation result proving whether a patch cleanly applies."""

    model_config = ConfigDict(frozen=True)

    vulnerability_id: str
    file_path: str
    is_valid: bool
    hunks_count: int = Field(ge=0)
    lines_added: int = Field(ge=0)
    lines_removed: int = Field(ge=0)
    original_sha256: str
    patched_sha256: str
    canonical_diff: str


class PatchApplicationResult(BaseModel):
    """Recorded artifact summary after applying a patch to a temporary workspace."""

    model_config = ConfigDict(frozen=True)

    vulnerability_id: str
    workspace_path: str
    file_path: str
    applied_file_path: str
    hunks_applied: int = Field(ge=1)
    lines_added: int = Field(ge=0)
    lines_removed: int = Field(ge=0)
    original_sha256: str
    patched_sha256: str
    canonical_diff: str
    explanation: str
    expected_security_improvement: str


# ---------------------------------------------------------
# Internal Diff Representation
# ---------------------------------------------------------


@dataclass(frozen=True)
class _ParsedHunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    old_lines: tuple[str, ...]
    new_lines: tuple[str, ...]
    added_count: int
    removed_count: int
    old_missing_eof_newline: bool
    new_missing_eof_newline: bool


# ---------------------------------------------------------
# Patch Tool
# ---------------------------------------------------------


class PatchTool:
    """
    Controlled Patch Engine for CodeGuard (Blueprint Section 15).

    Security guarantees:
    - Never modifies an original repository; writes are restricted exclusively
      to isolated workspaces inside RepositoryTool.temp_workspaces_root.
    - Rejects path traversal, symlinks, multi-file diff smuggling, file
      deletion via /dev/null, binary payloads, and oversized diffs.
    - Performs full in-memory dry-run verification before writing atomically.
    - Never executes shell commands or external diff binaries.
    """

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        repository_tool: RepositoryTool | None = None,
        max_diff_bytes: int = DEFAULT_MAX_DIFF_BYTES,
        max_changed_lines: int = DEFAULT_MAX_CHANGED_LINES,
        max_line_offset: int = DEFAULT_MAX_LINE_OFFSET,
    ) -> None:
        if max_diff_bytes <= 0:
            raise PatchConfigurationError("max_diff_bytes must be > 0.")
        if max_changed_lines <= 0:
            raise PatchConfigurationError("max_changed_lines must be > 0.")
        if max_line_offset < 0:
            raise PatchConfigurationError("max_line_offset must be >= 0.")

        self._settings = settings or get_settings()
        self._repo_tool = repository_tool or RepositoryTool(settings=self._settings)
        self._max_diff_bytes = max_diff_bytes
        self._max_changed_lines = max_changed_lines
        self._max_line_offset = max_line_offset

    # ---------------------------------------------------------
    # Public API
    # ---------------------------------------------------------

    @staticmethod
    def generate_unified_diff(
        original_content: str,
        patched_content: str,
        file_path: str,
        *,
        context_lines: int = 3,
    ) -> str:
        """
        Generate a canonical unified diff between original and patched file content.
        """
        normalized_path = PatchTool._normalize_declared_file_path(file_path)
        original_lines = original_content.splitlines()
        patched_lines = patched_content.splitlines()

        diff_lines = list(
            difflib.unified_diff(
                original_lines,
                patched_lines,
                fromfile=f"a/{normalized_path}",
                tofile=f"b/{normalized_path}",
                n=context_lines,
                lineterm="",
            )
        )
        if not diff_lines:
            return ""
        return "\n".join(diff_lines) + "\n"

    def validate_patch(
        self,
        repo_root: Path | str,
        patch: ProposedPatch | Mapping[str, Any],
        *,
        max_line_offset: int | None = None,
    ) -> PatchValidationResult:
        """
        Perform a strictly read-only validation and dry-run application of a
        proposed patch against a repository directory.
        """
        proposed = self._coerce_patch(patch)
        effective_offset = (
            self._max_line_offset if max_line_offset is None else max_line_offset
        )
        if effective_offset < 0:
            raise PatchConfigurationError("max_line_offset must be >= 0.")

        prepared = self._prepare_patch_in_memory(
            repo_root=repo_root,
            proposed=proposed,
            max_line_offset=effective_offset,
        )

        return PatchValidationResult(
            vulnerability_id=proposed.vulnerability_id,
            file_path=prepared["normalized_rel_path"],
            is_valid=True,
            hunks_count=prepared["hunks_count"],
            lines_added=prepared["lines_added"],
            lines_removed=prepared["lines_removed"],
            original_sha256=prepared["original_sha256"],
            patched_sha256=prepared["patched_sha256"],
            canonical_diff=prepared["canonical_diff"],
        )

    def apply_patch_to_workspace(
        self,
        workspace_path: Path | str,
        patch: ProposedPatch | Mapping[str, Any],
        *,
        max_line_offset: int | None = None,
    ) -> PatchApplicationResult:
        """
        Validate and atomically apply a proposed patch to an existing
        temporary workspace.

        Refuses to modify any path outside RepositoryTool.temp_workspaces_root.
        """
        resolved_workspace = self._assert_temporary_workspace(workspace_path)
        proposed = self._coerce_patch(patch)
        effective_offset = (
            self._max_line_offset if max_line_offset is None else max_line_offset
        )
        if effective_offset < 0:
            raise PatchConfigurationError("max_line_offset must be >= 0.")

        prepared = self._prepare_patch_in_memory(
            repo_root=resolved_workspace,
            proposed=proposed,
            max_line_offset=effective_offset,
        )

        target_file: Path = prepared["target_file"]
        patched_content: str = prepared["patched_content"]
        self._atomic_write_utf8(target_file, patched_content)

        return PatchApplicationResult(
            vulnerability_id=proposed.vulnerability_id,
            workspace_path=str(resolved_workspace),
            file_path=prepared["normalized_rel_path"],
            applied_file_path=str(target_file),
            hunks_applied=prepared["hunks_count"],
            lines_added=prepared["lines_added"],
            lines_removed=prepared["lines_removed"],
            original_sha256=prepared["original_sha256"],
            patched_sha256=prepared["patched_sha256"],
            canonical_diff=prepared["canonical_diff"],
            explanation=proposed.explanation,
            expected_security_improvement=proposed.expected_security_improvement,
        )

    def apply_patch_in_new_workspace(
        self,
        source_repo_root: Path | str,
        patch: ProposedPatch | Mapping[str, Any],
        *,
        workspace_prefix: str = "patch",
        max_line_offset: int | None = None,
    ) -> PatchApplicationResult:
        """
        Clone source_repo_root into a fresh temporary workspace and apply
        the patch there, guaranteeing the original repository is untouched.

        Cleans up the newly created workspace automatically if patch
        validation or application fails.
        """
        temp_workspace = self._repo_tool.create_temporary_workspace(
            source_repo_root,
            workspace_prefix=workspace_prefix,
        )
        try:
            return self.apply_patch_to_workspace(
                temp_workspace,
                patch,
                max_line_offset=max_line_offset,
            )
        except Exception:
            self._repo_tool.cleanup_temporary_workspace(temp_workspace)
            raise

    # ---------------------------------------------------------
    # Workspace & Path Guards
    # ---------------------------------------------------------

    def _assert_temporary_workspace(self, workspace_path: Path | str) -> Path:
        """
        Enforce that mutations occur ONLY inside a dedicated temporary workspace
        managed under RepositoryTool.temp_workspaces_root.
        """
        temp_root = self._repo_tool.temp_workspaces_root.resolve()
        candidate = Path(workspace_path)
        if not candidate.exists() or not candidate.is_dir():
            raise UnsafeWorkspaceError(
                f"Temporary workspace does not exist: {workspace_path}"
            )

        resolved_candidate = candidate.resolve(strict=True)
        if (
            resolved_candidate == temp_root
            or not resolved_candidate.is_relative_to(temp_root)
        ):
            raise UnsafeWorkspaceError(
                "Refusing to apply patch outside isolated temporary workspaces "
                f"root ({temp_root}): {workspace_path}"
            )

        return resolved_candidate

    @staticmethod
    def _coerce_patch(patch: ProposedPatch | Mapping[str, Any]) -> ProposedPatch:
        if isinstance(patch, ProposedPatch):
            return patch
        try:
            return ProposedPatch.model_validate(dict(patch))
        except Exception as exc:
            raise PatchValidationError(f"Invalid proposed patch payload: {exc}") from exc

    @staticmethod
    def _normalize_declared_file_path(file_path: str) -> str:
        raw = file_path.strip()
        if not raw or "\x00" in raw:
            raise PatchValidationError("Patch file_path cannot be empty or contain NUL.")
        normalized = raw.replace("\\", "/")
        while normalized.startswith("./"):
            normalized = normalized[2:]
        posix = PurePosixPath(normalized)
        if posix.is_absolute() or ".." in posix.parts or not posix.parts:
            raise PatchValidationError(
                f"Unsafe patch file_path detected: {file_path}"
            )
        return posix.as_posix()

    # ---------------------------------------------------------
    # In-Memory Preparation & Verification
    # ---------------------------------------------------------

    def _prepare_patch_in_memory(
        self,
        *,
        repo_root: Path | str,
        proposed: ProposedPatch,
        max_line_offset: int,
    ) -> dict[str, Any]:
        declared_rel_path = self._normalize_declared_file_path(proposed.file_path)

        try:
            target_file = self._repo_tool.resolve_safe_path(
                repo_root,
                declared_rel_path,
            )
        except PathTraversalError as exc:
            raise PatchValidationError(str(exc)) from exc

        if target_file.is_symlink():
            raise PatchValidationError(
                f"Refusing to patch symbolic link: {declared_rel_path}"
            )

        try:
            original_content = self._repo_tool.read_file(
                repo_root,
                declared_rel_path,
            )
        except FileReadError as exc:
            raise PatchApplicationError(str(exc)) from exc

        hunks = self._parse_unified_diff(
            unified_diff=proposed.unified_diff,
            expected_rel_path=declared_rel_path,
        )

        lines_added = sum(h.added_count for h in hunks)
        lines_removed = sum(h.removed_count for h in hunks)
        if lines_added + lines_removed == 0:
            raise PatchValidationError("Patch introduces no actual code changes.")
        if lines_added + lines_removed > self._max_changed_lines:
            raise PatchValidationError(
                f"Patch changes {lines_added + lines_removed} lines, exceeding "
                f"maximum allowed ({self._max_changed_lines})."
            )

        patched_content = self._apply_hunks(
            original_content=original_content,
            hunks=hunks,
            max_line_offset=max_line_offset,
        )

        original_sha256 = hashlib.sha256(
            original_content.encode("utf-8")
        ).hexdigest()
        patched_sha256 = hashlib.sha256(
            patched_content.encode("utf-8")
        ).hexdigest()

        if original_sha256 == patched_sha256:
            raise PatchValidationError(
                "Applying the patch produced no net change to the target file."
            )

        canonical_diff = self.generate_unified_diff(
            original_content,
            patched_content,
            declared_rel_path,
        )

        return {
            "target_file": target_file,
            "normalized_rel_path": declared_rel_path,
            "hunks_count": len(hunks),
            "lines_added": lines_added,
            "lines_removed": lines_removed,
            "original_sha256": original_sha256,
            "patched_sha256": patched_sha256,
            "patched_content": patched_content,
            "canonical_diff": canonical_diff,
        }

    # ---------------------------------------------------------
    # Unified Diff Parser
    # ---------------------------------------------------------

    def _parse_unified_diff(
        self,
        *,
        unified_diff: str,
        expected_rel_path: str,
    ) -> list[_ParsedHunk]:
        """
        Parse and validate a single-file unified diff strictly.

        Blocks:
        - Binary / NUL content or oversized diffs
        - Multi-file diffs (diff smuggling)
        - Header path mismatches or /dev/null deletion/creation
        - Malformed hunk headers or mismatched hunk line counts
        - Overlapping or out-of-order hunks
        """
        diff_bytes = unified_diff.encode("utf-8")
        if len(diff_bytes) > self._max_diff_bytes:
            raise PatchFormatError(
                f"Unified diff size ({len(diff_bytes)} bytes) exceeds limit "
                f"({self._max_diff_bytes} bytes)."
            )
        if "\x00" in unified_diff:
            raise PatchFormatError("Unified diff contains NUL bytes.")

        raw_lines = unified_diff.splitlines()
        if not raw_lines:
            raise PatchFormatError("Unified diff is empty.")

        idx = 0
        total = len(raw_lines)
        seen_diff_git = False
        seen_old_header = False
        seen_new_header = False
        hunks: list[_ParsedHunk] = []

        # Parse optional single-file headers before the first hunk.
        while idx < total:
            line = raw_lines[idx]
            if line.startswith("@@"):
                break
            if line.startswith("diff --git "):
                if seen_diff_git:
                    raise PatchFormatError(
                        "Multi-file diffs are not permitted in a single patch."
                    )
                seen_diff_git = True
                self._validate_diff_git_header(line, expected_rel_path)
                idx += 1
                continue
            if line.startswith(("index ", "old mode ", "new mode ")):
                idx += 1
                continue
            if line.startswith(("GIT binary patch", "Binary files ")):
                raise PatchFormatError("Binary patches are not supported.")
            if line.startswith("--- "):
                if seen_old_header:
                    raise PatchFormatError(
                        "Multiple '---' headers detected; multi-file patches are forbidden."
                    )
                seen_old_header = True
                self._validate_file_header(line[4:], expected_rel_path, prefix="a/")
                idx += 1
                continue
            if line.startswith("+++ "):
                if seen_new_header:
                    raise PatchFormatError(
                        "Multiple '+++' headers detected; multi-file patches are forbidden."
                    )
                seen_new_header = True
                self._validate_file_header(line[4:], expected_rel_path, prefix="b/")
                idx += 1
                continue
            if not line.strip():
                idx += 1
                continue
            raise PatchFormatError(f"Unexpected diff header line: {line!r}")

        if seen_old_header != seen_new_header:
            raise PatchFormatError(
                "Incomplete unified diff file header: both '---' and '+++' are required."
            )

        # Parse all hunks sequentially.
        while idx < total:
            line = raw_lines[idx]
            if not line.strip():
                idx += 1
                continue

            if line.startswith(("diff --git ", "--- ", "+++ ")):
                raise PatchFormatError(
                    "Multi-file diffs are not permitted in a single patch."
                )

            match = HUNK_HEADER_PATTERN.match(line)
            if not match:
                raise PatchFormatError(f"Invalid unified diff hunk header: {line!r}")

            old_start = int(match.group(1))
            old_count = int(match.group(2)) if match.group(2) is not None else 1
            new_start = int(match.group(3))
            new_count = int(match.group(4)) if match.group(4) is not None else 1
            idx += 1

            old_lines: list[str] = []
            new_lines: list[str] = []
            added_count = 0
            removed_count = 0
            old_missing_eof = False
            new_missing_eof = False
            last_op: str | None = None

            while idx < total and (
                len(old_lines) < old_count or len(new_lines) < new_count
            ):
                body_line = raw_lines[idx]

                if body_line == NO_NEWLINE_MARKER:
                    if last_op == "-":
                        old_missing_eof = True
                    elif last_op == "+":
                        new_missing_eof = True
                    elif last_op == " ":
                        old_missing_eof = True
                        new_missing_eof = True
                    else:
                        raise PatchFormatError(
                            "Unexpected no-newline marker before any hunk line."
                        )
                    idx += 1
                    continue

                if body_line.startswith(" "):
                    content = body_line[1:]
                    old_lines.append(content)
                    new_lines.append(content)
                    last_op = " "
                elif body_line.startswith("-"):
                    old_lines.append(body_line[1:])
                    removed_count += 1
                    last_op = "-"
                elif body_line.startswith("+"):
                    new_lines.append(body_line[1:])
                    added_count += 1
                    last_op = "+"
                else:
                    raise PatchFormatError(
                        f"Malformed hunk line inside unified diff: {body_line!r}"
                    )

                idx += 1

            # Consume trailing "\ No newline at end of file" immediately after hunk end.
            while idx < total and raw_lines[idx] == NO_NEWLINE_MARKER:
                if last_op == "-":
                    old_missing_eof = True
                elif last_op == "+":
                    new_missing_eof = True
                elif last_op == " ":
                    old_missing_eof = True
                    new_missing_eof = True
                else:
                    raise PatchFormatError("Misplaced no-newline marker in diff.")
                idx += 1

            if len(old_lines) != old_count or len(new_lines) != new_count:
                raise PatchFormatError(
                    "Hunk line counts do not match hunk header "
                    f"(expected -{old_count}/+{new_count}, "
                    f"got -{len(old_lines)}/+{len(new_lines)})."
                )

            hunks.append(
                _ParsedHunk(
                    old_start=old_start,
                    old_count=old_count,
                    new_start=new_start,
                    new_count=new_count,
                    old_lines=tuple(old_lines),
                    new_lines=tuple(new_lines),
                    added_count=added_count,
                    removed_count=removed_count,
                    old_missing_eof_newline=old_missing_eof,
                    new_missing_eof_newline=new_missing_eof,
                )
            )

        if not hunks:
            raise PatchFormatError("Unified diff contains no hunks.")

        # Ensure strictly ascending, non-overlapping hunk ranges.
        prev_end = 0
        for hunk in hunks:
            start_idx = hunk.old_start if hunk.old_count == 0 else hunk.old_start - 1
            if start_idx < prev_end:
                raise PatchFormatError(
                    "Unified diff contains overlapping or out-of-order hunks."
                )
            prev_end = start_idx + hunk.old_count

        return hunks

    @staticmethod
    def _validate_file_header(
        raw_header: str,
        expected_rel_path: str,
        *,
        prefix: str,
    ) -> None:
        """Verify that a '---' or '+++' header targets the declared file only."""
        path_token = raw_header.split("\t", maxsplit=1)[0].strip()
        if path_token == "/dev/null":
            raise PatchFormatError(
                "File creation or deletion via /dev/null is not permitted."
            )

        cleaned = path_token.replace("\\", "/")
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix) :]
        while cleaned.startswith("./"):
            cleaned = cleaned[2:]

        if cleaned != expected_rel_path:
            raise PatchFormatError(
                f"Diff header path '{path_token}' does not match declared "
                f"target file '{expected_rel_path}'."
            )

    @staticmethod
    def _validate_diff_git_header(line: str, expected_rel_path: str) -> None:
        parts = line.split()
        if len(parts) != 4:
            raise PatchFormatError(f"Malformed 'diff --git' header: {line!r}")
        PatchTool._validate_file_header(parts[2], expected_rel_path, prefix="a/")
        PatchTool._validate_file_header(parts[3], expected_rel_path, prefix="b/")

    # ---------------------------------------------------------
    # Hunk Application
    # ---------------------------------------------------------

    @staticmethod
    def _apply_hunks(
        *,
        original_content: str,
        hunks: list[_ParsedHunk],
        max_line_offset: int,
    ) -> str:
        """Apply parsed hunks to original file text while preserving line endings."""
        newline_style = "\r\n" if "\r\n" in original_content else "\n"
        original_had_trailing_newline = original_content.endswith(("\n", "\r\n"))
        original_lines = original_content.splitlines()
        total_original = len(original_lines)

        result_lines: list[str] = []
        cursor = 0
        last_hunk_touched_eof = False

        for hunk_idx, hunk in enumerate(hunks, start=1):
            expected_idx = (
                hunk.old_start if hunk.old_count == 0 else hunk.old_start - 1
            )

            match_idx = PatchTool._find_hunk_position(
                original_lines=original_lines,
                old_lines=hunk.old_lines,
                expected_idx=expected_idx,
                min_idx=cursor,
                max_line_offset=max_line_offset,
            )

            if match_idx is None:
                raise PatchApplicationError(
                    f"Hunk #{hunk_idx} (at line {hunk.old_start}) does not match "
                    "the target file content."
                )

            result_lines.extend(original_lines[cursor:match_idx])
            result_lines.extend(hunk.new_lines)
            cursor = match_idx + hunk.old_count
            last_hunk_touched_eof = cursor == total_original

        result_lines.extend(original_lines[cursor:])

        trailing_newline = original_had_trailing_newline
        if last_hunk_touched_eof:
            last_hunk = hunks[-1]
            if last_hunk.new_missing_eof_newline:
                trailing_newline = False
            elif last_hunk.old_missing_eof_newline:
                trailing_newline = True

        if not result_lines:
            return ""

        joined = newline_style.join(result_lines)
        return f"{joined}{newline_style}" if trailing_newline else joined

    @staticmethod
    def _find_hunk_position(
        *,
        original_lines: list[str],
        old_lines: tuple[str, ...],
        expected_idx: int,
        min_idx: int,
        max_line_offset: int,
    ) -> int | None:
        """
        Locate the exact hunk start index, optionally allowing a small unique
        line-number offset when exact line numbers drifted slightly.
        """
        old_len = len(old_lines)
        max_valid_start = len(original_lines) - old_len

        def matches_at(idx: int) -> bool:
            if idx < min_idx or idx > max_valid_start:
                return False
            if old_len == 0:
                return True
            return tuple(original_lines[idx : idx + old_len]) == old_lines

        if matches_at(expected_idx):
            return expected_idx

        if max_line_offset == 0 or old_len == 0:
            return None

        # Search outward symmetrically; reject ambiguous equal-distance matches.
        for delta in range(1, max_line_offset + 1):
            candidates: list[int] = []
            for candidate in (expected_idx - delta, expected_idx + delta):
                if matches_at(candidate):
                    candidates.append(candidate)
            if len(candidates) == 1:
                return candidates[0]
            if len(candidates) > 1:
                return None

        return None

    # ---------------------------------------------------------
    # Atomic File Write
    # ---------------------------------------------------------

    @staticmethod
    def _atomic_write_utf8(target_file: Path, content: str) -> None:
        """Write UTF-8 text atomically via a sibling temporary file + os.replace."""
        temp_file = target_file.with_name(
            f".{target_file.name}.{os.getpid()}.codeguard_tmp"
        )
        try:
            with temp_file.open("w", encoding="utf-8", newline="") as handle:
                handle.write(content)
            os.replace(temp_file, target_file)
        except OSError as exc:
            temp_file.unlink(missing_ok=True)
            raise PatchApplicationError(
                f"Failed to write patched file '{target_file.name}': {exc}"
            ) from exc