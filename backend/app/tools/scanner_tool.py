import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
from typing import Any, Final, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.core.config import Settings, get_settings
from app.tools.repository_tool import (
    IGNORED_DIRECTORIES,
    PathTraversalError,
    RepositoryTool,
    RepositoryToolError,
)


# ---------------------------------------------------------
# Types & Constants
# ---------------------------------------------------------

SeverityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
ConfidenceLevel = Literal["HIGH", "MEDIUM", "LOW"]

DEFAULT_RULESETS: Final[tuple[str, ...]] = (
    "p/security-audit",
    "p/owasp-top-ten",
)
DEFAULT_SCAN_TIMEOUT_SECONDS: Final[int] = 300
DEFAULT_MAX_FINDINGS: Final[int] = 1_000

SAFE_REGISTRY_CONFIG_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^(?:p/[A-Za-z0-9._-]+|r/[A-Za-z0-9._/-]+|auto)$"
)
CWE_EXTRACT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(CWE-\d+)",
    re.IGNORECASE,
)

SEVERITY_MAP: Final[dict[str, SeverityLevel]] = {
    "CRITICAL": "CRITICAL",
    "ERROR": "HIGH",
    "HIGH": "HIGH",
    "WARNING": "MEDIUM",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
    "INFO": "INFO",
    "INVENTORY": "INFO",
    "EXPERIMENT": "INFO",
}

SEVERITY_RANK: Final[dict[SeverityLevel, int]] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}

CONFIDENCE_MAP: Final[dict[str, ConfidenceLevel]] = {
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
}

SAFE_SUBPROCESS_ENV_KEYS: Final[frozenset[str]] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "USERNAME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "TEMP",
        "TMP",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "LANG",
        "LC_ALL",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
    }
)


# ---------------------------------------------------------
# Exceptions
# ---------------------------------------------------------


class ScannerToolError(Exception):
    """Base exception for static analysis scanner operations."""


class ScannerNotAvailableError(ScannerToolError):
    """Raised when the Semgrep CLI executable cannot be located."""


class ScannerConfigurationError(ScannerToolError):
    """Raised when scanner rulesets or execution parameters are invalid."""


class ScannerTimeoutError(ScannerToolError):
    """Raised when a scan exceeds its permitted execution timeout."""


class ScannerExecutionError(ScannerToolError):
    """Raised when Semgrep exits unexpectedly with a fatal error."""


class ScannerOutputParseError(ScannerToolError):
    """Raised when Semgrep JSON output is malformed or unreadable."""


# ---------------------------------------------------------
# Structured Output Models
# ---------------------------------------------------------


class NormalizedFinding(BaseModel):
    """
    Common internal vulnerability representation (Blueprint Section 14).

    Scanner findings represent static-analysis evidence for subsequent
    agent analysis, not proof of exploitability.
    """

    model_config = ConfigDict(frozen=True)

    rule_id: str
    title: str
    cwe_id: str | None = None
    severity: SeverityLevel
    confidence: ConfidenceLevel
    file_path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    code_snippet: str
    description: str
    owasp_categories: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    scanner: str = "semgrep"


class ScannerErrorEntry(BaseModel):
    """Non-fatal scanner diagnostic reported during a scan."""

    model_config = ConfigDict(frozen=True)

    code: int | None = None
    level: str = "warn"
    message: str
    file_path: str | None = None


class ScanExecutionResult(BaseModel):
    """Structured result returned by executing a security scan."""

    model_config = ConfigDict(frozen=True)

    scanner: str = "semgrep"
    repository_path: str
    rulesets: list[str]
    findings: list[NormalizedFinding]
    errors: list[ScannerErrorEntry] = Field(default_factory=list)
    scanned_files_count: int = Field(default=0, ge=0)
    duration_seconds: float = Field(ge=0.0)
    total_findings: int = Field(ge=0)
    severity_counts: dict[str, int] = Field(default_factory=dict)


# ---------------------------------------------------------
# Scanner Tool
# ---------------------------------------------------------


class ScannerTool:
    """
    Controlled Semgrep static analysis tool.

    Security guarantees:
    - Never invokes a system shell (shell=False).
    - Validates ruleset arguments to prevent CLI flag injection.
    - Strips application secrets from the subprocess environment.
    - Rejects findings whose paths escape the repository root.
    - Enforces execution timeouts and bounded finding counts.
    """

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        repository_tool: RepositoryTool | None = None,
        semgrep_executable: str = "semgrep",
        timeout_seconds: int = DEFAULT_SCAN_TIMEOUT_SECONDS,
        max_findings: int = DEFAULT_MAX_FINDINGS,
    ) -> None:
        if timeout_seconds <= 0:
            raise ScannerConfigurationError("timeout_seconds must be > 0.")
        if max_findings <= 0:
            raise ScannerConfigurationError("max_findings must be > 0.")

        self._settings = settings or get_settings()
        self._repo_tool = repository_tool or RepositoryTool(settings=self._settings)
        self._semgrep_executable = semgrep_executable
        self._timeout_seconds = timeout_seconds
        self._max_findings = max_findings

    # ---------------------------------------------------------
    # Public API
    # ---------------------------------------------------------

    def scan_repository(
        self,
        repo_root: Path | str,
        *,
        rulesets: list[str] | tuple[str, ...] | None = None,
        timeout_seconds: int | None = None,
    ) -> ScanExecutionResult:
        """
        Run Semgrep against a repository directory and return normalized findings.
        """
        resolved_root = self._validate_repository_root(repo_root)
        validated_rulesets = self._validate_rulesets(
            list(rulesets) if rulesets is not None else list(DEFAULT_RULESETS)
        )
        effective_timeout = (
            timeout_seconds if timeout_seconds is not None else self._timeout_seconds
        )
        if effective_timeout <= 0:
            raise ScannerConfigurationError("timeout_seconds must be > 0.")

        executable = self._resolve_executable()
        command = self._build_command(executable, validated_rulesets)
        subprocess_env = self._build_sanitized_env(
            disable_metrics="auto" not in validated_rulesets
        )

        started_at = time.monotonic()
        try:
            completed = subprocess.run(
                command,
                cwd=str(resolved_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=effective_timeout,
                check=False,
                shell=False,
                env=subprocess_env,
            )
        except FileNotFoundError as exc:
            raise ScannerNotAvailableError(
                f"Semgrep executable not found: {executable}"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise ScannerTimeoutError(
                f"Semgrep scan timed out after {effective_timeout} seconds."
            ) from exc
        except OSError as exc:
            raise ScannerExecutionError(
                f"Failed to launch Semgrep subprocess: {exc}"
            ) from exc

        duration = round(time.monotonic() - started_at, 3)

        if completed.returncode not in (0, 1):
            stderr_excerpt = (completed.stderr or "").strip()[:500]
            raise ScannerExecutionError(
                f"Semgrep exited with fatal code {completed.returncode}: "
                f"{stderr_excerpt or 'no error details provided.'}"
            )

        raw_payload = self._parse_json_output(completed.stdout, completed.stderr)
        return self._normalize_scan_output(
            raw_payload=raw_payload,
            resolved_root=resolved_root,
            rulesets=validated_rulesets,
            duration_seconds=duration,
        )

    # ---------------------------------------------------------
    # Validation & Command Construction
    # ---------------------------------------------------------

    def _validate_repository_root(self, repo_root: Path | str) -> Path:
        """Reuse RepositoryTool's strict directory validation."""
        return self._repo_tool.resolve_safe_path(repo_root, ".", allow_root=True)

    def _resolve_executable(self) -> str:
        """Verify that the Semgrep executable exists on PATH or as a file."""
        resolved = shutil.which(self._semgrep_executable)
        if resolved is None:
            raise ScannerNotAvailableError(
                f"Semgrep CLI '{self._semgrep_executable}' is not installed "
                "or not available on PATH."
            )
        return resolved

    @staticmethod
    def _validate_rulesets(rulesets: list[str]) -> list[str]:
        """
        Validate Semgrep --config values to block flag injection and bad paths.
        """
        if not rulesets:
            raise ScannerConfigurationError(
                "At least one Semgrep ruleset or local rule path is required."
            )

        validated: list[str] = []
        for raw_config in rulesets:
            config = raw_config.strip()
            if not config or "\x00" in config:
                raise ScannerConfigurationError("Ruleset config cannot be empty.")

            if config.startswith("-"):
                raise ScannerConfigurationError(
                    f"Ruleset config cannot start with '-': {config}"
                )

            if SAFE_REGISTRY_CONFIG_PATTERN.fullmatch(config):
                validated.append(config)
                continue

            local_path = Path(config)
            if local_path.exists():
                if local_path.is_file() and local_path.suffix.lower() not in {
                    ".yml",
                    ".yaml",
                }:
                    raise ScannerConfigurationError(
                        f"Local Semgrep rule file must be YAML: {config}"
                    )
                validated.append(str(local_path.resolve()))
                continue

            raise ScannerConfigurationError(
                f"Invalid or nonexistent Semgrep ruleset config: {config}"
            )

        return validated

    @staticmethod
    def _build_command(executable: str, rulesets: list[str]) -> list[str]:
        """Build an explicit, shell-free Semgrep CLI argument list."""
        cmd: list[str] = [executable, "scan", "--json", "--quiet"]

        if "auto" not in rulesets:
            cmd.append("--metrics=off")

        for ruleset in rulesets:
            cmd.extend(["--config", ruleset])

        for excluded_dir in sorted(IGNORED_DIRECTORIES):
            cmd.extend(["--exclude", excluded_dir])

        cmd.append(".")
        return cmd

    @staticmethod
    def _build_sanitized_env(*, disable_metrics: bool) -> dict[str, str]:
        """
        Create a minimal subprocess environment excluding application secrets
        such as DATABASE_URL, SECRET_KEY, or LLM_API_KEY.
        """
        env: dict[str, str] = {}
        for key, value in os.environ.items():
            if key.upper() in SAFE_SUBPROCESS_ENV_KEYS:
                env[key] = value

        env["PYTHONUTF8"] = "1"
        if disable_metrics:
            env["SEMGREP_SEND_METRICS"] = "off"
        return env

    # ---------------------------------------------------------
    # Output Parsing & Normalization
    # ---------------------------------------------------------

    @staticmethod
    def _parse_json_output(stdout: str, stderr: str) -> dict[str, Any]:
        """Parse and validate the top-level JSON structure returned by Semgrep."""
        output = (stdout or "").strip()
        if not output:
            stderr_excerpt = (stderr or "").strip()[:300]
            raise ScannerOutputParseError(
                "Semgrep produced empty stdout. "
                f"stderr: {stderr_excerpt or 'empty'}"
            )

        try:
            payload = json.loads(output)
        except json.JSONDecodeError as exc:
            raise ScannerOutputParseError(
                f"Failed to parse Semgrep JSON output: {exc}"
            ) from exc

        if not isinstance(payload, dict):
            raise ScannerOutputParseError(
                "Expected Semgrep JSON output to be a JSON object."
            )

        return payload

    def _normalize_scan_output(
        self,
        *,
        raw_payload: dict[str, Any],
        resolved_root: Path,
        rulesets: list[str],
        duration_seconds: float,
    ) -> ScanExecutionResult:
        """Convert raw Semgrep JSON into a deduplicated, sorted ScanExecutionResult."""
        raw_results = raw_payload.get("results", [])
        if not isinstance(raw_results, list):
            raise ScannerOutputParseError(
                "Semgrep JSON 'results' field must be a list."
            )

        errors = self._normalize_errors(raw_payload.get("errors", []))
        findings: list[NormalizedFinding] = []
        seen_keys: set[tuple[str, str, int, int]] = set()

        for item in raw_results:
            if not isinstance(item, dict):
                continue

            finding = self._normalize_single_finding(
                item=item,
                resolved_root=resolved_root,
                errors=errors,
            )
            if finding is None:
                continue

            dedupe_key = (
                finding.rule_id,
                finding.file_path,
                finding.start_line,
                finding.end_line,
            )
            if dedupe_key in seen_keys:
                continue
            seen_keys.add(dedupe_key)
            findings.append(finding)

            if len(findings) >= self._max_findings:
                break

        findings.sort(
            key=lambda f: (
                SEVERITY_RANK[f.severity],
                f.file_path,
                f.start_line,
                f.rule_id,
            )
        )

        severity_counts: dict[str, int] = {
            level: 0 for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        }
        for finding in findings:
            severity_counts[finding.severity] += 1

        scanned_paths = raw_payload.get("paths", {})
        scanned_files_count = 0
        if isinstance(scanned_paths, dict):
            scanned_list = scanned_paths.get("scanned", [])
            if isinstance(scanned_list, list):
                scanned_files_count = len(scanned_list)

        return ScanExecutionResult(
            repository_path=str(resolved_root),
            rulesets=rulesets,
            findings=findings,
            errors=errors,
            scanned_files_count=scanned_files_count,
            duration_seconds=duration_seconds,
            total_findings=len(findings),
            severity_counts=severity_counts,
        )

    def _normalize_single_finding(
        self,
        *,
        item: dict[str, Any],
        resolved_root: Path,
        errors: list[ScannerErrorEntry],
    ) -> NormalizedFinding | None:
        """Normalize one Semgrep finding entry into NormalizedFinding."""
        raw_path = item.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            return None

        safe_rel_path = self._normalize_finding_path(resolved_root, raw_path)
        if safe_rel_path is None:
            errors.append(
                ScannerErrorEntry(
                    level="warn",
                    message=(
                        "Skipped scanner finding with path outside repository "
                        f"boundary: {raw_path}"
                    ),
                    file_path=raw_path,
                )
            )
            return None

        rule_id = str(item.get("check_id") or "unknown-rule").strip()
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        metadata = (
            extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        )

        start_line = self._extract_line_number(item.get("start"), default=1)
        end_line = max(
            start_line,
            self._extract_line_number(item.get("end"), default=start_line),
        )

        severity = self._normalize_severity(
            extra_severity=extra.get("severity"),
            metadata_impact=metadata.get("impact"),
        )
        confidence = self._normalize_confidence(metadata.get("confidence"))
        cwe_id = self._extract_cwe(metadata.get("cwe"))
        owasp_categories = self._normalize_string_list(metadata.get("owasp"))
        references = self._normalize_string_list(metadata.get("references"))

        description = str(extra.get("message") or "").strip() or (
            f"Potential security issue detected by rule {rule_id}."
        )
        title = self._derive_title(rule_id, metadata)
        code_snippet = self._extract_code_snippet(
            extra_lines=extra.get("lines"),
            resolved_root=resolved_root,
            rel_path=safe_rel_path,
            start_line=start_line,
            end_line=end_line,
        )

        return NormalizedFinding(
            rule_id=rule_id,
            title=title,
            cwe_id=cwe_id,
            severity=severity,
            confidence=confidence,
            file_path=safe_rel_path,
            start_line=start_line,
            end_line=end_line,
            code_snippet=code_snippet,
            description=description,
            owasp_categories=owasp_categories,
            references=references,
        )

    def _normalize_finding_path(
        self,
        resolved_root: Path,
        raw_path: str,
    ) -> str | None:
        """Convert a scanner path into a verified repository-relative POSIX path."""
        candidate = Path(raw_path)
        try:
            if candidate.is_absolute():
                resolved_candidate = candidate.resolve(strict=False)
                if (
                    resolved_candidate == resolved_root
                    or not resolved_candidate.is_relative_to(resolved_root)
                ):
                    return None
                return resolved_candidate.relative_to(resolved_root).as_posix()

            safe_target = self._repo_tool.resolve_safe_path(resolved_root, raw_path)
            return safe_target.relative_to(resolved_root).as_posix()
        except (PathTraversalError, OSError, ValueError):
            return None

    def _extract_code_snippet(
        self,
        *,
        extra_lines: Any,
        resolved_root: Path,
        rel_path: str,
        start_line: int,
        end_line: int,
    ) -> str:
        """
        Return the vulnerable snippet from Semgrep output, falling back to
        controlled file reading when Semgrep omits lines (e.g. 'requires login').
        """
        if isinstance(extra_lines, str):
            stripped = extra_lines.strip()
            if stripped and stripped.lower() != "requires login":
                return extra_lines.rstrip("\r\n")

        try:
            snippet = self._repo_tool.read_file_snippet(
                resolved_root,
                rel_path,
                start_line=start_line,
                end_line=end_line,
            )
            return snippet.content
        except (RepositoryToolError, ValueError):
            return ""

    @staticmethod
    def _extract_line_number(location: Any, *, default: int) -> int:
        if isinstance(location, dict):
            line = location.get("line")
            if isinstance(line, int) and line >= 1:
                return line
        return default

    @staticmethod
    def _normalize_severity(
        *,
        extra_severity: Any,
        metadata_impact: Any,
    ) -> SeverityLevel:
        if isinstance(extra_severity, str):
            key = extra_severity.strip().upper()
            if key in SEVERITY_MAP:
                return SEVERITY_MAP[key]

        if isinstance(metadata_impact, str):
            impact_key = metadata_impact.strip().upper()
            if impact_key in SEVERITY_MAP:
                return SEVERITY_MAP[impact_key]

        return "MEDIUM"

    @staticmethod
    def _normalize_confidence(raw_confidence: Any) -> ConfidenceLevel:
        if isinstance(raw_confidence, str):
            key = raw_confidence.strip().upper()
            if key in CONFIDENCE_MAP:
                return CONFIDENCE_MAP[key]
        return "MEDIUM"

    @staticmethod
    def _extract_cwe(raw_cwe: Any) -> str | None:
        candidates: list[str] = []
        if isinstance(raw_cwe, str):
            candidates.append(raw_cwe)
        elif isinstance(raw_cwe, list):
            candidates.extend(str(entry) for entry in raw_cwe if entry is not None)

        for entry in candidates:
            match = CWE_EXTRACT_PATTERN.search(entry)
            if match:
                return match.group(1).upper()
        return None

    @staticmethod
    def _normalize_string_list(raw_value: Any) -> list[str]:
        if isinstance(raw_value, str):
            cleaned = raw_value.strip()
            return [cleaned] if cleaned else []
        if isinstance(raw_value, list):
            return [
                str(entry).strip()
                for entry in raw_value
                if isinstance(entry, str) and entry.strip()
            ]
        return []

    @staticmethod
    def _derive_title(rule_id: str, metadata: dict[str, Any]) -> str:
        short_desc = metadata.get("shortDescription")
        if isinstance(short_desc, str) and short_desc.strip():
            return short_desc.strip()

        slug = rule_id.rsplit(".", maxsplit=1)[-1]
        words = [part for part in re.split(r"[-_]+", slug) if part]
        if not words:
            return rule_id

        acronyms = {"sql", "xss", "ssrf", "csrf", "xxe", "rce", "jwt", "tls", "ssl", "html", "xml", "api", "os"}
        formatted = [
            word.upper() if word.lower() in acronyms else word.capitalize()
            for word in words
        ]
        return " ".join(formatted)

    @staticmethod
    def _normalize_errors(raw_errors: Any) -> list[ScannerErrorEntry]:
        if not isinstance(raw_errors, list):
            return []

        entries: list[ScannerErrorEntry] = []
        for err in raw_errors:
            if not isinstance(err, dict):
                continue
            message = str(err.get("message") or err.get("short_msg") or "").strip()
            if not message:
                continue
            code = err.get("code")
            entries.append(
                ScannerErrorEntry(
                    code=code if isinstance(code, int) else None,
                    level=str(err.get("level") or "warn").lower(),
                    message=message,
                    file_path=(
                        str(err["path"]) if isinstance(err.get("path"), str) else None
                    ),
                )
            )
        return entries

