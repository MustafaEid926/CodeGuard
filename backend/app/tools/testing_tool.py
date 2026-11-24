from collections.abc import Mapping, Sequence
from pathlib import Path
import re
from typing import Any, Final, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

from app.core.config import Settings, get_settings
from app.tools.repository_tool import (
    PathTraversalError,
    RepositoryTool,
)


# ---------------------------------------------------------
# Types & Constants
# ---------------------------------------------------------

TestRunnerKind = Literal["pytest", "unittest", "vitest", "jest"]
TestSuiteKind = Literal["baseline", "regression", "security"]
TestRunStatus = Literal["passed", "failed", "error", "timeout", "no_tests"]
VerificationStatus = Literal["Verified", "Partially Verified", "Failed"]

DEFAULT_TEST_TIMEOUT_SECONDS: Final[int] = 180
MAX_TEST_TIMEOUT_SECONDS: Final[int] = 900
DEFAULT_MAX_OUTPUT_CHARS: Final[int] = 16_000

SAFE_MARKER_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_]{1,50}$")
PYTEST_COUNT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\b(\d+)\s+(passed|failed|skipped|errors?|xfailed|xpassed)\b",
    re.IGNORECASE,
)
PYTEST_FAILED_NODE_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^(?:FAILED|ERROR)\s+([^\s]+)"
)


# ---------------------------------------------------------
# Exceptions
# ---------------------------------------------------------


class TestingToolError(Exception):
    """Base exception for isolated test execution operations."""


class TestingConfigurationError(TestingToolError):
    """Raised when TestingTool is initialized with invalid settings."""


class SandboxDisabledError(TestingToolError):
    """Raised when test execution is attempted while Docker Sandbox is disabled."""


class SandboxNotConfiguredError(TestingToolError):
    """Raised when no SandboxRunner implementation has been injected."""


class UnsafeTestWorkspaceError(TestingToolError):
    """Raised when test execution targets a directory outside temporary workspaces."""


class UnsafeTestCommandError(TestingToolError):
    """Raised when requested test runner options, paths, or markers violate policy."""


class SandboxExecutionError(TestingToolError):
    """Raised when the sandbox backend fails unexpectedly before returning results."""


# ---------------------------------------------------------
# Sandbox Contract Models & Protocol (implemented by app/sandbox/docker_runner.py)
# ---------------------------------------------------------


class SandboxExecutionRequest(BaseModel):
    """Controlled execution request forwarded to the Docker Sandbox runner."""

    model_config = ConfigDict(frozen=True)

    workspace_path: str
    command: list[str] = Field(min_length=1)
    timeout_seconds: int = Field(gt=0)
    network_disabled: bool = True


class SandboxExecutionOutput(BaseModel):
    """Raw execution outcome returned by the Docker Sandbox runner."""

    model_config = ConfigDict(frozen=True)

    exit_code: int
    stdout: str = ""
    stderr: str = ""
    duration_seconds: float = Field(default=0.0, ge=0.0)
    timed_out: bool = False
    container_id: str | None = None


@runtime_checkable
class SandboxRunner(Protocol):
    """
    Contract implemented by the isolated execution backend
    (e.g. DockerRunner in app/sandbox/docker_runner.py).
    """

    def run(
        self,
        request: SandboxExecutionRequest,
    ) -> SandboxExecutionOutput | Mapping[str, Any]:
        """Execute an approved command inside an isolated container."""
        ...


# ---------------------------------------------------------
# Structured Output Models
# ---------------------------------------------------------


class TestExecutionResult(BaseModel):
    """Structured outcome of a single sandboxed test suite run."""

    model_config = ConfigDict(frozen=True)

    suite_kind: TestSuiteKind
    runner: TestRunnerKind
    workspace_path: str
    command: list[str]
    status: TestRunStatus
    exit_code: int
    timed_out: bool = False
    duration_seconds: float = Field(ge=0.0)
    passed_count: int = Field(default=0, ge=0)
    failed_count: int = Field(default=0, ge=0)
    error_count: int = Field(default=0, ge=0)
    skipped_count: int = Field(default=0, ge=0)
    total_tests: int = Field(default=0, ge=0)
    failed_tests: list[str] = Field(default_factory=list)
    stdout: str = ""
    stderr: str = ""
    output_truncated: bool = False
    network_disabled: bool = True
    container_id: str | None = None


class TestComparisonResult(BaseModel):
    """
    Evidence-based comparison between baseline tests, post-patch regression
    tests, and security tests (Blueprint Sections 2.4, 9.2, 9.4).
    """

    model_config = ConfigDict(frozen=True)

    validation_status: VerificationStatus
    has_regressions: bool
    security_checks_passed: bool
    regression_checks_passed: bool
    newly_failing_tests: list[str] = Field(default_factory=list)
    pre_existing_failures: list[str] = Field(default_factory=list)
    fixed_tests: list[str] = Field(default_factory=list)
    failure_reasons: list[str] = Field(default_factory=list)
    evidence_scope: str


# ---------------------------------------------------------
# Testing Tool
# ---------------------------------------------------------


class TestingTool:
    """
    Controlled security and regression test execution tool (Blueprint Sections 8.5, 9, 16).

    Security guarantees:
    - Never executes untrusted repository code on the host; requires an active
      Docker Sandbox runner and fails closed if disabled or unconfigured.
    - Enforces network isolation from application settings on every request.
    - Builds commands strictly from allowlisted test runners and validated
      repository-relative target paths (no arbitrary shell commands).
    - Protects the original repository by running baseline tests on a disposable
      temporary copy and restricting post-patch tests to temporary workspaces.
    """

    def __init__(
        self,
        sandbox_runner: SandboxRunner | None = None,
        *,
        settings: Settings | None = None,
        repository_tool: RepositoryTool | None = None,
        default_timeout_seconds: int = DEFAULT_TEST_TIMEOUT_SECONDS,
        max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
    ) -> None:
        if not (1 <= default_timeout_seconds <= MAX_TEST_TIMEOUT_SECONDS):
            raise TestingConfigurationError(
                f"default_timeout_seconds must be between 1 and {MAX_TEST_TIMEOUT_SECONDS}."
            )
        if max_output_chars < 100:
            raise TestingConfigurationError("max_output_chars must be >= 100.")

        self._settings = settings or get_settings()
        self._repo_tool = repository_tool or RepositoryTool(settings=self._settings)
        self._sandbox_runner = sandbox_runner
        self._default_timeout_seconds = default_timeout_seconds
        self._max_output_chars = max_output_chars

    # ---------------------------------------------------------
    # Public Test Execution API
    # ---------------------------------------------------------

    def run_baseline_tests(
        self,
        repo_root: Path | str,
        *,
        runner: TestRunnerKind = "pytest",
        target_paths: Sequence[str] | None = None,
        marker: str | None = None,
        timeout_seconds: int | None = None,
    ) -> TestExecutionResult:
        """
        Execute baseline tests against an isolated temporary copy of repo_root
        so the original repository is never mutated by test side effects.
        """
        self._ensure_sandbox_ready()
        temp_workspace = self._repo_tool.create_temporary_workspace(
            repo_root,
            workspace_prefix="baseline",
        )
        try:
            return self._execute_suite(
                suite_kind="baseline",
                workspace_path=temp_workspace,
                runner=runner,
                target_paths=target_paths,
                marker=marker,
                timeout_seconds=timeout_seconds,
            )
        finally:
            self._repo_tool.cleanup_temporary_workspace(temp_workspace)

    def run_regression_tests(
        self,
        temporary_workspace: Path | str,
        *,
        runner: TestRunnerKind = "pytest",
        target_paths: Sequence[str] | None = None,
        marker: str | None = None,
        timeout_seconds: int | None = None,
    ) -> TestExecutionResult:
        """
        Execute regression tests inside the Docker Sandbox against a patched
        temporary workspace.
        """
        self._ensure_sandbox_ready()
        resolved_workspace = self._assert_temporary_workspace(temporary_workspace)
        return self._execute_suite(
            suite_kind="regression",
            workspace_path=resolved_workspace,
            runner=runner,
            target_paths=target_paths,
            marker=marker,
            timeout_seconds=timeout_seconds,
        )

    def run_security_tests(
        self,
        temporary_workspace: Path | str,
        *,
        runner: TestRunnerKind = "pytest",
        target_paths: Sequence[str] | None = None,
        marker: str | None = None,
        timeout_seconds: int | None = None,
    ) -> TestExecutionResult:
        """
        Execute approved security tests inside the Docker Sandbox against a
        patched temporary workspace.
        """
        self._ensure_sandbox_ready()
        resolved_workspace = self._assert_temporary_workspace(temporary_workspace)
        return self._execute_suite(
            suite_kind="security",
            workspace_path=resolved_workspace,
            runner=runner,
            target_paths=target_paths,
            marker=marker,
            timeout_seconds=timeout_seconds,
        )

    # ---------------------------------------------------------
    # Evidence-Based Baseline Comparison (Blueprint Section 9.4)
    # ---------------------------------------------------------

    @staticmethod
    def compare_with_baseline(
        baseline: TestExecutionResult | Mapping[str, Any],
        regression: TestExecutionResult | Mapping[str, Any],
        security: TestExecutionResult | Mapping[str, Any] | None = None,
    ) -> TestComparisonResult:
        """
        Compare post-patch test outcomes against baseline results and compute
        an evidence-scoped verification status.

        A passing test suite confirms only that the executed checks passed;
        it does not prove the absence of all vulnerabilities.
        """
        baseline_res = (
            baseline
            if isinstance(baseline, TestExecutionResult)
            else TestExecutionResult.model_validate(dict(baseline))
        )
        regression_res = (
            regression
            if isinstance(regression, TestExecutionResult)
            else TestExecutionResult.model_validate(dict(regression))
        )
        security_res = (
            None
            if security is None
            else (
                security
                if isinstance(security, TestExecutionResult)
                else TestExecutionResult.model_validate(dict(security))
            )
        )

        baseline_failed = set(baseline_res.failed_tests)
        regression_failed = set(regression_res.failed_tests)

        newly_failing = sorted(regression_failed - baseline_failed)
        pre_existing = sorted(regression_failed & baseline_failed)
        fixed = sorted(baseline_failed - regression_failed)

        failure_reasons: list[str] = []
        has_regressions = False

        if regression_res.timed_out:
            has_regressions = True
            failure_reasons.append("Regression test suite timed out in sandbox.")
        elif regression_res.status == "error":
            has_regressions = True
            failure_reasons.append(
                f"Regression test suite encountered an execution/collection error "
                f"(exit code {regression_res.exit_code})."
            )
        elif newly_failing:
            has_regressions = True
            failure_reasons.append(
                f"Patch introduced {len(newly_failing)} newly failing test(s): "
                + ", ".join(newly_failing[:5])
            )
        elif regression_res.status == "failed" and not regression_res.failed_tests:
            # Fallback when runner does not enumerate individual test IDs.
            if (
                baseline_res.status == "passed"
                or regression_res.failed_count > baseline_res.failed_count
            ):
                has_regressions = True
                failure_reasons.append(
                    "Regression test suite failed compared to baseline."
                )

        # Evaluate security test evidence.
        security_failed = False
        security_passed = False
        security_inconclusive = False

        if security_res is None:
            security_inconclusive = True
            failure_reasons.append("No dedicated security tests were executed.")
        elif security_res.timed_out:
            security_failed = True
            failure_reasons.append("Security test suite timed out in sandbox.")
        elif security_res.status in {"failed", "error"}:
            security_failed = True
            failure_reasons.append(
                f"Security tests failed (status={security_res.status}, "
                f"exit_code={security_res.exit_code})."
            )
        elif security_res.status == "no_tests" or (
            security_res.runner == "pytest" and security_res.passed_count == 0
        ):
            security_inconclusive = True
            failure_reasons.append(
                "Security test command ran but executed zero passing tests."
            )
        else:
            security_passed = True

        # Evaluate regression completeness.
        regression_inconclusive = (
            regression_res.status == "no_tests"
            or baseline_res.status in {"error", "timeout", "no_tests"}
        )
        if regression_res.status == "no_tests":
            failure_reasons.append(
                "Regression test command ran but executed zero tests."
            )
        elif baseline_res.status in {"error", "timeout", "no_tests"}:
            failure_reasons.append(
                f"Baseline comparison is incomplete (baseline status={baseline_res.status})."
            )

        regression_checks_passed = (not has_regressions) and (not regression_inconclusive)

        if has_regressions or security_failed:
            validation_status: VerificationStatus = "Failed"
        elif security_passed and regression_checks_passed:
            validation_status = "Verified"
        else:
            validation_status = "Partially Verified"

        evidence_scope = TestingTool._build_evidence_scope(
            baseline_res=baseline_res,
            regression_res=regression_res,
            security_res=security_res,
            pre_existing_count=len(pre_existing),
        )

        return TestComparisonResult(
            validation_status=validation_status,
            has_regressions=has_regressions,
            security_checks_passed=security_passed,
            regression_checks_passed=regression_checks_passed,
            newly_failing_tests=newly_failing,
            pre_existing_failures=pre_existing,
            fixed_tests=fixed,
            failure_reasons=failure_reasons,
            evidence_scope=evidence_scope,
        )

    # ---------------------------------------------------------
    # Internal Execution & Validation Helpers
    # ---------------------------------------------------------

    def _ensure_sandbox_ready(self) -> SandboxRunner:
        if not self._settings.docker_sandbox_enabled:
            raise SandboxDisabledError(
                "Docker Sandbox is disabled in configuration. "
                "Untrusted repository tests must never execute outside the sandbox."
            )
        if self._sandbox_runner is None:
            raise SandboxNotConfiguredError(
                "No SandboxRunner backend has been configured for TestingTool."
            )
        return self._sandbox_runner

    def _assert_temporary_workspace(self, workspace_path: Path | str) -> Path:
        temp_root = self._repo_tool.temp_workspaces_root.resolve()
        candidate = Path(workspace_path)
        if not candidate.exists() or not candidate.is_dir():
            raise UnsafeTestWorkspaceError(
                f"Temporary workspace does not exist: {workspace_path}"
            )
        resolved = candidate.resolve(strict=True)
        if resolved == temp_root or not resolved.is_relative_to(temp_root):
            raise UnsafeTestWorkspaceError(
                "Refusing to run repository tests outside isolated temporary "
                f"workspaces root ({temp_root}): {workspace_path}"
            )
        return resolved

    def _execute_suite(
        self,
        *,
        suite_kind: TestSuiteKind,
        workspace_path: Path,
        runner: TestRunnerKind,
        target_paths: Sequence[str] | None,
        marker: str | None,
        timeout_seconds: int | None,
    ) -> TestExecutionResult:
        sandbox = self._ensure_sandbox_ready()
        effective_timeout = (
            self._default_timeout_seconds
            if timeout_seconds is None
            else timeout_seconds
        )
        if not (1 <= effective_timeout <= MAX_TEST_TIMEOUT_SECONDS):
            raise UnsafeTestCommandError(
                f"timeout_seconds must be between 1 and {MAX_TEST_TIMEOUT_SECONDS}."
            )

        command = self._build_approved_command(
            workspace_path=workspace_path,
            runner=runner,
            target_paths=target_paths,
            marker=marker,
        )

        request = SandboxExecutionRequest(
            workspace_path=str(workspace_path),
            command=command,
            timeout_seconds=effective_timeout,
            network_disabled=self._settings.sandbox_network_disabled,
        )

        try:
            raw_output = sandbox.run(request)
            output = (
                raw_output
                if isinstance(raw_output, SandboxExecutionOutput)
                else SandboxExecutionOutput.model_validate(dict(raw_output))
            )
        except TestingToolError:
            raise
        except Exception as exc:
            raise SandboxExecutionError(
                f"Sandbox execution failed for {suite_kind} suite: {exc}"
            ) from exc

        parsed = self._parse_runner_output(runner=runner, output=output)
        stdout_trimmed, stdout_cut = self._truncate_output(
            output.stdout, self._max_output_chars
        )
        stderr_trimmed, stderr_cut = self._truncate_output(
            output.stderr, self._max_output_chars
        )

        return TestExecutionResult(
            suite_kind=suite_kind,
            runner=runner,
            workspace_path=str(workspace_path),
            command=command,
            status=parsed["status"],
            exit_code=output.exit_code,
            timed_out=output.timed_out,
            duration_seconds=round(output.duration_seconds, 3),
            passed_count=parsed["passed_count"],
            failed_count=parsed["failed_count"],
            error_count=parsed["error_count"],
            skipped_count=parsed["skipped_count"],
            total_tests=parsed["total_tests"],
            failed_tests=parsed["failed_tests"],
            stdout=stdout_trimmed,
            stderr=stderr_trimmed,
            output_truncated=stdout_cut or stderr_cut,
            network_disabled=request.network_disabled,
            container_id=output.container_id,
        )

    def _build_approved_command(
        self,
        *,
        workspace_path: Path,
        runner: TestRunnerKind,
        target_paths: Sequence[str] | None,
        marker: str | None,
    ) -> list[str]:
        """
        Construct an explicit, allowlisted argv list for the sandbox container.
        """
        validated_targets: list[str] = []
        if target_paths is not None:
            for raw_target in target_paths:
                cleaned = raw_target.strip()
                if not cleaned or cleaned.startswith("-"):
                    raise UnsafeTestCommandError(
                        f"Invalid or flag-like test target path: {raw_target!r}"
                    )
                try:
                    resolved_target = self._repo_tool.resolve_safe_path(
                        workspace_path,
                        cleaned,
                    )
                except PathTraversalError as exc:
                    raise UnsafeTestCommandError(str(exc)) from exc

                if not resolved_target.exists():
                    raise UnsafeTestCommandError(
                        f"Test target path does not exist in workspace: {cleaned}"
                    )
                validated_targets.append(
                    resolved_target.relative_to(workspace_path).as_posix()
                )

        if marker is not None:
            if runner != "pytest":
                raise UnsafeTestCommandError(
                    "Test markers are only supported for the 'pytest' runner."
                )
            cleaned_marker = marker.strip()
            if not SAFE_MARKER_PATTERN.fullmatch(cleaned_marker):
                raise UnsafeTestCommandError(
                    f"Invalid pytest marker expression: {marker!r}"
                )
        else:
            cleaned_marker = None

        if runner == "pytest":
            cmd = ["pytest", "-q", "--tb=short", "-r", "fE"]
            if cleaned_marker is not None:
                cmd.extend(["-m", cleaned_marker])
            cmd.extend(validated_targets)
            return cmd

        if runner == "unittest":
            cmd = ["python", "-m", "unittest"]
            if validated_targets:
                cmd.extend(validated_targets)
            else:
                cmd.append("discover")
            return cmd

        if runner == "vitest":
            cmd = ["npx", "--no-install", "vitest", "run"]
            cmd.extend(validated_targets)
            return cmd

        if runner == "jest":
            cmd = ["npx", "--no-install", "jest", "--ci"]
            cmd.extend(validated_targets)
            return cmd

        raise UnsafeTestCommandError(f"Unsupported test runner: {runner!r}")

    # ---------------------------------------------------------
    # Output Parsing & Formatting
    # ---------------------------------------------------------

    @staticmethod
    def _parse_runner_output(
        *,
        runner: TestRunnerKind,
        output: SandboxExecutionOutput,
    ) -> dict[str, Any]:
        combined = f"{output.stdout}\n{output.stderr}"
        passed_count = 0
        failed_count = 0
        error_count = 0
        skipped_count = 0
        failed_tests: list[str] = []

        if runner == "pytest":
            seen_nodes: set[str] = set()
            for line in combined.splitlines():
                node_match = PYTEST_FAILED_NODE_PATTERN.match(line.strip())
                if node_match:
                    node_id = node_match.group(1)
                    if node_id not in seen_nodes:
                        seen_nodes.add(node_id)
                        failed_tests.append(node_id)

            # Inspect summary lines from the bottom up for final pytest totals.
            for line in reversed(combined.splitlines()):
                matches = PYTEST_COUNT_PATTERN.findall(line)
                if not matches:
                    continue
                for count_str, label in matches:
                    count = int(count_str)
                    key = label.lower()
                    if key == "passed":
                        passed_count = count
                    elif key == "failed":
                        failed_count = count
                    elif key.startswith("error"):
                        error_count = count
                    elif key == "skipped":
                        skipped_count = count
                break

            if failed_count == 0 and failed_tests and output.exit_code == 1:
                failed_count = len(failed_tests)

        total_tests = passed_count + failed_count + error_count + skipped_count

        if output.timed_out:
            status: TestRunStatus = "timeout"
        elif runner == "pytest":
            if output.exit_code == 0:
                status = "passed"
            elif output.exit_code == 5:
                status = "no_tests"
            elif output.exit_code == 1:
                status = "failed"
            else:
                status = "error"
        else:
            status = "passed" if output.exit_code == 0 else "failed"

        return {
            "status": status,
            "passed_count": passed_count,
            "failed_count": failed_count,
            "error_count": error_count,
            "skipped_count": skipped_count,
            "total_tests": total_tests,
            "failed_tests": failed_tests,
        }

    @staticmethod
    def _truncate_output(text: str, max_chars: int) -> tuple[str, bool]:
        if len(text) <= max_chars:
            return text, False
        suffix = "\n...[truncated]"
        keep = max(0, max_chars - len(suffix))
        return text[:keep] + suffix, True

    @staticmethod
    def _build_evidence_scope(
        *,
        baseline_res: TestExecutionResult,
        regression_res: TestExecutionResult,
        security_res: TestExecutionResult | None,
        pre_existing_count: int,
    ) -> str:
        parts = [
            f"Baseline ({baseline_res.runner}): {baseline_res.status} "
            f"[{baseline_res.passed_count} passed, {baseline_res.failed_count} failed]",
            f"Regression ({regression_res.runner}): {regression_res.status} "
            f"[{regression_res.passed_count} passed, {regression_res.failed_count} failed]",
        ]
        if security_res is not None:
            parts.append(
                f"Security ({security_res.runner}): {security_res.status} "
                f"[{security_res.passed_count} passed, {security_res.failed_count} failed]"
            )
        else:
            parts.append("Security: not executed")

        if pre_existing_count > 0:
            parts.append(f"Pre-existing failures unchanged: {pre_existing_count}")

        return (
            "; ".join(parts)
            + ". Verification is scoped strictly to the executed test suites."
        )
    