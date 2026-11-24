from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.core.langgraph.state import CodeGuardState
from app.tools.repository_tool import PathTraversalError, RepositoryTool
from app.tools.testing_tool import (
    TestComparisonResult,
    TestExecutionResult,
    TestRunnerKind,
    TestingTool,
    TestingToolError,
    VerificationStatus,
)


# ---------------------------------------------------------
# Types & Constants
# ---------------------------------------------------------

FailureCategory = Literal[
    "patch_application_error",
    "regression_failure",
    "security_test_failure",
    "sandbox_timeout",
    "test_execution_error",
    "inconclusive_tests",
]

DEFAULT_SECURITY_TEST_CANDIDATES: Final[tuple[str, ...]] = (
    "tests/security",
    "test/security",
)

SUPPORTED_FRAMEWORKS_PRIORITY: Final[tuple[TestRunnerKind, ...]] = (
    "pytest",
    "vitest",
    "jest",
    "unittest",
)


# ---------------------------------------------------------
# Exceptions
# ---------------------------------------------------------


class TestingAgentError(Exception):
    """Base exception for Testing Agent operations."""

    __test__ = False


class TestingAgentConfigurationError(TestingAgentError):
    """Raised when TestingAgent is initialized with invalid parameters."""

    __test__ = False


class TestingAgentExecutionError(TestingAgentError):
    """Raised when sandboxed test execution fails unexpectedly."""

    __test__ = False


# ---------------------------------------------------------
# Structured Output Models
# ---------------------------------------------------------


class ValidationSuiteBundle(BaseModel):
    """Combined post-patch security and regression test execution outcomes."""

    __test__ = False
    model_config = ConfigDict(frozen=True)

    workspace_path: str
    runner: TestRunnerKind
    security_test_results: TestExecutionResult | None = None
    regression_test_results: TestExecutionResult
    errors: list[dict[str, Any]] = Field(default_factory=list)


class FailureDiagnosis(BaseModel):
    """
    Structured diagnostic feedback produced after a failed or inconclusive
    patch validation attempt, consumed by the Orchestrator and Repair Agent.
    """

    __test__ = False
    model_config = ConfigDict(frozen=True)

    attempt_number: int = Field(ge=1)
    timestamp: str
    category: FailureCategory
    validation_status: str
    summary: str
    failure_reasons: list[str] = Field(default_factory=list)
    newly_failing_tests: list[str] = Field(default_factory=list)
    recommended_next_steps: list[str] = Field(default_factory=list)
    can_retry: bool


# ---------------------------------------------------------
# Testing Agent
# ---------------------------------------------------------


class TestingAgent:
    """
    Specialized Testing Agent (Blueprint Section 8.5).

    Responsibilities:
    - Execute baseline tests on a disposable copy of the repository.
    - Execute approved security and regression tests inside Docker Sandbox
      via TestingTool (never on the host or original repository).
    - Compare post-patch results against baseline evidence deterministically.
    - Produce structured failure diagnostics to feed retry attempts.
    """

    __test__ = False

    def __init__(
        self,
        *,
        testing_tool: TestingTool | None = None,
        repository_tool: RepositoryTool | None = None,
        default_runner: TestRunnerKind = "pytest",
        security_target_paths: Sequence[str] | None = None,
        security_marker: str | None = None,
        regression_target_paths: Sequence[str] | None = None,
        capture_sandbox_errors_in_state: bool = False,
    ) -> None:
        if default_runner not in SUPPORTED_FRAMEWORKS_PRIORITY:
            raise TestingAgentConfigurationError(
                f"Unsupported default_runner: {default_runner!r}"
            )

        self._repo_tool = repository_tool or RepositoryTool()
        self._testing_tool = testing_tool or TestingTool(
            repository_tool=self._repo_tool
        )
        self._default_runner = default_runner
        self._security_target_paths = (
            list(security_target_paths) if security_target_paths is not None else None
        )
        self._security_marker = security_marker
        self._regression_target_paths = (
            list(regression_target_paths)
            if regression_target_paths is not None
            else None
        )
        self._capture_sandbox_errors_in_state = capture_sandbox_errors_in_state

    # ---------------------------------------------------------
    # Public Core Operations
    # ---------------------------------------------------------

    def select_runner(
        self,
        repository_metadata: Mapping[str, Any] | None = None,
    ) -> TestRunnerKind:
        """
        Select an allowlisted test runner based on repository inspection metadata.
        """
        if isinstance(repository_metadata, Mapping):
            frameworks = repository_metadata.get("test_frameworks")
            if isinstance(frameworks, list):
                lowered = {
                    str(item).strip().lower()
                    for item in frameworks
                    if isinstance(item, str)
                }
                for candidate in SUPPORTED_FRAMEWORKS_PRIORITY:
                    if candidate in lowered:
                        return candidate
        return self._default_runner

    def run_baseline(
        self,
        repository_path: Path | str,
        *,
        repository_metadata: Mapping[str, Any] | None = None,
        runner: TestRunnerKind | None = None,
    ) -> TestExecutionResult:
        """
        Execute baseline tests against an isolated temporary copy of repository_path.
        """
        effective_runner = runner or self.select_runner(repository_metadata)
        try:
            return self._testing_tool.run_baseline_tests(
                repository_path,
                runner=effective_runner,
                target_paths=self._regression_target_paths,
            )
        except TestingToolError as exc:
            raise TestingAgentExecutionError(
                f"Baseline test execution failed: {exc}"
            ) from exc

    def run_validation_tests(
        self,
        temporary_workspace: Path | str,
        *,
        repository_metadata: Mapping[str, Any] | None = None,
        runner: TestRunnerKind | None = None,
    ) -> ValidationSuiteBundle:
        """
        Execute approved security and regression tests inside the Docker Sandbox
        against a patched temporary workspace.
        """
        effective_runner = runner or self.select_runner(repository_metadata)
        errors: list[dict[str, Any]] = []

        try:
            regression_result = self._testing_tool.run_regression_tests(
                temporary_workspace,
                runner=effective_runner,
                target_paths=self._regression_target_paths,
            )
        except TestingToolError as exc:
            raise TestingAgentExecutionError(
                f"Regression test execution failed: {exc}"
            ) from exc

        security_targets, security_marker = self._resolve_security_test_plan(
            temporary_workspace=temporary_workspace,
            runner=effective_runner,
        )

        security_result: TestExecutionResult | None = None
        if security_targets is not None or security_marker is not None:
            try:
                security_result = self._testing_tool.run_security_tests(
                    temporary_workspace,
                    runner=effective_runner,
                    target_paths=security_targets,
                    marker=security_marker,
                )
            except TestingToolError as exc:
                raise TestingAgentExecutionError(
                    f"Security test execution failed: {exc}"
                ) from exc
        else:
            errors.append(
                {
                    "stage": "testing",
                    "message": (
                        "No dedicated security test directory or marker was found "
                        "in the workspace; security suite was skipped."
                    ),
                }
            )

        return ValidationSuiteBundle(
            workspace_path=str(temporary_workspace),
            runner=effective_runner,
            security_test_results=security_result,
            regression_test_results=regression_result,
            errors=errors,
        )

    def evaluate(
        self,
        *,
        baseline_results: TestExecutionResult | Mapping[str, Any],
        regression_results: TestExecutionResult | Mapping[str, Any],
        security_results: TestExecutionResult | Mapping[str, Any] | None = None,
    ) -> TestComparisonResult:
        """
        Deterministically compare baseline, regression, and security test results.
        """
        return TestingTool.compare_with_baseline(
            baseline=baseline_results,
            regression=regression_results,
            security=security_results,
        )

    def diagnose_failure(
        self,
        *,
        validation_status: str,
        attempt_number: int,
        retry_count: int,
        max_retries: int,
        generated_patch: Mapping[str, Any] | None = None,
        baseline_results: Mapping[str, Any] | None = None,
        regression_results: Mapping[str, Any] | None = None,
        security_results: Mapping[str, Any] | None = None,
    ) -> FailureDiagnosis:
        """
        Build a structured, deterministic failure diagnosis explaining why
        validation failed and what the next repair attempt should address.
        """
        can_retry = retry_count < max_retries
        patch_failed = (
            isinstance(generated_patch, Mapping)
            and generated_patch.get("status") == "failed"
        )

        if patch_failed:
            patch_err = str(
                generated_patch.get("error")
                or "Patch could not be validated or applied cleanly."
            )
            return FailureDiagnosis(
                attempt_number=attempt_number,
                timestamp=datetime.now(timezone.utc).isoformat(),
                category="patch_application_error",
                validation_status=validation_status or "Failed",
                summary=f"Attempt {attempt_number} failed before testing: {patch_err}",
                failure_reasons=[patch_err],
                newly_failing_tests=[],
                recommended_next_steps=[
                    "Inspect exact target file lines and produce a cleanly applying unified diff.",
                    "Ensure diff headers reference only the designated target file.",
                ],
                can_retry=can_retry,
            )

        comparison: TestComparisonResult | None = None
        if baseline_results and regression_results:
            comparison = self.evaluate(
                baseline_results=baseline_results,
                regression_results=regression_results,
                security_results=security_results or None,
            )

        failure_reasons = list(comparison.failure_reasons) if comparison else []
        newly_failing = list(comparison.newly_failing_tests) if comparison else []

        category = self._classify_failure(
            comparison=comparison,
            regression_results=regression_results,
            security_results=security_results,
        )

        recommended_steps = self._recommend_next_steps(
            category=category,
            newly_failing=newly_failing,
        )

        summary = (
            f"Attempt {attempt_number} validation ended with status "
            f"'{validation_status}' (category={category}). "
            + ("; ".join(failure_reasons[:3]) if failure_reasons else "")
        ).strip()

        return FailureDiagnosis(
            attempt_number=attempt_number,
            timestamp=datetime.now(timezone.utc).isoformat(),
            category=category,
            validation_status=validation_status,
            summary=summary,
            failure_reasons=failure_reasons,
            newly_failing_tests=newly_failing,
            recommended_next_steps=recommended_steps,
            can_retry=can_retry,
        )

    # ---------------------------------------------------------
    # LangGraph NodeOperation Adapters (CodeGuardState-Compliant)
    # ---------------------------------------------------------

    def run_baseline_on_state(self, state: CodeGuardState) -> dict[str, Any]:
        """NodeOperation adapter for BASELINE_TESTS."""
        repository_path = state.get("repository_path", "")
        if not repository_path:
            raise TestingAgentError(
                "CodeGuardState is missing required 'repository_path'."
            )

        try:
            result = self.run_baseline(
                repository_path,
                repository_metadata=state.get("repository_metadata"),
            )
        except TestingAgentExecutionError as exc:
            if not self._capture_sandbox_errors_in_state:
                raise
            existing_errors = list(state.get("execution_errors") or [])
            existing_errors.append(
                {
                    "stage": "baseline_tests",
                    "message": str(exc),
                }
            )
            return {
                "baseline_results": self._make_error_result_dict(
                    suite_kind="baseline",
                    runner=self.select_runner(state.get("repository_metadata")),
                    workspace_path=repository_path,
                    error_message=str(exc),
                ),
                "execution_errors": existing_errors,
            }

        return {"baseline_results": result.model_dump()}

    def run_validation_tests_on_state(self, state: CodeGuardState) -> dict[str, Any]:
        """NodeOperation adapter for TESTING."""
        selected = state.get("selected_vulnerability")
        if not selected or not isinstance(selected, Mapping):
            return {
                "security_test_results": {},
                "regression_test_results": {},
            }

        generated_patch = state.get("generated_patch")
        applied_patch_path = str(state.get("applied_patch_path") or "").strip()
        temp_workspace = str(state.get("temporary_workspace") or "").strip()

        if (
            not applied_patch_path
            or not temp_workspace
            or (
                isinstance(generated_patch, Mapping)
                and generated_patch.get("status") == "failed"
            )
        ):
            reason = (
                str(generated_patch.get("error"))
                if isinstance(generated_patch, Mapping) and generated_patch.get("error")
                else "No applied patch workspace available for validation testing."
            )
            runner = self.select_runner(state.get("repository_metadata"))
            return {
                "security_test_results": self._make_error_result_dict(
                    suite_kind="security",
                    runner=runner,
                    workspace_path=temp_workspace,
                    error_message=reason,
                ),
                "regression_test_results": self._make_error_result_dict(
                    suite_kind="regression",
                    runner=runner,
                    workspace_path=temp_workspace,
                    error_message=reason,
                ),
            }

        try:
            bundle = self.run_validation_tests(
                temp_workspace,
                repository_metadata=state.get("repository_metadata"),
            )
        except TestingAgentExecutionError as exc:
            if not self._capture_sandbox_errors_in_state:
                raise
            existing_errors = list(state.get("execution_errors") or [])
            existing_errors.append(
                {
                    "stage": "testing",
                    "message": str(exc),
                }
            )
            runner = self.select_runner(state.get("repository_metadata"))
            return {
                "security_test_results": self._make_error_result_dict(
                    suite_kind="security",
                    runner=runner,
                    workspace_path=temp_workspace,
                    error_message=str(exc),
                ),
                "regression_test_results": self._make_error_result_dict(
                    suite_kind="regression",
                    runner=runner,
                    workspace_path=temp_workspace,
                    error_message=str(exc),
                ),
                "execution_errors": existing_errors,
            }

        update: dict[str, Any] = {
            "security_test_results": (
                bundle.security_test_results.model_dump()
                if bundle.security_test_results is not None
                else {}
            ),
            "regression_test_results": bundle.regression_test_results.model_dump(),
        }
        if bundle.errors:
            existing_errors = list(state.get("execution_errors") or [])
            update["execution_errors"] = existing_errors + bundle.errors

        return update

    def evaluate_on_state(self, state: CodeGuardState) -> dict[str, Any]:
        """NodeOperation adapter for EVALUATE_RESULTS."""
        selected = state.get("selected_vulnerability")
        if not selected or not isinstance(selected, Mapping):
            # No actionable vulnerability required repair; exhaust retry budget
            # so route_after_evaluation proceeds directly to GENERATE_REPORT
            # without fabricating a 'Verified' patch status.
            max_retries = int(state.get("max_retries", 2))
            return {
                "validation_status": "No Action Required",
                "retry_count": max_retries,
            }

        generated_patch = state.get("generated_patch")
        applied_patch_path = str(state.get("applied_patch_path") or "").strip()
        if (
            not applied_patch_path
            or (
                isinstance(generated_patch, Mapping)
                and generated_patch.get("status") == "failed"
            )
        ):
            return {"validation_status": "Failed"}

        baseline = state.get("baseline_results")
        regression = state.get("regression_test_results")
        security = state.get("security_test_results")

        if not baseline or not regression:
            existing_errors = list(state.get("execution_errors") or [])
            existing_errors.append(
                {
                    "stage": "evaluate_results",
                    "message": (
                        "Cannot complete evidence-based verification: "
                        "missing baseline or regression test results."
                    ),
                }
            )
            return {
                "validation_status": "Failed",
                "execution_errors": existing_errors,
            }

        comparison = self.evaluate(
            baseline_results=baseline,
            regression_results=regression,
            security_results=security or None,
        )

        update: dict[str, Any] = {
            "validation_status": comparison.validation_status,
        }

        if comparison.validation_status != "Verified" and comparison.failure_reasons:
            existing_errors = list(state.get("execution_errors") or [])
            existing_errors.append(
                {
                    "stage": "evaluate_results",
                    "validation_status": comparison.validation_status,
                    "message": "; ".join(comparison.failure_reasons),
                    "newly_failing_tests": comparison.newly_failing_tests,
                    "evidence_scope": comparison.evidence_scope,
                }
            )
            update["execution_errors"] = existing_errors

        return update

    def analyze_failure_on_state(self, state: CodeGuardState) -> dict[str, Any]:
        """
        NodeOperation adapter for ANALYZE_FAILURE.

        Records a structured failure diagnosis in execution_errors and
        increments retry_count before the graph transitions back to REPAIR.
        """
        current_retry_count = int(state.get("retry_count") or 0)
        max_retries = int(state.get("max_retries", 2))
        attempt_number = current_retry_count + 1

        diagnosis = self.diagnose_failure(
            validation_status=str(state.get("validation_status") or "Failed"),
            attempt_number=attempt_number,
            retry_count=current_retry_count,
            max_retries=max_retries,
            generated_patch=state.get("generated_patch"),
            baseline_results=state.get("baseline_results"),
            regression_results=state.get("regression_test_results"),
            security_results=state.get("security_test_results"),
        )

        existing_errors = list(state.get("execution_errors") or [])
        existing_errors.append(
            {
                "stage": "analyze_failure",
                "attempt_number": diagnosis.attempt_number,
                "category": diagnosis.category,
                "message": diagnosis.summary,
                "newly_failing_tests": diagnosis.newly_failing_tests,
                "recommended_next_steps": diagnosis.recommended_next_steps,
                "timestamp": diagnosis.timestamp,
            }
        )

        return {
            "retry_count": current_retry_count + 1,
            "execution_errors": existing_errors,
        }

    # ---------------------------------------------------------
    # Internal Helpers
    # ---------------------------------------------------------

    def _resolve_security_test_plan(
        self,
        *,
        temporary_workspace: Path | str,
        runner: TestRunnerKind,
    ) -> tuple[list[str] | None, str | None]:
        """
        Determine approved security test targets/markers inside the workspace.
        """
        if self._security_target_paths is not None:
            return list(self._security_target_paths), (
                self._security_marker if runner == "pytest" else None
            )

        if self._security_marker is not None and runner == "pytest":
            return None, self._security_marker

        discovered: list[str] = []
        for candidate in DEFAULT_SECURITY_TEST_CANDIDATES:
            try:
                resolved = self._repo_tool.resolve_safe_path(
                    temporary_workspace,
                    candidate,
                )
            except PathTraversalError:
                continue
            if resolved.exists():
                discovered.append(candidate)

        if discovered:
            return discovered, None

        return None, None

    @staticmethod
    def _classify_failure(
        *,
        comparison: TestComparisonResult | None,
        regression_results: Mapping[str, Any] | None,
        security_results: Mapping[str, Any] | None,
    ) -> FailureCategory:
        if (
            isinstance(regression_results, Mapping)
            and regression_results.get("timed_out")
        ) or (
            isinstance(security_results, Mapping)
            and security_results.get("timed_out")
        ):
            return "sandbox_timeout"

        if (
            isinstance(regression_results, Mapping)
            and regression_results.get("status") == "error"
        ) or (
            isinstance(security_results, Mapping)
            and security_results.get("status") == "error"
        ):
            return "test_execution_error"

        if comparison is not None:
            if comparison.has_regressions:
                return "regression_failure"
            if not comparison.security_checks_passed and isinstance(
                security_results, Mapping
            ) and security_results.get("status") == "failed":
                return "security_test_failure"
            return "inconclusive_tests"

        return "test_execution_error"

    @staticmethod
    def _recommend_next_steps(
        *,
        category: FailureCategory,
        newly_failing: list[str],
    ) -> list[str]:
        if category == "regression_failure":
            targets = ", ".join(newly_failing[:3]) if newly_failing else "existing tests"
            return [
                f"Preserve existing function behavior required by {targets}.",
                "Keep the security fix minimal without breaking public signatures or return types.",
            ]
        if category == "security_test_failure":
            return [
                "Review why the security payload still bypassed the proposed patch.",
                "Apply defense-in-depth remediation matching the retrieved OWASP/CWE guidance.",
            ]
        if category == "sandbox_timeout":
            return [
                "Check whether the patch introduced an infinite loop, deadlock, or blocking call.",
            ]
        if category == "test_execution_error":
            return [
                "Check the patch for syntax errors, broken imports, or undefined variables.",
            ]
        return [
            "Ensure patch targets the root cause and review inconclusive test evidence.",
        ]

    @staticmethod
    def _make_error_result_dict(
        *,
        suite_kind: Literal["baseline", "regression", "security"],
        runner: TestRunnerKind,
        workspace_path: str,
        error_message: str,
    ) -> dict[str, Any]:
        return TestExecutionResult(
            suite_kind=suite_kind,
            runner=runner,
            workspace_path=workspace_path or "unavailable",
            command=[runner],
            status="error",
            exit_code=1,
            timed_out=False,
            duration_seconds=0.0,
            stderr=error_message,
        ).model_dump()