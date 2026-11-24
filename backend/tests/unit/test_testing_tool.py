import json
from pathlib import Path
from typing import Any

import pytest

from app.core.config import Settings
from app.tools.repository_tool import RepositoryTool
from app.tools.testing_tool import (
    SandboxDisabledError,
    SandboxExecutionError,
    SandboxExecutionOutput,
    SandboxExecutionRequest,
    SandboxNotConfiguredError,
    TestExecutionResult,
    TestingConfigurationError,
    TestingTool,
    UnsafeTestCommandError,
    UnsafeTestWorkspaceError,
)


class FakeSandboxRunner:
    """In-memory test double implementing SandboxRunner."""

    def __init__(
        self,
        outputs: list[SandboxExecutionOutput] | None = None,
        *,
        error_to_raise: Exception | None = None,
    ) -> None:
        self._outputs = list(outputs or [])
        self._error_to_raise = error_to_raise
        self.requests: list[SandboxExecutionRequest] = []

    def run(self, request: SandboxExecutionRequest) -> SandboxExecutionOutput:
        self.requests.append(request)
        if self._error_to_raise is not None:
            raise self._error_to_raise
        if self._outputs:
            return self._outputs.pop(0)
        return SandboxExecutionOutput(
            exit_code=0,
            stdout="3 passed in 0.12s\n",
            duration_seconds=0.12,
            container_id="ctr-default",
        )


@pytest.fixture
def test_settings(tmp_path: Path) -> Settings:
    return Settings(
        app_env="testing",
        repository_storage_path=tmp_path / "storage",
        docker_sandbox_enabled=True,
        sandbox_network_disabled=True,
    )


@pytest.fixture
def repo_tool(test_settings: Settings, tmp_path: Path) -> RepositoryTool:
    return RepositoryTool(
        settings=test_settings,
        temp_workspaces_root=tmp_path / "temp_workspaces",
    )


@pytest.fixture
def sample_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "original_repo"
    (repo / "tests" / "security").mkdir(parents=True)
    (repo / "tests" / "test_app.py").write_text(
        "def test_ok():\n    assert True\n",
        encoding="utf-8",
    )
    (repo / "tests" / "security" / "test_sqli.py").write_text(
        "def test_no_sqli():\n    assert True\n",
        encoding="utf-8",
    )
    return repo


# ---------------------------------------------------------
# Baseline, Regression & Security Execution Tests
# ---------------------------------------------------------


def test_run_baseline_tests_isolates_and_cleans_up_copy(
    test_settings: Settings,
    repo_tool: RepositoryTool,
    sample_repo: Path,
) -> None:
    sandbox = FakeSandboxRunner(
        [
            SandboxExecutionOutput(
                exit_code=1,
                stdout=(
                    "FAILED tests/test_app.py::test_legacy - AssertionError\n"
                    "2 passed, 1 failed, 1 skipped in 0.45s\n"
                ),
                duration_seconds=0.45,
                container_id="ctr-base-1",
            )
        ]
    )
    tool = TestingTool(
        sandbox_runner=sandbox,
        settings=test_settings,
        repository_tool=repo_tool,
    )

    result = tool.run_baseline_tests(sample_repo)

    assert result.suite_kind == "baseline"
    assert result.status == "failed"
    assert result.passed_count == 2
    assert result.failed_count == 1
    assert result.skipped_count == 1
    assert result.total_tests == 4
    assert result.failed_tests == ["tests/test_app.py::test_legacy"]
    assert result.network_disabled is True
    assert result.container_id == "ctr-base-1"

    # Sandbox ran on a disposable copy, never directly on sample_repo.
    assert len(sandbox.requests) == 1
    executed_ws = Path(sandbox.requests[0].workspace_path)
    assert executed_ws != sample_repo.resolve()
    assert sandbox.requests[0].network_disabled is True
    # Disposable baseline workspace must be cleaned up automatically.
    assert not executed_ws.exists()

    # Must be JSON-serializable for LangGraph state persistence.
    serialized = json.dumps(result.model_dump())
    assert "tests/test_app.py::test_legacy" in serialized


def test_run_security_tests_builds_allowlisted_pytest_command(
    test_settings: Settings,
    repo_tool: RepositoryTool,
    sample_repo: Path,
) -> None:
    sandbox = FakeSandboxRunner(
        [
            SandboxExecutionOutput(
                exit_code=0,
                stdout="2 passed in 0.10s\n",
                duration_seconds=0.10,
                container_id="ctr-sec-1",
            )
        ]
    )
    tool = TestingTool(
        sandbox_runner=sandbox,
        settings=test_settings,
        repository_tool=repo_tool,
    )

    temp_ws = repo_tool.create_temporary_workspace(sample_repo, workspace_prefix="patch")
    try:
        result = tool.run_security_tests(
            temp_ws,
            target_paths=["tests/security/test_sqli.py"],
            marker="security",
        )
    finally:
        repo_tool.cleanup_temporary_workspace(temp_ws)

    assert result.suite_kind == "security"
    assert result.status == "passed"
    assert result.passed_count == 2
    assert sandbox.requests[0].command == [
        "pytest",
        "-q",
        "--tb=short",
        "-r",
        "fE",
        "-m",
        "security",
        "tests/security/test_sqli.py",
    ]


# ---------------------------------------------------------
# Security Boundary & Fail-Closed Tests
# ---------------------------------------------------------


def test_refuses_execution_when_sandbox_disabled_in_settings(
    repo_tool: RepositoryTool,
    sample_repo: Path,
    tmp_path: Path,
) -> None:
    disabled_settings = Settings(
        app_env="testing",
        repository_storage_path=tmp_path / "storage",
        docker_sandbox_enabled=False,
    )
    tool = TestingTool(
        sandbox_runner=FakeSandboxRunner(),
        settings=disabled_settings,
        repository_tool=repo_tool,
    )

    with pytest.raises(SandboxDisabledError):
        tool.run_baseline_tests(sample_repo)


def test_refuses_execution_when_sandbox_runner_not_configured(
    test_settings: Settings,
    repo_tool: RepositoryTool,
    sample_repo: Path,
) -> None:
    tool = TestingTool(
        sandbox_runner=None,
        settings=test_settings,
        repository_tool=repo_tool,
    )

    with pytest.raises(SandboxNotConfiguredError):
        tool.run_baseline_tests(sample_repo)


def test_regression_and_security_tests_refuse_original_repository_path(
    test_settings: Settings,
    repo_tool: RepositoryTool,
    sample_repo: Path,
) -> None:
    tool = TestingTool(
        sandbox_runner=FakeSandboxRunner(),
        settings=test_settings,
        repository_tool=repo_tool,
    )

    with pytest.raises(UnsafeTestWorkspaceError):
        tool.run_regression_tests(sample_repo)

    with pytest.raises(UnsafeTestWorkspaceError):
        tool.run_security_tests(sample_repo)


@pytest.mark.parametrize(
    "bad_targets",
    [
        ["../outside_test.py"],
        ["-k", "evil"],
        ["--override-ini=foo=bar"],
        ["/etc/passwd"],
        ["tests/does_not_exist.py"],
    ],
)
def test_blocks_unsafe_or_injected_target_paths(
    test_settings: Settings,
    repo_tool: RepositoryTool,
    sample_repo: Path,
    bad_targets: list[str],
) -> None:
    tool = TestingTool(
        sandbox_runner=FakeSandboxRunner(),
        settings=test_settings,
        repository_tool=repo_tool,
    )

    temp_ws = repo_tool.create_temporary_workspace(sample_repo)
    try:
        with pytest.raises(UnsafeTestCommandError):
            tool.run_regression_tests(temp_ws, target_paths=bad_targets)
    finally:
        repo_tool.cleanup_temporary_workspace(temp_ws)


@pytest.mark.parametrize(
    "bad_marker",
    [
        "security; rm -rf /",
        "not security",
        "security or True",
        "--capture=no",
        "",
    ],
)
def test_blocks_unsafe_pytest_marker(
    test_settings: Settings,
    repo_tool: RepositoryTool,
    sample_repo: Path,
    bad_marker: str,
) -> None:
    tool = TestingTool(
        sandbox_runner=FakeSandboxRunner(),
        settings=test_settings,
        repository_tool=repo_tool,
    )

    temp_ws = repo_tool.create_temporary_workspace(sample_repo)
    try:
        with pytest.raises(UnsafeTestCommandError):
            tool.run_security_tests(temp_ws, marker=bad_marker)
    finally:
        repo_tool.cleanup_temporary_workspace(temp_ws)


# ---------------------------------------------------------
# Timeout, Error, No-Tests & Output Truncation Tests
# ---------------------------------------------------------


def test_handles_timeout_no_tests_collection_error_and_truncation(
    test_settings: Settings,
    repo_tool: RepositoryTool,
    sample_repo: Path,
) -> None:
    sandbox = FakeSandboxRunner(
        [
            SandboxExecutionOutput(
                exit_code=124,
                stdout="X" * 500,
                stderr="Timed out",
                duration_seconds=30.0,
                timed_out=True,
            ),
            SandboxExecutionOutput(
                exit_code=5,
                stdout="no tests ran in 0.01s\n",
                duration_seconds=0.01,
            ),
            SandboxExecutionOutput(
                exit_code=2,
                stdout="ERROR collecting tests/test_app.py\n",
                stderr="SyntaxError: invalid syntax",
                duration_seconds=0.05,
            ),
        ]
    )
    tool = TestingTool(
        sandbox_runner=sandbox,
        settings=test_settings,
        repository_tool=repo_tool,
        max_output_chars=120,
    )

    temp_ws = repo_tool.create_temporary_workspace(sample_repo)
    try:
        timeout_res = tool.run_regression_tests(temp_ws)
        no_tests_res = tool.run_security_tests(temp_ws)
        error_res = tool.run_regression_tests(temp_ws)
    finally:
        repo_tool.cleanup_temporary_workspace(temp_ws)

    assert timeout_res.status == "timeout"
    assert timeout_res.timed_out is True
    assert timeout_res.output_truncated is True
    assert len(timeout_res.stdout) <= 120

    assert no_tests_res.status == "no_tests"
    assert error_res.status == "error"


def test_sandbox_backend_exception_wrapped_cleanly(
    test_settings: Settings,
    repo_tool: RepositoryTool,
    sample_repo: Path,
) -> None:
    tool = TestingTool(
        sandbox_runner=FakeSandboxRunner(error_to_raise=RuntimeError("Docker daemon unreachable")),
        settings=test_settings,
        repository_tool=repo_tool,
    )

    with pytest.raises(SandboxExecutionError, match="Docker daemon unreachable"):
        tool.run_baseline_tests(sample_repo)


# ---------------------------------------------------------
# Baseline Comparison & Verification Status Tests
# ---------------------------------------------------------


def _make_result(
    *,
    suite_kind: str,
    status: str,
    exit_code: int = 0,
    passed_count: int = 0,
    failed_count: int = 0,
    failed_tests: list[str] | None = None,
    timed_out: bool = False,
) -> TestExecutionResult:
    return TestExecutionResult(
        suite_kind=suite_kind,  # type: ignore[arg-type]
        runner="pytest",
        workspace_path="/tmp/ws",
        command=["pytest", "-q"],
        status=status,  # type: ignore[arg-type]
        exit_code=exit_code,
        timed_out=timed_out,
        duration_seconds=0.2,
        passed_count=passed_count,
        failed_count=failed_count,
        total_tests=passed_count + failed_count,
        failed_tests=failed_tests or [],
    )


def test_compare_with_baseline_verified_when_all_checks_pass() -> None:
    baseline = _make_result(suite_kind="baseline", status="passed", passed_count=5)
    regression = _make_result(suite_kind="regression", status="passed", passed_count=5)
    security = _make_result(suite_kind="security", status="passed", passed_count=2)

    comparison = TestingTool.compare_with_baseline(baseline, regression, security)

    assert comparison.validation_status == "Verified"
    assert comparison.has_regressions is False
    assert comparison.security_checks_passed is True
    assert comparison.regression_checks_passed is True
    assert comparison.newly_failing_tests == []
    assert "scoped strictly to the executed test suites" in comparison.evidence_scope


def test_compare_with_baseline_distinguishes_pre_existing_failure_from_regression() -> None:
    baseline = _make_result(
        suite_kind="baseline",
        status="failed",
        exit_code=1,
        passed_count=4,
        failed_count=1,
        failed_tests=["tests/test_legacy.py::test_known_bug"],
    )
    regression = _make_result(
        suite_kind="regression",
        status="failed",
        exit_code=1,
        passed_count=4,
        failed_count=1,
        failed_tests=["tests/test_legacy.py::test_known_bug"],
    )
    security = _make_result(suite_kind="security", status="passed", passed_count=1)

    comparison = TestingTool.compare_with_baseline(baseline, regression, security)

    assert comparison.validation_status == "Verified"
    assert comparison.has_regressions is False
    assert comparison.newly_failing_tests == []
    assert comparison.pre_existing_failures == ["tests/test_legacy.py::test_known_bug"]


def test_compare_with_baseline_fails_when_patch_introduces_regression() -> None:
    baseline = _make_result(suite_kind="baseline", status="passed", passed_count=5)
    regression = _make_result(
        suite_kind="regression",
        status="failed",
        exit_code=1,
        passed_count=4,
        failed_count=1,
        failed_tests=["tests/test_app.py::test_create_user"],
    )
    security = _make_result(suite_kind="security", status="passed", passed_count=2)

    comparison = TestingTool.compare_with_baseline(baseline, regression, security)

    assert comparison.validation_status == "Failed"
    assert comparison.has_regressions is True
    assert comparison.newly_failing_tests == ["tests/test_app.py::test_create_user"]


def test_compare_with_baseline_fails_when_security_test_fails() -> None:
    baseline = _make_result(suite_kind="baseline", status="passed", passed_count=5)
    regression = _make_result(suite_kind="regression", status="passed", passed_count=5)
    security = _make_result(
        suite_kind="security",
        status="failed",
        exit_code=1,
        passed_count=0,
        failed_count=1,
        failed_tests=["tests/security/test_sqli.py::test_injection_blocked"],
    )

    comparison = TestingTool.compare_with_baseline(baseline, regression, security)

    assert comparison.validation_status == "Failed"
    assert comparison.has_regressions is False
    assert comparison.security_checks_passed is False


def test_compare_with_baseline_partially_verified_when_security_inconclusive() -> None:
    baseline = _make_result(suite_kind="baseline", status="passed", passed_count=5)
    regression = _make_result(suite_kind="regression", status="passed", passed_count=5)
    security = _make_result(suite_kind="security", status="no_tests", exit_code=5)

    comparison = TestingTool.compare_with_baseline(baseline, regression, security)

    assert comparison.validation_status == "Partially Verified"
    assert comparison.has_regressions is False
    assert comparison.security_checks_passed is False
    assert comparison.regression_checks_passed is True


def test_invalid_testing_tool_configuration_raises() -> None:
    with pytest.raises(TestingConfigurationError):
        TestingTool(default_timeout_seconds=0)

    with pytest.raises(TestingConfigurationError):
        TestingTool(max_output_chars=50)
    