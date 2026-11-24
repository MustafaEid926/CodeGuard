import json
from pathlib import Path

import pytest

from app.agents.testing_agent import (
    TestingAgent,
    TestingAgentConfigurationError,
    TestingAgentExecutionError,
)
from app.core.config import Settings
from app.core.langgraph.graph import ROUTE_FINISH, ROUTE_RETRY, route_after_evaluation
from app.core.langgraph.state import CodeGuardState
from app.tools.repository_tool import RepositoryTool
from app.tools.testing_tool import (
    SandboxExecutionOutput,
    SandboxExecutionRequest,
    TestingTool,
)


class FakeSandboxRunner:
    """In-memory SandboxRunner double for TestingAgent tests."""

    def __init__(
        self,
        outputs: list[SandboxExecutionOutput] | None = None,
        *,
        error: Exception | None = None,
    ) -> None:
        self._outputs = list(outputs or [])
        self._error = error
        self.requests: list[SandboxExecutionRequest] = []

    def run(self, request: SandboxExecutionRequest) -> SandboxExecutionOutput:
        self.requests.append(request)
        if self._error is not None:
            raise self._error
        if self._outputs:
            return self._outputs.pop(0)
        return SandboxExecutionOutput(
            exit_code=0,
            stdout="3 passed in 0.10s\n",
            duration_seconds=0.10,
            container_id="ctr-test",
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
def sample_repo_with_security_tests(tmp_path: Path) -> Path:
    repo = tmp_path / "repo_with_sec"
    (repo / "tests" / "security").mkdir(parents=True)
    (repo / "tests" / "test_app.py").write_text(
        "def test_ok():\n    assert True\n",
        encoding="utf-8",
    )
    (repo / "tests" / "security" / "test_sqli.py").write_text(
        "def test_sqli_blocked():\n    assert True\n",
        encoding="utf-8",
    )
    return repo


@pytest.fixture
def sample_repo_without_security_tests(tmp_path: Path) -> Path:
    repo = tmp_path / "repo_no_sec"
    (repo / "tests").mkdir(parents=True)
    (repo / "tests" / "test_app.py").write_text(
        "def test_ok():\n    assert True\n",
        encoding="utf-8",
    )
    return repo


# ---------------------------------------------------------
# Runner Selection & Full Baseline -> Validation -> Evaluation Flow
# ---------------------------------------------------------


def test_select_runner_prefers_detected_framework(
    test_settings: Settings,
    repo_tool: RepositoryTool,
) -> None:
    tool = TestingTool(
        sandbox_runner=FakeSandboxRunner(),
        settings=test_settings,
        repository_tool=repo_tool,
    )
    agent = TestingAgent(testing_tool=tool, repository_tool=repo_tool)

    assert agent.select_runner({"test_frameworks": ["vitest"]}) == "vitest"
    assert agent.select_runner({"test_frameworks": ["pytest", "jest"]}) == "pytest"
    assert agent.select_runner({}) == "pytest"


def test_end_to_end_verified_flow_updates_valid_state_keys(
    test_settings: Settings,
    repo_tool: RepositoryTool,
    sample_repo_with_security_tests: Path,
) -> None:
    sandbox = FakeSandboxRunner(
        [
            # 1) Baseline test run
            SandboxExecutionOutput(exit_code=0, stdout="4 passed in 0.15s\n", duration_seconds=0.15),
            # 2) Post-patch regression run
            SandboxExecutionOutput(exit_code=0, stdout="4 passed in 0.14s\n", duration_seconds=0.14),
            # 3) Post-patch security run (auto-discovered tests/security)
            SandboxExecutionOutput(exit_code=0, stdout="2 passed in 0.08s\n", duration_seconds=0.08),
        ]
    )
    testing_tool = TestingTool(
        sandbox_runner=sandbox,
        settings=test_settings,
        repository_tool=repo_tool,
    )
    agent = TestingAgent(testing_tool=testing_tool, repository_tool=repo_tool)

    temp_ws = repo_tool.create_temporary_workspace(
        sample_repo_with_security_tests,
        workspace_prefix="patch_try",
    )
    try:
        state: CodeGuardState = {
            "scan_id": "scan-1",
            "repository_path": str(sample_repo_with_security_tests),
            "temporary_workspace": str(temp_ws),
            "repository_metadata": {"test_frameworks": ["pytest"]},
            "selected_vulnerability": {"vulnerability_id": "vuln-1"},
            "generated_patch": {"status": "applied"},
            "applied_patch_path": str(temp_ws / "tests" / "test_app.py"),
            "retry_count": 0,
            "max_retries": 2,
        }

        baseline_update = agent.run_baseline_on_state(state)
        state.update(baseline_update)  # type: ignore[typeddict-item]

        validation_update = agent.run_validation_tests_on_state(state)
        state.update(validation_update)  # type: ignore[typeddict-item]

        eval_update = agent.evaluate_on_state(state)
        state.update(eval_update)  # type: ignore[typeddict-item]
    finally:
        repo_tool.cleanup_temporary_workspace(temp_ws)

    valid_keys = set(CodeGuardState.__annotations__.keys())
    assert set(baseline_update.keys()).issubset(valid_keys)
    assert set(validation_update.keys()).issubset(valid_keys)
    assert set(eval_update.keys()).issubset(valid_keys)

    assert state["validation_status"] == "Verified"
    assert route_after_evaluation(state) == ROUTE_FINISH
    assert len(sandbox.requests) == 3
    assert "tests/security" in sandbox.requests[2].command

    # Must be JSON-serializable for LangGraph checkpointing.
    serialized = json.dumps(dict(state))
    assert "Verified" in serialized


def test_regression_failure_triggers_retry_and_structured_diagnosis(
    test_settings: Settings,
    repo_tool: RepositoryTool,
    sample_repo_with_security_tests: Path,
) -> None:
    sandbox = FakeSandboxRunner(
        [
            SandboxExecutionOutput(exit_code=0, stdout="4 passed in 0.12s\n", duration_seconds=0.12),
            SandboxExecutionOutput(
                exit_code=1,
                stdout=(
                    "FAILED tests/test_app.py::test_login - AssertionError\n"
                    "3 passed, 1 failed in 0.14s\n"
                ),
                duration_seconds=0.14,
            ),
            SandboxExecutionOutput(exit_code=0, stdout="2 passed in 0.08s\n", duration_seconds=0.08),
        ]
    )
    testing_tool = TestingTool(
        sandbox_runner=sandbox,
        settings=test_settings,
        repository_tool=repo_tool,
    )
    agent = TestingAgent(testing_tool=testing_tool, repository_tool=repo_tool)

    temp_ws = repo_tool.create_temporary_workspace(sample_repo_with_security_tests)
    try:
        state: CodeGuardState = {
            "repository_path": str(sample_repo_with_security_tests),
            "temporary_workspace": str(temp_ws),
            "selected_vulnerability": {"vulnerability_id": "vuln-1"},
            "generated_patch": {"status": "applied"},
            "applied_patch_path": str(temp_ws / "tests" / "test_app.py"),
            "retry_count": 0,
            "max_retries": 2,
            "execution_errors": [],
        }

        state.update(agent.run_baseline_on_state(state))  # type: ignore[typeddict-item]
        state.update(agent.run_validation_tests_on_state(state))  # type: ignore[typeddict-item]
        state.update(agent.evaluate_on_state(state))  # type: ignore[typeddict-item]

        assert state["validation_status"] == "Failed"
        assert route_after_evaluation(state) == ROUTE_RETRY

        failure_update = agent.analyze_failure_on_state(state)
        state.update(failure_update)  # type: ignore[typeddict-item]
    finally:
        repo_tool.cleanup_temporary_workspace(temp_ws)

    assert state["retry_count"] == 1
    last_err = state["execution_errors"][-1]
    assert last_err["stage"] == "analyze_failure"
    assert last_err["category"] == "regression_failure"
    assert last_err["newly_failing_tests"] == ["tests/test_app.py::test_login"]
    assert len(last_err["recommended_next_steps"]) >= 1


def test_missing_dedicated_security_tests_marks_partially_verified(
    test_settings: Settings,
    repo_tool: RepositoryTool,
    sample_repo_without_security_tests: Path,
) -> None:
    sandbox = FakeSandboxRunner(
        [
            SandboxExecutionOutput(exit_code=0, stdout="3 passed in 0.10s\n", duration_seconds=0.10),
            SandboxExecutionOutput(exit_code=0, stdout="3 passed in 0.10s\n", duration_seconds=0.10),
        ]
    )
    testing_tool = TestingTool(
        sandbox_runner=sandbox,
        settings=test_settings,
        repository_tool=repo_tool,
    )
    agent = TestingAgent(testing_tool=testing_tool, repository_tool=repo_tool)

    temp_ws = repo_tool.create_temporary_workspace(sample_repo_without_security_tests)
    try:
        state: CodeGuardState = {
            "repository_path": str(sample_repo_without_security_tests),
            "temporary_workspace": str(temp_ws),
            "selected_vulnerability": {"vulnerability_id": "vuln-1"},
            "generated_patch": {"status": "applied"},
            "applied_patch_path": str(temp_ws / "tests" / "test_app.py"),
            "retry_count": 0,
            "max_retries": 2,
        }
        state.update(agent.run_baseline_on_state(state))  # type: ignore[typeddict-item]
        state.update(agent.run_validation_tests_on_state(state))  # type: ignore[typeddict-item]
        state.update(agent.evaluate_on_state(state))  # type: ignore[typeddict-item]
    finally:
        repo_tool.cleanup_temporary_workspace(temp_ws)

    # Without security tests, must NEVER falsely claim 'Verified'.
    assert state["validation_status"] == "Partially Verified"
    assert state["security_test_results"] == {}
    assert len(sandbox.requests) == 2


def test_no_selected_vulnerability_exits_workflow_without_retry_loop(
    test_settings: Settings,
    repo_tool: RepositoryTool,
) -> None:
    sandbox = FakeSandboxRunner([], error=AssertionError("Sandbox must not be called"))
    testing_tool = TestingTool(
        sandbox_runner=sandbox,
        settings=test_settings,
        repository_tool=repo_tool,
    )
    agent = TestingAgent(testing_tool=testing_tool, repository_tool=repo_tool)

    state: CodeGuardState = {
        "selected_vulnerability": {},
        "retry_count": 0,
        "max_retries": 2,
    }
    state.update(agent.run_validation_tests_on_state(state))  # type: ignore[typeddict-item]
    state.update(agent.evaluate_on_state(state))  # type: ignore[typeddict-item]

    assert state["validation_status"] == "No Action Required"
    assert route_after_evaluation(state) == ROUTE_FINISH


def test_failed_patch_skips_sandbox_and_diagnoses_patch_application_error(
    test_settings: Settings,
    repo_tool: RepositoryTool,
) -> None:
    sandbox = FakeSandboxRunner([], error=AssertionError("Sandbox must not be called"))
    testing_tool = TestingTool(
        sandbox_runner=sandbox,
        settings=test_settings,
        repository_tool=repo_tool,
    )
    agent = TestingAgent(testing_tool=testing_tool, repository_tool=repo_tool)

    state: CodeGuardState = {
        "selected_vulnerability": {"vulnerability_id": "vuln-1"},
        "generated_patch": {
            "status": "failed",
            "error": "Hunk #1 does not match target file.",
        },
        "applied_patch_path": "",
        "temporary_workspace": "",
        "retry_count": 0,
        "max_retries": 2,
        "execution_errors": [],
    }

    state.update(agent.run_validation_tests_on_state(state))  # type: ignore[typeddict-item]
    state.update(agent.evaluate_on_state(state))  # type: ignore[typeddict-item]
    assert state["validation_status"] == "Failed"
    assert route_after_evaluation(state) == ROUTE_RETRY

    state.update(agent.analyze_failure_on_state(state))  # type: ignore[typeddict-item]
    assert state["retry_count"] == 1
    assert state["execution_errors"][-1]["category"] == "patch_application_error"


def test_sandbox_failure_raises_by_default_and_captures_when_soft_mode_enabled(
    test_settings: Settings,
    repo_tool: RepositoryTool,
    sample_repo_with_security_tests: Path,
) -> None:
    failing_sandbox = FakeSandboxRunner(error=RuntimeError("Docker container OOM"))
    testing_tool = TestingTool(
        sandbox_runner=failing_sandbox,
        settings=test_settings,
        repository_tool=repo_tool,
    )

    strict_agent = TestingAgent(testing_tool=testing_tool, repository_tool=repo_tool)
    with pytest.raises(TestingAgentExecutionError, match="Docker container OOM"):
        strict_agent.run_baseline(sample_repo_with_security_tests)

    soft_agent = TestingAgent(
        testing_tool=testing_tool,
        repository_tool=repo_tool,
        capture_sandbox_errors_in_state=True,
    )
    update = soft_agent.run_baseline_on_state(
        {"repository_path": str(sample_repo_with_security_tests)}
    )
    assert update["baseline_results"]["status"] == "error"
    assert len(update["execution_errors"]) == 1


def test_invalid_testing_agent_configuration_raises() -> None:
    with pytest.raises(TestingAgentConfigurationError):
        TestingAgent(default_runner="shell")  # type: ignore[arg-type]