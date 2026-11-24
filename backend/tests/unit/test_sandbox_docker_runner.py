from pathlib import Path
from typing import Any

import pytest

from app.agents.testing_agent import TestingAgent
from app.core.config import Settings
from app.sandbox.docker_runner import (
    DockerSandboxConfigurationError,
    DockerSandboxExecutionError,
    DockerSandboxPolicyError,
    DockerSandboxRunner,
    DockerSandboxValidationError,
    create_docker_sandbox_runner,
)
from app.sandbox.resource_limits import SandboxResourceLimits
from app.tools.repository_tool import RepositoryTool
from app.tools.testing_tool import (
    SandboxExecutionRequest,
    SandboxRunner,
    TestingTool,
    TestingToolError,
)


class FakeContainer:
    def __init__(
        self,
        *,
        container_id: str = "ctr-sandbox-999",
        exit_code: int = 0,
        stdout_bytes: bytes = b"2 passed in 0.09s\n",
        stderr_bytes: bytes = b"",
        wait_error: Exception | None = None,
    ) -> None:
        self.id = container_id
        self._exit_code = exit_code
        self._stdout_bytes = stdout_bytes
        self._stderr_bytes = stderr_bytes
        self._wait_error = wait_error
        self.removed = False

    def start(self) -> None:
        pass

    def wait(self, *, timeout: int) -> dict[str, int]:
        if self._wait_error is not None:
            raise self._wait_error
        return {"StatusCode": self._exit_code}

    def stop(self, *, timeout: int) -> None:
        pass

    def kill(self) -> None:
        pass

    def logs(self, *, stdout: bool = True, stderr: bool = True) -> bytes:
        if stdout and not stderr:
            return self._stdout_bytes
        if stderr and not stdout:
            return self._stderr_bytes
        return b""

    def remove(self, *, force: bool = False, v: bool = False) -> None:
        self.removed = True


class FakeDockerClient:
    def __init__(
        self,
        containers: list[FakeContainer] | None = None,
        *,
        create_error: Exception | None = None,
    ) -> None:
        self._containers = list(containers or [FakeContainer()])
        self._create_error = create_error
        self.created_specs: list[dict[str, Any]] = []
        self.containers = self

    def create(self, **kwargs: Any) -> FakeContainer:
        self.created_specs.append(dict(kwargs))
        if self._create_error is not None:
            raise self._create_error
        if len(self._containers) == 1:
            return self._containers[0]
        return self._containers.pop(0)

    def ping(self) -> bool:
        return True

    def close(self) -> None:
        pass


@pytest.fixture
def sandbox_env(tmp_path: Path) -> tuple[Settings, RepositoryTool, Path]:
    repo_storage = tmp_path / "repositories"
    repo_storage.mkdir()
    temp_root = tmp_path / "temp_workspaces"
    temp_root.mkdir()

    settings = Settings(
        app_env="testing",
        repository_storage_path=repo_storage,
        docker_sandbox_enabled=True,
        sandbox_network_disabled=True,
    )
    repo_tool = RepositoryTool(
        settings=settings,
        temp_workspaces_root=temp_root,
    )

    sample_repo = repo_storage / "demo_repo"
    (sample_repo / "tests" / "security").mkdir(parents=True)
    (sample_repo / "tests" / "test_app.py").write_text(
        "def test_ok():\n    assert True\n",
        encoding="utf-8",
    )
    (sample_repo / "tests" / "security" / "test_sqli.py").write_text(
        "def test_sqli():\n    assert True\n",
        encoding="utf-8",
    )

    return settings, repo_tool, sample_repo


# ---------------------------------------------------------
# Protocol Compliance & Direct Execution Tests
# ---------------------------------------------------------


def test_docker_sandbox_runner_satisfies_protocol_and_runs_isolated_container(
    sandbox_env: tuple[Settings, RepositoryTool, Path],
) -> None:
    settings, repo_tool, sample_repo = sandbox_env
    temp_ws = repo_tool.create_temporary_workspace(sample_repo, workspace_prefix="sbx")
    fake_ctr = FakeContainer(
        container_id="ctr-12345",
        exit_code=0,
        stdout_bytes=b"2 passed in 0.09s\n",
    )
    fake_docker = FakeDockerClient([fake_ctr])

    try:
        runner = create_docker_sandbox_runner(
            settings=settings,
            repository_tool=repo_tool,
            docker_client=fake_docker,
        )

        assert isinstance(runner, SandboxRunner)
        assert runner.health_check() is True

        output = runner.run(
            SandboxExecutionRequest(
                workspace_path=str(temp_ws),
                command=["pytest", "-q"],
                timeout_seconds=60,
                network_disabled=True,
            )
        )

        assert output.exit_code == 0
        assert output.stdout == "2 passed in 0.09s\n"
        assert output.timed_out is False
        assert output.container_id == "ctr-12345"
        assert fake_ctr.removed is True
        assert runner.last_run_record is not None
        assert runner.last_run_record.removed is True

        created = fake_docker.created_specs[0]
        assert created["network_mode"] == "none"
        assert created["read_only"] is True
        assert created["user"] == "65532:65532"
        assert created["cap_drop"] == ["ALL"]
    finally:
        repo_tool.cleanup_temporary_workspace(temp_ws)


# ---------------------------------------------------------
# End-to-End Integration With TestingTool & TestingAgent
# ---------------------------------------------------------


def test_end_to_end_testing_tool_and_testing_agent_with_docker_sandbox_runner(
    sandbox_env: tuple[Settings, RepositoryTool, Path],
) -> None:
    settings, repo_tool, sample_repo = sandbox_env
    fake_docker = FakeDockerClient(
        [
            FakeContainer(container_id="ctr-base", stdout_bytes=b"2 passed in 0.05s\n"),
            FakeContainer(container_id="ctr-reg", stdout_bytes=b"2 passed in 0.05s\n"),
            FakeContainer(container_id="ctr-sec", stdout_bytes=b"1 passed in 0.03s\n"),
        ]
    )

    runner = DockerSandboxRunner(
        settings=settings,
        repository_tool=repo_tool,
        docker_client=fake_docker,
    )
    testing_tool = TestingTool(
        sandbox_runner=runner,
        settings=settings,
        repository_tool=repo_tool,
    )
    testing_agent = TestingAgent(
        testing_tool=testing_tool,
        repository_tool=repo_tool,
    )

    patched_ws = repo_tool.create_temporary_workspace(sample_repo, workspace_prefix="patched")
    try:
        baseline = testing_agent.run_baseline(sample_repo)
        bundle = testing_agent.run_validation_tests(patched_ws)
        comparison = testing_agent.evaluate(
            baseline_results=baseline,
            regression_results=bundle.regression_test_results,
            security_results=bundle.security_test_results,
        )

        assert comparison.validation_status == "Verified"
        assert len(fake_docker.created_specs) == 3
        assert all(spec["network_mode"] == "none" for spec in fake_docker.created_specs)
    finally:
        repo_tool.cleanup_temporary_workspace(patched_ws)


# ---------------------------------------------------------
# Policy, Limits & Execution Error Wrapping Tests
# ---------------------------------------------------------


def test_runner_blocks_policy_violations_and_propagates_cleanly_through_testing_tool(
    sandbox_env: tuple[Settings, RepositoryTool, Path],
) -> None:
    settings, repo_tool, sample_repo = sandbox_env
    fake_docker = FakeDockerClient()
    runner = DockerSandboxRunner(
        settings=settings,
        repository_tool=repo_tool,
        docker_client=fake_docker,
    )

    # 1) Direct attempt to mount original repository directory must be blocked.
    with pytest.raises(DockerSandboxPolicyError, match="original repository storage"):
        runner.run(
            SandboxExecutionRequest(
                workspace_path=str(sample_repo),
                command=["pytest", "-q"],
                timeout_seconds=60,
                network_disabled=True,
            )
        )

    # 2) Shell command injection attempt must be blocked before creating any container.
    temp_ws = repo_tool.create_temporary_workspace(sample_repo)
    try:
        with pytest.raises(DockerSandboxPolicyError, match="forbidden"):
            runner.run(
                SandboxExecutionRequest(
                    workspace_path=str(temp_ws),
                    command=["sh", "-c", "pytest"],
                    timeout_seconds=60,
                    network_disabled=True,
                )
            )

        # 3) Timeout exceeding SandboxResourceLimits.max_timeout_seconds must be blocked.
        bounded_runner = DockerSandboxRunner(
            settings=settings,
            repository_tool=repo_tool,
            limits=SandboxResourceLimits(timeout_seconds=30, max_timeout_seconds=60),
            docker_client=fake_docker,
        )
        with pytest.raises(DockerSandboxValidationError, match="between 1s and 60s"):
            bounded_runner.run(
                SandboxExecutionRequest(
                    workspace_path=str(temp_ws),
                    command=["pytest"],
                    timeout_seconds=120,
                    network_disabled=True,
                )
            )

        # 4) TestingTool wraps runner backend errors cleanly into TestingToolError.
        broken_runner = DockerSandboxRunner(
            settings=settings,
            repository_tool=repo_tool,
            docker_client=FakeDockerClient(
                create_error=RuntimeError("Docker socket unavailable")
            ),
        )
        tool = TestingTool(
            sandbox_runner=broken_runner,
            settings=settings,
            repository_tool=repo_tool,
        )
        with pytest.raises(TestingToolError, match="Docker socket unavailable"):
            tool.run_regression_tests(temp_ws)
    finally:
        repo_tool.cleanup_temporary_workspace(temp_ws)

    assert fake_docker.created_specs == []


def test_docker_daemon_failure_wrapped_in_execution_error(
    sandbox_env: tuple[Settings, RepositoryTool, Path],
) -> None:
    settings, repo_tool, sample_repo = sandbox_env
    failing_docker = FakeDockerClient(
        create_error=RuntimeError("Docker daemon connection refused")
    )
    runner = DockerSandboxRunner(
        settings=settings,
        repository_tool=repo_tool,
        docker_client=failing_docker,
    )

    temp_ws = repo_tool.create_temporary_workspace(sample_repo)
    try:
        with pytest.raises(DockerSandboxExecutionError, match="connection refused"):
            runner.run(
                SandboxExecutionRequest(
                    workspace_path=str(temp_ws),
                    command=["pytest"],
                    timeout_seconds=60,
                    network_disabled=True,
                )
            )
    finally:
        repo_tool.cleanup_temporary_workspace(temp_ws)


def test_invalid_runner_configuration_raises() -> None:
    with pytest.raises(DockerSandboxConfigurationError):
        DockerSandboxRunner(container_user="root")

