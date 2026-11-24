from pathlib import Path
from typing import Any

import pytest

from app.core.config import Settings
from app.sandbox.container_manager import (
    ContainerDaemonError,
    ContainerExecutionError,
    ContainerImageNotFoundError,
    DockerContainerManager,
    POSIX_TIMEOUT_EXIT_CODE,
)
from app.sandbox.execution_policy import SandboxExecutionPolicy, ValidatedSandboxSpec
from app.sandbox.resource_limits import SandboxResourceLimits


class FakeContainer:
    """In-memory test double mimicking docker.models.containers.Container."""

    def __init__(
        self,
        *,
        container_id: str = "ctr-abcdef123456",
        exit_code: int = 0,
        stdout_bytes: bytes = b"3 passed in 0.12s\n",
        stderr_bytes: bytes = b"",
        wait_error: Exception | None = None,
        start_error: Exception | None = None,
        stop_error: Exception | None = None,
    ) -> None:
        self.id = container_id
        self._exit_code = exit_code
        self._stdout_bytes = stdout_bytes
        self._stderr_bytes = stderr_bytes
        self._wait_error = wait_error
        self._start_error = start_error
        self._stop_error = stop_error

        self.started = False
        self.wait_timeouts: list[int] = []
        self.stopped_timeouts: list[int] = []
        self.killed = False
        self.removed_calls: list[dict[str, Any]] = []

    def start(self) -> None:
        if self._start_error is not None:
            raise self._start_error
        self.started = True

    def wait(self, *, timeout: int) -> dict[str, int]:
        self.wait_timeouts.append(timeout)
        if self._wait_error is not None:
            raise self._wait_error
        return {"StatusCode": self._exit_code}

    def stop(self, *, timeout: int) -> None:
        self.stopped_timeouts.append(timeout)
        if self._stop_error is not None:
            raise self._stop_error

    def kill(self) -> None:
        self.killed = True

    def logs(self, *, stdout: bool = True, stderr: bool = True) -> bytes:
        if stdout and not stderr:
            return self._stdout_bytes
        if stderr and not stdout:
            return self._stderr_bytes
        return self._stdout_bytes + self._stderr_bytes

    def remove(self, *, force: bool = False, v: bool = False) -> None:
        self.removed_calls.append({"force": force, "v": v})


class FakeContainersCollection:
    def __init__(
        self,
        container: FakeContainer | None = None,
        *,
        create_error: Exception | None = None,
        listed_orphans: list[FakeContainer] | None = None,
    ) -> None:
        self._container = container or FakeContainer()
        self._create_error = create_error
        self._listed_orphans = listed_orphans or []
        self.created_kwargs: list[dict[str, Any]] = []
        self.list_calls: list[dict[str, Any]] = []

    def create(self, **kwargs: Any) -> FakeContainer:
        self.created_kwargs.append(dict(kwargs))
        if self._create_error is not None:
            raise self._create_error
        return self._container

    def list(self, **kwargs: Any) -> list[FakeContainer]:
        self.list_calls.append(dict(kwargs))
        return list(self._listed_orphans)


class FakeDockerClient:
    def __init__(
        self,
        container: FakeContainer | None = None,
        *,
        create_error: Exception | None = None,
        ping_error: Exception | None = None,
        listed_orphans: list[FakeContainer] | None = None,
    ) -> None:
        self.containers = FakeContainersCollection(
            container,
            create_error=create_error,
            listed_orphans=listed_orphans,
        )
        self._ping_error = ping_error
        self.closed = False

    def ping(self) -> bool:
        if self._ping_error is not None:
            raise self._ping_error
        return True

    def close(self) -> None:
        self.closed = True


@pytest.fixture
def validated_spec(tmp_path: Path) -> ValidatedSandboxSpec:
    repos_dir = tmp_path / "repos"
    repos_dir.mkdir()
    temp_root = tmp_path / "temp_workspaces"
    temp_root.mkdir()
    ws = temp_root / "ws_001"
    ws.mkdir()

    settings = Settings(
        app_env="testing",
        repository_storage_path=repos_dir,
        docker_sandbox_enabled=True,
        sandbox_network_disabled=True,
    )
    policy = SandboxExecutionPolicy(
        settings=settings,
        allowed_workspaces_root=temp_root,
    )
    return policy.validate_request(
        workspace_path=ws,
        command=["pytest", "-q", "tests/test_app.py"],
    )


def test_run_ephemeral_applies_full_isolation_and_removes_container(
    validated_spec: ValidatedSandboxSpec,
) -> None:
    fake_ctr = FakeContainer(
        exit_code=0,
        stdout_bytes=b"5 passed in 0.21s\n",
        stderr_bytes=b"",
    )
    fake_client = FakeDockerClient(fake_ctr)
    limits = SandboxResourceLimits(
        cpu_cores=1.5,
        memory_limit_mb=512,
        pids_limit=64,
        timeout_seconds=90,
    )

    manager = DockerContainerManager(client=fake_client)
    record = manager.run_ephemeral(
        validated_spec,
        limits=limits,
        run_id="testrun01",
    )

    assert record.run_id == "testrun01"
    assert record.container_name == "codeguard-sbx-testrun01"
    assert record.exit_code == 0
    assert record.timed_out is False
    assert record.stdout == "5 passed in 0.21s\n"
    assert record.logs_truncated is False
    assert record.removed is True

    assert fake_ctr.started is True
    assert fake_ctr.wait_timeouts == [90]
    assert fake_ctr.removed_calls == [{"force": True, "v": True}]

    created = fake_client.containers.created_kwargs[0]
    assert created["network_mode"] == "none"
    assert created["read_only"] is True
    assert created["privileged"] is False
    assert created["user"] == "65532:65532"
    assert created["cap_drop"] == ["ALL"]
    assert created["security_opt"] == ["no-new-privileges:true"]
    assert created["ipc_mode"] == "none"
    assert created["nano_cpus"] == 1_500_000_000
    assert created["mem_limit"] == 512 * 1024 * 1024
    assert created["pids_limit"] == 64
    assert created["tmpfs"] == {"/tmp": "rw,noexec,nosuid,nodev,size=128m"}
    assert created["labels"]["managed_by"] == "codeguard"


def test_run_ephemeral_handles_timeout_with_stop_kill_fallback_and_cleanup(
    validated_spec: ValidatedSandboxSpec,
) -> None:
    fake_ctr = FakeContainer(
        stdout_bytes=b"running infinite loop...\n",
        wait_error=TimeoutError("Read timed out."),
        stop_error=RuntimeError("Graceful stop timed out"),
    )
    fake_client = FakeDockerClient(fake_ctr)
    limits = SandboxResourceLimits(timeout_seconds=10, stop_grace_seconds=2)

    manager = DockerContainerManager(client=fake_client)
    record = manager.run_ephemeral(validated_spec, limits=limits)

    assert record.timed_out is True
    assert record.exit_code == POSIX_TIMEOUT_EXIT_CODE
    assert "running infinite loop" in record.stdout
    assert fake_ctr.stopped_timeouts == [2]
    assert fake_ctr.killed is True
    assert fake_ctr.removed_calls == [{"force": True, "v": True}]


def test_run_ephemeral_truncates_excessive_logs_before_decoding(
    validated_spec: ValidatedSandboxSpec,
) -> None:
    huge_stdout = b"A" * 20_000
    fake_ctr = FakeContainer(exit_code=1, stdout_bytes=huge_stdout)
    fake_client = FakeDockerClient(fake_ctr)
    limits = SandboxResourceLimits(max_log_bytes=4_096)

    manager = DockerContainerManager(client=fake_client)
    record = manager.run_ephemeral(validated_spec, limits=limits)

    assert record.exit_code == 1
    assert record.logs_truncated is True
    assert len(record.stdout) == 4_096


def test_container_is_always_removed_even_when_start_fails(
    validated_spec: ValidatedSandboxSpec,
) -> None:
    fake_ctr = FakeContainer(start_error=RuntimeError("OCI runtime failure"))
    fake_client = FakeDockerClient(fake_ctr)

    manager = DockerContainerManager(client=fake_client)
    with pytest.raises(ContainerExecutionError, match="Failed to start"):
        manager.run_ephemeral(validated_spec)

    assert fake_ctr.removed_calls == [{"force": True, "v": True}]


def test_image_not_found_and_daemon_ping_errors_are_wrapped_cleanly(
    validated_spec: ValidatedSandboxSpec,
) -> None:
    class ImageNotFound(Exception):
        pass

    missing_img_client = FakeDockerClient(
        create_error=ImageNotFound("No such image: codeguard-sandbox:latest")
    )
    manager = DockerContainerManager(client=missing_img_client)

    with pytest.raises(ContainerImageNotFoundError, match="was not found locally"):
        manager.run_ephemeral(validated_spec)

    down_client = FakeDockerClient(ping_error=ConnectionError("Daemon socket closed"))
    down_manager = DockerContainerManager(client=down_client)
    with pytest.raises(ContainerDaemonError, match="ping failed"):
        down_manager.health_check()


def test_cleanup_orphaned_containers_removes_all_labeled_containers() -> None:
    orphan_1 = FakeContainer(container_id="orphan-1")
    orphan_2 = FakeContainer(container_id="orphan-2")
    client = FakeDockerClient(listed_orphans=[orphan_1, orphan_2])

    manager = DockerContainerManager(client=client)
    removed = manager.cleanup_orphaned_containers()

    assert removed == 2
    assert orphan_1.removed_calls == [{"force": True, "v": True}]
    assert orphan_2.removed_calls == [{"force": True, "v": True}]
    manager.close()
    assert client.closed is True