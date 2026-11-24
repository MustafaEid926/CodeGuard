from collections.abc import Mapping
import time
from typing import Any, Final
import uuid

from pydantic import BaseModel, ConfigDict, Field

from app.sandbox.execution_policy import ValidatedSandboxSpec
from app.sandbox.resource_limits import (
    SandboxResourceLimits,
    create_default_resource_limits,
)


# ---------------------------------------------------------
# Constants
# ---------------------------------------------------------

MANAGED_BY_LABEL_KEY: Final[str] = "managed_by"
MANAGED_BY_LABEL_VALUE: Final[str] = "codeguard"
COMPONENT_LABEL_KEY: Final[str] = "component"
COMPONENT_LABEL_VALUE: Final[str] = "sandbox"
RUN_ID_LABEL_KEY: Final[str] = "codeguard_run_id"

CONTAINER_NAME_PREFIX: Final[str] = "codeguard-sbx"
POSIX_TIMEOUT_EXIT_CODE: Final[int] = 124
DEFAULT_DAEMON_TIMEOUT_SECONDS: Final[int] = 30


# ---------------------------------------------------------
# Exceptions
# ---------------------------------------------------------


class ContainerManagerError(Exception):
    """Base exception for Docker sandbox container lifecycle operations."""


class ContainerConfigurationError(ContainerManagerError):
    """Raised when Docker SDK is missing or ContainerManager is misconfigured."""


class ContainerDaemonError(ContainerManagerError):
    """Raised when the Docker daemon cannot be reached."""


class ContainerImageNotFoundError(ContainerManagerError):
    """Raised when the configured sandbox Docker image does not exist locally."""


class ContainerExecutionError(ContainerManagerError):
    """Raised when container creation, startup, or execution fails unexpectedly."""


# ---------------------------------------------------------
# Structured Output Models
# ---------------------------------------------------------


class ContainerRunRecord(BaseModel):
    """Complete execution outcome and audit record of an ephemeral sandbox run."""

    model_config = ConfigDict(frozen=True)

    run_id: str
    container_id: str
    container_name: str
    image: str
    command: list[str]
    exit_code: int
    timed_out: bool = False
    duration_seconds: float = Field(ge=0.0)
    stdout: str = ""
    stderr: str = ""
    logs_truncated: bool = False
    removed: bool = True


# ---------------------------------------------------------
# Docker Container Manager
# ---------------------------------------------------------


class DockerContainerManager:
    """
    Manages ephemeral Docker containers for CodeGuard's Sandbox
    (Blueprint Sections 16 and 22.2).

    Lifecycle & security guarantees:
    - Creates containers strictly from a policy-validated ValidatedSandboxSpec
      and bounded SandboxResourceLimits.
    - Enforces hard execution timeout with graceful stop -> force kill escalation.
    - Truncates raw stdout/stderr byte streams to max_log_bytes before decoding
      to prevent host memory exhaustion from noisy or malicious test runs.
    - Guarantees forced container and anonymous volume removal in a finally block.
    """

    def __init__(
        self,
        *,
        client: Any | None = None,
        daemon_timeout_seconds: int = DEFAULT_DAEMON_TIMEOUT_SECONDS,
    ) -> None:
        if daemon_timeout_seconds <= 0:
            raise ContainerConfigurationError(
                "daemon_timeout_seconds must be a positive integer."
            )
        self._client = client
        self._daemon_timeout_seconds = daemon_timeout_seconds

    # ---------------------------------------------------------
    # Public Lifecycle API
    # ---------------------------------------------------------

    def health_check(self) -> bool:
        """Verify connectivity with the local Docker daemon."""
        client = self._get_client()
        try:
            client.ping()
            return True
        except Exception as exc:
            raise ContainerDaemonError(
                f"Docker daemon ping failed: {exc}"
            ) from exc

    def run_ephemeral(
        self,
        spec: ValidatedSandboxSpec,
        *,
        limits: SandboxResourceLimits | None = None,
        timeout_seconds: int | None = None,
        run_id: str | None = None,
    ) -> ContainerRunRecord:
        """
        Create, start, wait on, collect bounded logs from, and forcibly destroy
        an isolated sandbox container for a single test execution.
        """
        effective_limits = limits or create_default_resource_limits()
        effective_timeout = effective_limits.resolve_timeout(timeout_seconds)
        effective_run_id = (run_id or uuid.uuid4().hex[:16]).strip()
        container_name = f"{CONTAINER_NAME_PREFIX}-{effective_run_id}"

        client = self._get_client()
        create_kwargs = self._build_create_kwargs(
            spec=spec,
            limits=effective_limits,
            container_name=container_name,
            run_id=effective_run_id,
        )

        container: Any | None = None
        container_id = ""
        timed_out = False
        exit_code = 1
        stdout_text = ""
        stderr_text = ""
        logs_truncated = False
        removed = False

        started_at = time.monotonic()

        try:
            container = self._create_container(client, create_kwargs, spec.image)
            container_id = str(getattr(container, "id", "") or container_name)

            try:
                container.start()
            except Exception as exc:
                raise ContainerExecutionError(
                    f"Failed to start sandbox container '{container_name}': {exc}"
                ) from exc

            try:
                wait_result = container.wait(timeout=effective_timeout)
                exit_code = self._extract_exit_code(wait_result)
            except Exception as exc:
                if self._is_timeout_exception(exc):
                    timed_out = True
                    exit_code = POSIX_TIMEOUT_EXIT_CODE
                    self._terminate_timed_out_container(
                        container,
                        grace_seconds=effective_limits.stop_grace_seconds,
                    )
                else:
                    raise ContainerExecutionError(
                        f"Error while waiting for sandbox container "
                        f"'{container_name}': {exc}"
                    ) from exc

            stdout_text, stderr_text, logs_truncated = self._collect_bounded_logs(
                container,
                max_log_bytes=effective_limits.max_log_bytes,
            )

        finally:
            if container is not None:
                removed = self._force_remove_container(container)

        duration = round(time.monotonic() - started_at, 4)

        return ContainerRunRecord(
            run_id=effective_run_id,
            container_id=container_id,
            container_name=container_name,
            image=spec.image,
            command=list(spec.command),
            exit_code=exit_code,
            timed_out=timed_out,
            duration_seconds=duration,
            stdout=stdout_text,
            stderr=stderr_text,
            logs_truncated=logs_truncated,
            removed=removed,
        )

    def cleanup_orphaned_containers(self) -> int:
        """
        Find and force-remove any leftover containers labeled as managed by
        CodeGuard's sandbox. Returns the count of removed containers.
        """
        client = self._get_client()
        try:
            orphans = client.containers.list(
                all=True,
                filters={
                    "label": [
                        f"{MANAGED_BY_LABEL_KEY}={MANAGED_BY_LABEL_VALUE}",
                        f"{COMPONENT_LABEL_KEY}={COMPONENT_LABEL_VALUE}",
                    ]
                },
            )
        except Exception as exc:
            raise ContainerDaemonError(
                f"Failed to list orphaned sandbox containers: {exc}"
            ) from exc

        removed_count = 0
        for container in orphans:
            if self._force_remove_container(container):
                removed_count += 1
        return removed_count

    def close(self) -> None:
        """Close the underlying Docker SDK client if initialized."""
        if self._client is not None and hasattr(self._client, "close"):
            try:
                self._client.close()
            finally:
                self._client = None

    # ---------------------------------------------------------
    # Container Configuration Builder
    # ---------------------------------------------------------

    @staticmethod
    def _build_create_kwargs(
        *,
        spec: ValidatedSandboxSpec,
        limits: SandboxResourceLimits,
        container_name: str,
        run_id: str,
    ) -> dict[str, Any]:
        volume_mode = "ro" if spec.workspace_read_only else "rw"

        kwargs: dict[str, Any] = {
            "image": spec.image,
            "name": container_name,
            "command": list(spec.command),
            "working_dir": spec.container_workspace_dir,
            "user": spec.user,
            "network_mode": spec.network_mode,
            "read_only": spec.read_only_root_fs,
            "privileged": spec.privileged,
            "cap_drop": list(spec.cap_drop),
            "security_opt": list(spec.security_opt),
            "ipc_mode": spec.ipc_mode,
            "environment": dict(spec.environment),
            "volumes": {
                spec.host_workspace_path: {
                    "bind": spec.container_workspace_dir,
                    "mode": volume_mode,
                }
            },
            "tmpfs": {
                "/tmp": limits.tmpfs_mount_options,
            },
            "labels": {
                MANAGED_BY_LABEL_KEY: MANAGED_BY_LABEL_VALUE,
                COMPONENT_LABEL_KEY: COMPONENT_LABEL_VALUE,
                RUN_ID_LABEL_KEY: run_id,
            },
            "detach": True,
            "stdin_open": False,
            "tty": False,
        }
        kwargs.update(limits.to_docker_host_config_kwargs())
        return kwargs

    # ---------------------------------------------------------
    # Internal Docker SDK Helpers
    # ---------------------------------------------------------

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client

        try:
            import docker
        except ImportError as exc:
            raise ContainerConfigurationError(
                "The 'docker' Python SDK package is required for Docker Sandbox "
                "execution. Install it with: pip install docker"
            ) from exc

        try:
            self._client = docker.from_env(timeout=self._daemon_timeout_seconds)
        except Exception as exc:
            raise ContainerDaemonError(
                f"Failed to connect to Docker daemon: {exc}"
            ) from exc

        return self._client

    @staticmethod
    def _create_container(
        client: Any,
        create_kwargs: dict[str, Any],
        image_name: str,
    ) -> Any:
        try:
            return client.containers.create(**create_kwargs)
        except Exception as exc:
            exc_name = type(exc).__name__.lower()
            msg_lower = str(exc).lower()
            if "imagenotfound" in exc_name or "no such image" in msg_lower:
                raise ContainerImageNotFoundError(
                    f"Sandbox Docker image '{image_name}' was not found locally. "
                    "Build or pull the sandbox image before running tests."
                ) from exc
            raise ContainerExecutionError(
                f"Failed to create sandbox container from image '{image_name}': {exc}"
            ) from exc

    @staticmethod
    def _extract_exit_code(wait_result: Any) -> int:
        if isinstance(wait_result, Mapping):
            raw_code = wait_result.get("StatusCode", 1)
            return int(raw_code)
        if isinstance(wait_result, int) and not isinstance(wait_result, bool):
            return wait_result
        return 1

    @staticmethod
    def _is_timeout_exception(exc: Exception) -> bool:
        if isinstance(exc, TimeoutError):
            return True
        name_lower = type(exc).__name__.lower()
        msg_lower = str(exc).lower()
        return (
            "timeout" in name_lower
            or "timed out" in msg_lower
            or "read timeout" in msg_lower
        )

    @staticmethod
    def _terminate_timed_out_container(
        container: Any,
        *,
        grace_seconds: int,
    ) -> None:
        try:
            container.stop(timeout=grace_seconds)
            return
        except Exception:
            pass

        if hasattr(container, "kill"):
            try:
                container.kill()
            except Exception:
                pass

    @classmethod
    def _collect_bounded_logs(
        cls,
        container: Any,
        *,
        max_log_bytes: int,
    ) -> tuple[str, str, bool]:
        """
        Retrieve stdout and stderr separately and cap each stream to
        max_log_bytes before UTF-8 decoding.
        """
        raw_stdout = b""
        raw_stderr = b""
        truncated = False

        try:
            out_chunk = container.logs(stdout=True, stderr=False)
            raw_stdout = cls._coerce_log_bytes(out_chunk)
        except Exception:
            raw_stdout = b""

        try:
            err_chunk = container.logs(stdout=False, stderr=True)
            raw_stderr = cls._coerce_log_bytes(err_chunk)
        except Exception:
            raw_stderr = b""

        if len(raw_stdout) > max_log_bytes:
            raw_stdout = raw_stdout[:max_log_bytes]
            truncated = True

        if len(raw_stderr) > max_log_bytes:
            raw_stderr = raw_stderr[:max_log_bytes]
            truncated = True

        stdout_text = raw_stdout.decode("utf-8", errors="replace")
        stderr_text = raw_stderr.decode("utf-8", errors="replace")
        return stdout_text, stderr_text, truncated

    @staticmethod
    def _coerce_log_bytes(raw: Any) -> bytes:
        if raw is None:
            return b""
        if isinstance(raw, bytes):
            return raw
        if isinstance(raw, bytearray):
            return bytes(raw)
        if isinstance(raw, str):
            return raw.encode("utf-8", errors="replace")
        return b""

    @staticmethod
    def _force_remove_container(container: Any) -> bool:
        try:
            container.remove(force=True, v=True)
            return True
        except Exception:
            return False
