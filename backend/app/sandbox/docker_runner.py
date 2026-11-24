from pathlib import Path
from typing import Any

from app.core.config import Settings, get_settings
from app.sandbox.container_manager import (
    ContainerManagerError,
    ContainerRunRecord,
    DockerContainerManager,
)
from app.sandbox.execution_policy import (
    DEFAULT_CONTAINER_USER,
    DEFAULT_SANDBOX_IMAGE,
    ExecutionPolicyError,
    ExecutionPolicyViolationError,
    SandboxExecutionPolicy,
)
from app.sandbox.resource_limits import (
    ResourceLimitsError,
    SandboxResourceLimits,
    create_default_resource_limits,
)
from app.tools.repository_tool import RepositoryTool
from app.tools.testing_tool import (
    SandboxExecutionOutput,
    SandboxExecutionRequest,
)


# ---------------------------------------------------------
# Exceptions
# ---------------------------------------------------------


class DockerSandboxError(Exception):
    """Base exception for Docker sandbox runner operations."""


class DockerSandboxConfigurationError(DockerSandboxError):
    """Raised when DockerSandboxRunner is initialized with invalid settings."""


class DockerSandboxPolicyError(DockerSandboxError):
    """Raised when a test execution request violates sandbox security policy."""


class DockerSandboxValidationError(DockerSandboxError):
    """Raised when execution parameters (such as timeout) are out of bounds."""


class DockerSandboxExecutionError(DockerSandboxError):
    """Raised when Docker container creation or execution fails unexpectedly."""


# ---------------------------------------------------------
# Docker Sandbox Runner (Implements SandboxRunner Protocol)
# ---------------------------------------------------------


class DockerSandboxRunner:
    """
    Production Docker Sandbox implementation of TestingTool's SandboxRunner
    protocol (Blueprint Sections 8.5, 16, 22.2, and 22.4).

    Execution flow:
    1. Validate workspace confinement, command allowlist, non-root execution,
       network isolation, and environment sanitization via SandboxExecutionPolicy.
    2. Resolve and bound execution timeout via SandboxResourceLimits.
    3. Execute the command inside an ephemeral, read-only, cap-dropped Docker
       container via DockerContainerManager with guaranteed cleanup.
    4. Return a normalized SandboxExecutionOutput to TestingTool.
    """

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        policy: SandboxExecutionPolicy | None = None,
        limits: SandboxResourceLimits | None = None,
        container_manager: DockerContainerManager | None = None,
        repository_tool: RepositoryTool | None = None,
        image: str = DEFAULT_SANDBOX_IMAGE,
        container_user: str = DEFAULT_CONTAINER_USER,
        allowed_workspaces_root: Path | str | None = None,
        docker_client: Any | None = None,
    ) -> None:
        self._settings = settings or get_settings()

        resolved_workspaces_root: Path | str | None = allowed_workspaces_root
        if resolved_workspaces_root is None and repository_tool is not None:
            resolved_workspaces_root = repository_tool.temp_workspaces_root

        try:
            self._policy = policy or SandboxExecutionPolicy(
                settings=self._settings,
                image=image,
                container_user=container_user,
                allowed_workspaces_root=resolved_workspaces_root,
            )
            self._limits = limits or create_default_resource_limits()
            self._container_manager = container_manager or DockerContainerManager(
                client=docker_client
            )
        except (ExecutionPolicyError, ResourceLimitsError, ContainerManagerError) as exc:
            raise DockerSandboxConfigurationError(str(exc)) from exc

        self._last_run_record: ContainerRunRecord | None = None

    @property
    def policy(self) -> SandboxExecutionPolicy:
        return self._policy

    @property
    def limits(self) -> SandboxResourceLimits:
        return self._limits

    @property
    def container_manager(self) -> DockerContainerManager:
        return self._container_manager

    @property
    def last_run_record(self) -> ContainerRunRecord | None:
        """Return the detailed container audit record from the most recent run."""
        return self._last_run_record

    # ---------------------------------------------------------
    # SandboxRunner Protocol Implementation
    # ---------------------------------------------------------

    def run(self, request: SandboxExecutionRequest) -> SandboxExecutionOutput:
        """
        Validate and execute a SandboxExecutionRequest inside an isolated
        ephemeral Docker container.
        """
        raw_env = getattr(request, "environment", None)
        env_mapping = dict(raw_env) if raw_env else None

        try:
            validated_spec = self._policy.validate_request(
                workspace_path=request.workspace_path,
                command=request.command,
                network_disabled=request.network_disabled,
                read_only_root_fs=getattr(request, "read_only_root_fs", True),
                environment=env_mapping,
            )
        except ExecutionPolicyViolationError as exc:
            raise DockerSandboxPolicyError(str(exc)) from exc
        except ExecutionPolicyError as exc:
            raise DockerSandboxConfigurationError(str(exc)) from exc

        try:
            effective_timeout = self._limits.resolve_timeout(
                getattr(request, "timeout_seconds", None)
            )
        except ResourceLimitsError as exc:
            raise DockerSandboxValidationError(str(exc)) from exc

        try:
            record = self._container_manager.run_ephemeral(
                validated_spec,
                limits=self._limits,
                timeout_seconds=effective_timeout,
            )
        except ContainerManagerError as exc:
            raise DockerSandboxExecutionError(str(exc)) from exc

        self._last_run_record = record

        return SandboxExecutionOutput(
            exit_code=record.exit_code,
            stdout=record.stdout,
            stderr=record.stderr,
            timed_out=record.timed_out,
            duration_seconds=record.duration_seconds,
            container_id=record.container_id,
        )

    # ---------------------------------------------------------
    # Operational Helpers
    # ---------------------------------------------------------

    def health_check(self) -> bool:
        """Verify connectivity with the local Docker daemon."""
        try:
            return self._container_manager.health_check()
        except ContainerManagerError as exc:
            raise DockerSandboxExecutionError(str(exc)) from exc

    def cleanup_orphaned_containers(self) -> int:
        """Force-remove any orphaned CodeGuard sandbox containers."""
        try:
            return self._container_manager.cleanup_orphaned_containers()
        except ContainerManagerError as exc:
            raise DockerSandboxExecutionError(str(exc)) from exc

    def close(self) -> None:
        """Release underlying Docker client resources."""
        self._container_manager.close()


# ---------------------------------------------------------
# Factory Helper
# ---------------------------------------------------------


def create_docker_sandbox_runner(
    *,
    settings: Settings | None = None,
    repository_tool: RepositoryTool | None = None,
    image: str = DEFAULT_SANDBOX_IMAGE,
    container_user: str = DEFAULT_CONTAINER_USER,
    limits: SandboxResourceLimits | None = None,
    allowed_workspaces_root: Path | str | None = None,
    docker_client: Any | None = None,
) -> DockerSandboxRunner:
    """
    Construct a configured DockerSandboxRunner ready for injection into
    TestingTool(sandbox_runner=...).
    """
    return DockerSandboxRunner(
        settings=settings,
        repository_tool=repository_tool,
        image=image,
        container_user=container_user,
        limits=limits,
        allowed_workspaces_root=allowed_workspaces_root,
        docker_client=docker_client,
    )