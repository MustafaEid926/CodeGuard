import math
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field, model_validator


# ---------------------------------------------------------
# Constants & Hard Safety Ceilings
# ---------------------------------------------------------

DEFAULT_CPU_CORES: Final[float] = 1.0
MIN_CPU_CORES: Final[float] = 0.1
MAX_CPU_CORES: Final[float] = 4.0
NANO_CPUS_PER_CORE: Final[int] = 1_000_000_000

DEFAULT_MEMORY_LIMIT_MB: Final[int] = 512
MIN_MEMORY_LIMIT_MB: Final[int] = 64
MAX_MEMORY_LIMIT_MB: Final[int] = 4_096

DEFAULT_SHM_SIZE_MB: Final[int] = 64
MIN_SHM_SIZE_MB: Final[int] = 16
MAX_SHM_SIZE_MB: Final[int] = 512

DEFAULT_PIDS_LIMIT: Final[int] = 128
MIN_PIDS_LIMIT: Final[int] = 16
MAX_PIDS_LIMIT: Final[int] = 1_024

DEFAULT_TIMEOUT_SECONDS: Final[int] = 180
MIN_TIMEOUT_SECONDS: Final[int] = 1
MAX_TIMEOUT_SECONDS: Final[int] = 900
DEFAULT_STOP_GRACE_SECONDS: Final[int] = 5

DEFAULT_TMPFS_SIZE_MB: Final[int] = 128
MIN_TMPFS_SIZE_MB: Final[int] = 16
MAX_TMPFS_SIZE_MB: Final[int] = 1_024

DEFAULT_MAX_LOG_BYTES: Final[int] = 1_048_576  # 1 MB
MIN_MAX_LOG_BYTES: Final[int] = 4_096
MAX_MAX_LOG_BYTES: Final[int] = 10 * 1_048_576  # 10 MB

DEFAULT_NOFILE_LIMIT: Final[int] = 1_024
BYTES_PER_MB: Final[int] = 1024 * 1024


# ---------------------------------------------------------
# Exceptions
# ---------------------------------------------------------


class ResourceLimitsError(ValueError):
    """Raised when sandbox resource limits are invalid or unsafe."""


# ---------------------------------------------------------
# Resource Limits Specification
# ---------------------------------------------------------


class SandboxResourceLimits(BaseModel):
    """
    Bounded compute, memory, process, storage, and execution limits enforced on
    every Docker Sandbox container (Blueprint Sections 16 and 22.2).

    Security guarantees:
    - Caps CPU cores via nano_cpus to prevent host CPU starvation.
    - Enforces hard RAM ceiling with swap disabled by default
      (memory_swap_mb == memory_limit_mb) to prevent disk-thrashing DoS.
    - Enforces pids_limit to neutralize fork bombs inside untrusted test suites.
    - Bounds execution timeout, tmpfs scratch space, open file descriptors,
      and captured stdout/stderr log bytes.
    """

    model_config = ConfigDict(frozen=True)

    cpu_cores: float = Field(
        default=DEFAULT_CPU_CORES,
        ge=MIN_CPU_CORES,
        le=MAX_CPU_CORES,
    )
    memory_limit_mb: int = Field(
        default=DEFAULT_MEMORY_LIMIT_MB,
        ge=MIN_MEMORY_LIMIT_MB,
        le=MAX_MEMORY_LIMIT_MB,
    )
    memory_swap_mb: int | None = Field(
        default=None,
        ge=MIN_MEMORY_LIMIT_MB,
        le=MAX_MEMORY_LIMIT_MB * 2,
    )
    shm_size_mb: int = Field(
        default=DEFAULT_SHM_SIZE_MB,
        ge=MIN_SHM_SIZE_MB,
        le=MAX_SHM_SIZE_MB,
    )
    pids_limit: int = Field(
        default=DEFAULT_PIDS_LIMIT,
        ge=MIN_PIDS_LIMIT,
        le=MAX_PIDS_LIMIT,
    )
    timeout_seconds: int = Field(
        default=DEFAULT_TIMEOUT_SECONDS,
        ge=MIN_TIMEOUT_SECONDS,
        le=MAX_TIMEOUT_SECONDS,
    )
    max_timeout_seconds: int = Field(
        default=MAX_TIMEOUT_SECONDS,
        ge=MIN_TIMEOUT_SECONDS,
        le=MAX_TIMEOUT_SECONDS,
    )
    stop_grace_seconds: int = Field(
        default=DEFAULT_STOP_GRACE_SECONDS,
        ge=1,
        le=30,
    )
    tmpfs_size_mb: int = Field(
        default=DEFAULT_TMPFS_SIZE_MB,
        ge=MIN_TMPFS_SIZE_MB,
        le=MAX_TMPFS_SIZE_MB,
    )
    max_log_bytes: int = Field(
        default=DEFAULT_MAX_LOG_BYTES,
        ge=MIN_MAX_LOG_BYTES,
        le=MAX_MAX_LOG_BYTES,
    )
    nofile_limit: int = Field(
        default=DEFAULT_NOFILE_LIMIT,
        ge=64,
        le=8_192,
    )

    @model_validator(mode="after")
    def validate_cross_field_bounds(self) -> "SandboxResourceLimits":
        if not math.isfinite(self.cpu_cores):
            raise ResourceLimitsError("cpu_cores must be a finite float.")

        if self.timeout_seconds > self.max_timeout_seconds:
            raise ResourceLimitsError(
                f"timeout_seconds ({self.timeout_seconds}) cannot exceed "
                f"max_timeout_seconds ({self.max_timeout_seconds})."
            )

        if self.shm_size_mb > self.memory_limit_mb:
            raise ResourceLimitsError(
                f"shm_size_mb ({self.shm_size_mb}) cannot exceed "
                f"memory_limit_mb ({self.memory_limit_mb})."
            )

        effective_swap = (
            self.memory_limit_mb
            if self.memory_swap_mb is None
            else self.memory_swap_mb
        )
        if effective_swap < self.memory_limit_mb:
            raise ResourceLimitsError(
                f"memory_swap_mb ({effective_swap}) cannot be less than "
                f"memory_limit_mb ({self.memory_limit_mb})."
            )

        if self.memory_swap_mb is None:
            object.__setattr__(self, "memory_swap_mb", self.memory_limit_mb)

        return self

    # ---------------------------------------------------------
    # Derived Byte & Docker Engine Properties
    # ---------------------------------------------------------

    @property
    def nano_cpus(self) -> int:
        """Convert cpu_cores into Docker's integer nano_cpus unit."""
        return int(round(self.cpu_cores * NANO_CPUS_PER_CORE))

    @property
    def memory_limit_bytes(self) -> int:
        return self.memory_limit_mb * BYTES_PER_MB

    @property
    def memory_swap_bytes(self) -> int:
        assert self.memory_swap_mb is not None
        return self.memory_swap_mb * BYTES_PER_MB

    @property
    def shm_size_bytes(self) -> int:
        return self.shm_size_mb * BYTES_PER_MB

    @property
    def tmpfs_mount_options(self) -> str:
        """Return hardened mount flags for writable /tmp inside the sandbox."""
        return f"rw,noexec,nosuid,nodev,size={self.tmpfs_size_mb}m"

    def resolve_timeout(self, requested_timeout: int | None = None) -> int:
        """
        Validate and resolve a per-run timeout against [1, max_timeout_seconds].
        """
        if requested_timeout is None:
            return self.timeout_seconds
        if isinstance(requested_timeout, bool) or not isinstance(
            requested_timeout, int
        ):
            raise ResourceLimitsError("requested_timeout must be an integer.")
        if not (MIN_TIMEOUT_SECONDS <= requested_timeout <= self.max_timeout_seconds):
            raise ResourceLimitsError(
                f"Requested timeout ({requested_timeout}s) must be between "
                f"{MIN_TIMEOUT_SECONDS}s and {self.max_timeout_seconds}s."
            )
        return requested_timeout

    def to_docker_host_config_kwargs(self) -> dict[str, Any]:
        """
        Export resource constraints in Docker SDK host_config format.
        """
        return {
            "nano_cpus": self.nano_cpus,
            "mem_limit": self.memory_limit_bytes,
            "memswap_limit": self.memory_swap_bytes,
            "shm_size": self.shm_size_bytes,
            "pids_limit": self.pids_limit,
            "ulimits": [
                {
                    "Name": "nofile",
                    "Soft": self.nofile_limit,
                    "Hard": self.nofile_limit,
                }
            ],
        }


# ---------------------------------------------------------
# Factory Helper
# ---------------------------------------------------------


def create_default_resource_limits(
    *,
    cpu_cores: float = DEFAULT_CPU_CORES,
    memory_limit_mb: int = DEFAULT_MEMORY_LIMIT_MB,
    pids_limit: int = DEFAULT_PIDS_LIMIT,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    tmpfs_size_mb: int = DEFAULT_TMPFS_SIZE_MB,
    max_log_bytes: int = DEFAULT_MAX_LOG_BYTES,
) -> SandboxResourceLimits:
    """Create a validated SandboxResourceLimits profile."""
    try:
        return SandboxResourceLimits(
            cpu_cores=cpu_cores,
            memory_limit_mb=memory_limit_mb,
            pids_limit=pids_limit,
            timeout_seconds=timeout_seconds,
            tmpfs_size_mb=tmpfs_size_mb,
            max_log_bytes=max_log_bytes,
        )
    except ValueError as exc:
        raise ResourceLimitsError(str(exc)) from exc

