from pydantic import ValidationError
import pytest

from app.sandbox.resource_limits import (
    BYTES_PER_MB,
    DEFAULT_CPU_CORES,
    DEFAULT_MEMORY_LIMIT_MB,
    DEFAULT_PIDS_LIMIT,
    DEFAULT_TIMEOUT_SECONDS,
    ResourceLimitsError,
    SandboxResourceLimits,
    create_default_resource_limits,
)


def test_default_resource_limits_and_docker_host_config_kwargs() -> None:
    limits = create_default_resource_limits()

    assert limits.cpu_cores == DEFAULT_CPU_CORES
    assert limits.memory_limit_mb == DEFAULT_MEMORY_LIMIT_MB
    # Swap defaults to memory_limit_mb (disabling swap overcommit).
    assert limits.memory_swap_mb == DEFAULT_MEMORY_LIMIT_MB
    assert limits.pids_limit == DEFAULT_PIDS_LIMIT
    assert limits.timeout_seconds == DEFAULT_TIMEOUT_SECONDS
    assert limits.nano_cpus == 1_000_000_000
    assert limits.tmpfs_mount_options == "rw,noexec,nosuid,nodev,size=128m"

    docker_kwargs = limits.to_docker_host_config_kwargs()
    assert docker_kwargs["nano_cpus"] == 1_000_000_000
    assert docker_kwargs["mem_limit"] == 512 * BYTES_PER_MB
    assert docker_kwargs["memswap_limit"] == 512 * BYTES_PER_MB
    assert docker_kwargs["shm_size"] == 64 * BYTES_PER_MB
    assert docker_kwargs["pids_limit"] == 128
    assert docker_kwargs["ulimits"] == [
        {"Name": "nofile", "Soft": 1024, "Hard": 1024}
    ]


def test_resolve_timeout_validates_against_max_ceiling() -> None:
    limits = SandboxResourceLimits(timeout_seconds=120, max_timeout_seconds=300)

    assert limits.resolve_timeout(None) == 120
    assert limits.resolve_timeout(60) == 60
    assert limits.resolve_timeout(300) == 300

    with pytest.raises(ResourceLimitsError, match="between 1s and 300s"):
        limits.resolve_timeout(301)

    with pytest.raises(ResourceLimitsError, match="between 1s and 300s"):
        limits.resolve_timeout(0)

    with pytest.raises(ResourceLimitsError, match="integer"):
        limits.resolve_timeout(True)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"cpu_cores": 0.05},
        {"cpu_cores": 16.0},
        {"memory_limit_mb": 32},
        {"memory_limit_mb": 256, "memory_swap_mb": 128},  # swap < mem_limit
        {"memory_limit_mb": 128, "shm_size_mb": 256},  # shm > mem_limit
        {"pids_limit": 4},
        {"timeout_seconds": 400, "max_timeout_seconds": 300},
        {"tmpfs_size_mb": 4},
        {"max_log_bytes": 512},
    ],
)
def test_invalid_or_unsafe_resource_limits_raise(kwargs: dict[str, object]) -> None:
    with pytest.raises((ValidationError, ResourceLimitsError)):
        SandboxResourceLimits.model_validate(kwargs)