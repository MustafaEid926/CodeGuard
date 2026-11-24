from pathlib import Path

import pytest

from app.core.config import Settings
from app.sandbox.execution_policy import (
    CONTAINER_WORKSPACE_DIR,
    DEFAULT_CONTAINER_USER,
    DEFAULT_SANDBOX_IMAGE,
    ExecutionPolicyConfigurationError,
    ExecutionPolicyViolationError,
    SandboxExecutionPolicy,
)


@pytest.fixture
def sandbox_paths(tmp_path: Path) -> tuple[Settings, Path, Path]:
    repo_storage = tmp_path / "repositories"
    repo_storage.mkdir()
    temp_root = tmp_path / "temp_workspaces"
    temp_root.mkdir()
    active_ws = temp_root / "ws_run_001"
    active_ws.mkdir()

    settings = Settings(
        app_env="testing",
        repository_storage_path=repo_storage,
        docker_sandbox_enabled=True,
        sandbox_network_disabled=True,
    )
    return settings, temp_root, active_ws


# ---------------------------------------------------------
# Valid Request & Hardened Spec Tests
# ---------------------------------------------------------


def test_validate_request_produces_hardened_non_root_isolated_spec(
    sandbox_paths: tuple[Settings, Path, Path],
) -> None:
    settings, temp_root, active_ws = sandbox_paths
    policy = SandboxExecutionPolicy(
        settings=settings,
        allowed_workspaces_root=temp_root,
    )

    spec = policy.validate_request(
        workspace_path=active_ws,
        command=["pytest", "-q", "tests/security/test_sqli.py::test_blocked"],
        environment={"PYTEST_ADDOPTS": "-v"},
    )

    assert spec.image == DEFAULT_SANDBOX_IMAGE
    assert spec.user == DEFAULT_CONTAINER_USER
    assert spec.network_mode == "none"
    assert spec.read_only_root_fs is True
    assert spec.privileged is False
    assert spec.cap_drop == ["ALL"]
    assert spec.security_opt == ["no-new-privileges:true"]
    assert spec.ipc_mode == "none"
    assert spec.host_workspace_path == str(active_ws.resolve())
    assert spec.container_workspace_dir == CONTAINER_WORKSPACE_DIR
    assert spec.environment["CI"] == "true"
    assert spec.environment["PYTEST_ADDOPTS"] == "-v"


@pytest.mark.parametrize(
    "valid_command",
    [
        ["pytest", "-q"],
        ["python", "-m", "pytest", "tests/test_app.py"],
        ["python3", "-m", "unittest", "discover"],
        ["npx", "jest", "--runInBand"],
        ["npx", "vitest", "run"],
    ],
)
def test_validate_command_accepts_all_allowlisted_runners(
    valid_command: list[str],
) -> None:
    validated = SandboxExecutionPolicy.validate_command(valid_command)
    assert validated == valid_command


# ---------------------------------------------------------
# Command Injection & Allowlist Rejection Tests
# ---------------------------------------------------------


@pytest.mark.parametrize(
    "forbidden_command",
    [
        "pytest -q",  # single string instead of argv list
        [],
        ["sh", "-c", "pytest"],
        ["bash", "-c", "id"],
        ["powershell", "-Command", "Get-Process"],
        ["curl", "http://evil.example.com"],
        ["python", "-c", "import os; os.system('id')"],
        ["python", "-m", "http.server"],
        ["npx", "create-react-app", "foo"],
        ["pytest", "tests/test_a.py; rm -rf /"],
        ["pytest", "tests/test_a.py && cat /etc/passwd"],
        ["pytest", "$(whoami)"],
        ["pytest", "../../outside_test.py"],
        ["pytest", "/etc/passwd"],
    ],
)
def test_validate_command_blocks_shells_injections_and_traversal(
    forbidden_command: object,
) -> None:
    with pytest.raises(ExecutionPolicyViolationError):
        SandboxExecutionPolicy.validate_command(forbidden_command)  # type: ignore[arg-type]


# ---------------------------------------------------------
# Workspace Isolation & Environment Secret Filtering Tests
# ---------------------------------------------------------


def test_workspace_validation_blocks_original_repo_outside_root_and_system_paths(
    sandbox_paths: tuple[Settings, Path, Path],
    tmp_path: Path,
) -> None:
    settings, temp_root, active_ws = sandbox_paths
    policy = SandboxExecutionPolicy(
        settings=settings,
        allowed_workspaces_root=temp_root,
    )

    # 1) Original repository directory inside repository_storage_path
    orig_repo = settings.repository_storage_path / "repo_123"
    orig_repo.mkdir()
    with pytest.raises(ExecutionPolicyViolationError, match="original repository storage"):
        policy.validate_request(workspace_path=orig_repo, command=["pytest"])

    # 2) Directory outside allowed_workspaces_root
    outside_dir = tmp_path / "random_dir"
    outside_dir.mkdir()
    with pytest.raises(ExecutionPolicyViolationError, match="outside allowed temporary"):
        policy.validate_request(workspace_path=outside_dir, command=["pytest"])

    # 3) Attempting to enable network or writable rootfs at request time
    with pytest.raises(ExecutionPolicyViolationError, match="network"):
        policy.validate_request(
            workspace_path=active_ws,
            command=["pytest"],
            network_disabled=False,
        )

    with pytest.raises(ExecutionPolicyViolationError, match="read-only"):
        policy.validate_request(
            workspace_path=active_ws,
            command=["pytest"],
            read_only_root_fs=False,
        )


@pytest.mark.parametrize(
    "secret_key",
    [
        "OPENAI_API_KEY",
        "COHERE_API_KEY",
        "DATABASE_URL",
        "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN",
        "DB_PASSWORD",
    ],
)
def test_sanitize_environment_blocks_secret_variable_names(
    secret_key: str,
) -> None:
    with pytest.raises(ExecutionPolicyViolationError, match="secret-isolation"):
        SandboxExecutionPolicy.sanitize_environment({secret_key: "super-secret"})


# ---------------------------------------------------------
# Policy Configuration Hardening Tests
# ---------------------------------------------------------


@pytest.mark.parametrize(
    "bad_kwargs",
    [
        {"container_user": "root"},
        {"container_user": "0:0"},
        {"container_user": "1000:0"},
        {"image": "bad image name!"},
        {"network_disabled": False},
        {"read_only_root_fs": False},
    ],
)
def test_policy_rejects_unsafe_configuration(
    sandbox_paths: tuple[Settings, Path, Path],
    bad_kwargs: dict[str, object],
) -> None:
    settings, _, _ = sandbox_paths
    with pytest.raises(ExecutionPolicyConfigurationError):
        SandboxExecutionPolicy(settings=settings, **bad_kwargs)  # type: ignore[arg-type]


def test_policy_rejects_when_docker_sandbox_disabled_in_settings(
    tmp_path: Path,
) -> None:
    disabled_settings = Settings(
        app_env="testing",
        repository_storage_path=tmp_path / "repos",
        docker_sandbox_enabled=False,
    )
    with pytest.raises(ExecutionPolicyConfigurationError, match="DOCKER_SANDBOX_ENABLED"):
        SandboxExecutionPolicy(settings=disabled_settings)