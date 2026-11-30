from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
import re
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.config import Settings, get_settings


# ---------------------------------------------------------
# Constants
# ---------------------------------------------------------

DEFAULT_SANDBOX_IMAGE: Final[str] = "codeguard-sandbox:latest"
DEFAULT_CONTAINER_USER: Final[str] = "65532:65532"
CONTAINER_WORKSPACE_DIR: Final[str] = "/workspace"

FORBIDDEN_SHELL_EXECUTABLES: Final[frozenset[str]] = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ash",
        "ksh",
        "csh",
        "tcsh",
        "fish",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
    }
)

ALLOWED_DIRECT_RUNNERS: Final[frozenset[str]] = frozenset(
    {
        "pytest",
        "jest",
        "vitest",
    }
)

ALLOWED_PYTHON_EXECUTABLES: Final[frozenset[str]] = frozenset(
    {
        "python",
        "python3",
        "python3.11",
    }
)

ALLOWED_PYTHON_MODULES: Final[frozenset[str]] = frozenset(
    {
        "pytest",
        "unittest",
    }
)

ALLOWED_NPX_PACKAGES: Final[frozenset[str]] = frozenset(
    {
        "jest",
        "vitest",
    }
)

FORBIDDEN_COMMAND_FLAGS: Final[frozenset[str]] = frozenset(
    {
        "-c",
        "-e",
        "--eval",
        "--exec",
        "--interactive",
        "-i",
        "--shell",
    }
)

FORBIDDEN_ARG_SUBSTRINGS: Final[tuple[str, ...]] = (
    ";",
    "&&",
    "||",
    "|",
    "`",
    "$(",
    "\n",
    "\r",
    "\x00",
)

FORBIDDEN_MOUNT_FRAGMENTS: Final[tuple[str, ...]] = (
    "docker.sock",
    "docker_engine",
    "/proc",
    "/sys",
    "/dev",
    "/etc",
    "/root",
)

SECRET_ENV_KEY_FRAGMENTS: Final[tuple[str, ...]] = (
    "KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "AUTH",
    "DATABASE_URL",
    "AWS_",
    "AZURE_",
    "GCP_",
    "COHERE",
    "OPENAI",
    "ANTHROPIC",
    "GROQ",
    "GEMINI",
)

DEFAULT_SAFE_ENV: Final[dict[str, str]] = {
    "PYTHONDONTWRITEBYTECODE": "1",
    "PYTHONUNBUFFERED": "1",
    "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "0",
    "HOME": "/tmp",
    "TMPDIR": "/tmp",
    "TMP": "/tmp",
    "TEMP": "/tmp",
    "CI": "true",
    "NO_COLOR": "1",
    "NODE_ENV": "test",
}

IMAGE_NAME_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^[a-z0-9][a-z0-9._/-]{0,127}(?::[A-Za-z0-9_.-]{1,64})?$"
)
SAFE_ENV_KEY_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^[A-Z_][A-Z0-9_]{0,63}$"
)
SAFE_USER_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9_.-]+(?::[A-Za-z0-9_.-]+)?$"
)


# ---------------------------------------------------------
# Exceptions
# ---------------------------------------------------------


class ExecutionPolicyError(Exception):
    """Base exception for sandbox execution policy errors."""


class ExecutionPolicyConfigurationError(ExecutionPolicyError):
    """Raised when SandboxExecutionPolicy is configured with unsafe settings."""


class ExecutionPolicyViolationError(ExecutionPolicyError):
    """Raised when a sandbox execution request violates security policy."""


# ---------------------------------------------------------
# Validated Execution Spec Returned by Policy
# ---------------------------------------------------------


class ValidatedSandboxSpec(BaseModel):
    """
    Fully validated, hardened container execution specification produced
    by SandboxExecutionPolicy.validate_request().
    """

    model_config = ConfigDict(frozen=True)

    image: str
    command: list[str]
    host_workspace_path: str
    container_workspace_dir: str = CONTAINER_WORKSPACE_DIR
    workspace_read_only: bool = False
    user: str
    network_mode: str
    read_only_root_fs: bool = True
    privileged: bool = False
    cap_drop: list[str] = Field(default_factory=lambda: ["ALL"])
    security_opt: list[str] = Field(
        default_factory=lambda: ["no-new-privileges:true"]
    )
    ipc_mode: str = "none"
    environment: dict[str, str]


# ---------------------------------------------------------
# Sandbox Execution Policy
# ---------------------------------------------------------


class SandboxExecutionPolicy:
    """
    Enforces strict isolation, command allowlisting, workspace confinement,
    and environment sanitization for Docker Sandbox execution
    (Blueprint Sections 16, 22.2, and 22.4).
    """

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        image: str = DEFAULT_SANDBOX_IMAGE,
        container_user: str = DEFAULT_CONTAINER_USER,
        network_disabled: bool | None = None,
        read_only_root_fs: bool = True,
        workspace_read_only: bool = False,
        allowed_workspaces_root: Path | str | None = None,
        forbidden_source_root: Path | str | None = None,
        extra_safe_env: Mapping[str, str] | None = None,
    ) -> None:
        self._settings = settings or get_settings()

        if not self._settings.docker_sandbox_enabled:
            raise ExecutionPolicyConfigurationError(
                "Docker sandbox execution is disabled by application settings "
                "(DOCKER_SANDBOX_ENABLED=False)."
            )

        self._image = self._validate_image_name(image)
        self._container_user = self._validate_container_user(container_user)

        effective_network_disabled = (
            self._settings.sandbox_network_disabled
            if network_disabled is None
            else network_disabled
        )
        if not effective_network_disabled:
            raise ExecutionPolicyConfigurationError(
                "Sandbox network access must remain disabled (network_mode='none')."
            )
        if not read_only_root_fs:
            raise ExecutionPolicyConfigurationError(
                "Sandbox root filesystem must remain read-only."
            )

        self._network_disabled = True
        self._read_only_root_fs = True
        self._workspace_read_only = bool(workspace_read_only)

        self._allowed_workspaces_root = self._resolve_optional_root(
            allowed_workspaces_root
        )
        default_forbidden = self._settings.repository_storage_path
        self._forbidden_source_root = self._resolve_optional_root(
            forbidden_source_root if forbidden_source_root is not None else default_forbidden
        )

        self._base_env = dict(DEFAULT_SAFE_ENV)
        if extra_safe_env:
            self._base_env.update(self.sanitize_environment(extra_safe_env))

    @property
    def image(self) -> str:
        return self._image

    @property
    def container_user(self) -> str:
        return self._container_user

    # ---------------------------------------------------------
    # Public Validation API
    # ---------------------------------------------------------

    def validate_request(
        self,
        *,
        workspace_path: Path | str,
        command: Sequence[str],
        network_disabled: bool = True,
        read_only_root_fs: bool = True,
        environment: Mapping[str, str] | None = None,
    ) -> ValidatedSandboxSpec:
        """
        Validate all parameters of a sandbox execution request and return an
        immutable, hardened ValidatedSandboxSpec.
        """
        if not self._settings.docker_sandbox_enabled:
            raise ExecutionPolicyViolationError(
                "Docker sandbox execution is disabled in settings."
            )
        if not network_disabled:
            raise ExecutionPolicyViolationError(
                "Sandbox policy forbids enabling container networking."
            )
        if not read_only_root_fs:
            raise ExecutionPolicyViolationError(
                "Sandbox policy requires a read-only container root filesystem."
            )

        resolved_workspace = self.validate_workspace_path(workspace_path)
        validated_command = self.validate_command(command)

        merged_env = dict(self._base_env)
        if environment:
            merged_env.update(self.sanitize_environment(environment))

        return ValidatedSandboxSpec(
            image=self._image,
            command=validated_command,
            host_workspace_path=str(resolved_workspace),
            container_workspace_dir=CONTAINER_WORKSPACE_DIR,
            workspace_read_only=self._workspace_read_only,
            user=self._container_user,
            network_mode="none",
            read_only_root_fs=True,
            privileged=False,
            cap_drop=["ALL"],
            security_opt=["no-new-privileges:true"],
            ipc_mode="none",
            environment=merged_env,
        )

    def validate_workspace_path(self, workspace_path: Path | str) -> Path:
        """
        Verify that the host workspace directory exists, is not a symlink,
        never mounts sensitive system or Docker socket paths, never points
        inside the immutable repository storage root, and stays inside
        allowed_workspaces_root when configured.
        """
        if not workspace_path or (
            isinstance(workspace_path, str) and not workspace_path.strip()
        ):
            raise ExecutionPolicyViolationError("workspace_path cannot be empty.")

        raw_path = Path(workspace_path)
        if "\x00" in str(raw_path):
            raise ExecutionPolicyViolationError(
                "workspace_path cannot contain NUL bytes."
            )
        if raw_path.is_symlink():
            raise ExecutionPolicyViolationError(
                f"Refusing to mount symlinked workspace path: '{workspace_path}'."
            )
        if not raw_path.exists() or not raw_path.is_dir():
            raise ExecutionPolicyViolationError(
                f"Workspace directory does not exist: '{workspace_path}'."
            )

        resolved = raw_path.resolve(strict=True)
        posix_lower = resolved.as_posix().lower()

        if resolved == resolved.anchor or len(resolved.parts) <= 1:
            raise ExecutionPolicyViolationError(
                f"Refusing to mount filesystem root directory: '{resolved}'."
            )

        for fragment in FORBIDDEN_MOUNT_FRAGMENTS:
            if fragment in posix_lower:
                raise ExecutionPolicyViolationError(
                    f"Refusing to mount restricted system path '{resolved}'."
                )

        if (
            self._forbidden_source_root is not None
            and resolved.is_relative_to(self._forbidden_source_root)
        ):
            raise ExecutionPolicyViolationError(
                f"Refusing to mount original repository storage path '{resolved}'. "
                "Sandbox tests must run only on an isolated temporary workspace."
            )

        if (
            self._allowed_workspaces_root is not None
            and not resolved.is_relative_to(self._allowed_workspaces_root)
        ):
            raise ExecutionPolicyViolationError(
                f"Workspace '{resolved}' is outside allowed temporary workspaces "
                f"root '{self._allowed_workspaces_root}'."
            )

        return resolved

    @classmethod
    def validate_command(cls, command: Sequence[str]) -> list[str]:
        """
        Validate that command is an explicit argv list invoking an allowlisted
        test runner without shell interpreters or injection metacharacters.
        """
        if isinstance(command, (str, bytes)) or not isinstance(command, Sequence):
            raise ExecutionPolicyViolationError(
                "Sandbox command must be a non-empty sequence of argument strings."
            )

        tokens: list[str] = []
        for idx, raw_token in enumerate(command):
            if not isinstance(raw_token, str) or not raw_token.strip():
                raise ExecutionPolicyViolationError(
                    f"Command token at index {idx} must be a non-empty string."
                )
            token = raw_token.strip()
            for bad_sub in FORBIDDEN_ARG_SUBSTRINGS:
                if bad_sub in token:
                    raise ExecutionPolicyViolationError(
                        f"Command token {token!r} contains forbidden shell "
                        f"metacharacter {bad_sub!r}."
                    )
            if token in FORBIDDEN_COMMAND_FLAGS:
                raise ExecutionPolicyViolationError(
                    f"Command token {token!r} uses a forbidden execution flag."
                )
            tokens.append(token)

        if not tokens:
            raise ExecutionPolicyViolationError("Sandbox command cannot be empty.")

        executable = PurePosixPath(tokens[0].replace("\\", "/")).name.lower()
        if executable in FORBIDDEN_SHELL_EXECUTABLES:
            raise ExecutionPolicyViolationError(
                f"Shell interpreter '{executable}' is forbidden in the sandbox."
            )

        cls._validate_runner_signature(executable, tokens)
        cls._validate_positional_targets(tokens)

        return tokens

    @staticmethod
    def sanitize_environment(
        env: Mapping[str, str],
    ) -> dict[str, str]:
        """
        Validate caller-supplied environment variables, blocking secret keys
        and control characters so host credentials never leak into containers.
        """
        sanitized: dict[str, str] = {}
        for raw_key, raw_val in env.items():
            if not isinstance(raw_key, str) or not isinstance(raw_val, str):
                raise ExecutionPolicyViolationError(
                    "Environment variable keys and values must be strings."
                )
            key = raw_key.strip()
            if not SAFE_ENV_KEY_PATTERN.fullmatch(key):
                raise ExecutionPolicyViolationError(
                    f"Invalid environment variable name: '{raw_key}'."
                )
            upper_key = key.upper()
            if any(frag in upper_key for frag in SECRET_ENV_KEY_FRAGMENTS):
                raise ExecutionPolicyViolationError(
                    f"Environment variable '{key}' is blocked by secret-isolation policy."
                )
            if any(ch in raw_val for ch in ("\x00", "\n", "\r")):
                raise ExecutionPolicyViolationError(
                    f"Environment variable '{key}' contains forbidden control characters."
                )
            sanitized[key] = raw_val
        return sanitized

    # ---------------------------------------------------------
    # Internal Validation Helpers
    # ---------------------------------------------------------

    @staticmethod
    def _validate_runner_signature(executable: str, tokens: list[str]) -> None:
        if executable in ALLOWED_DIRECT_RUNNERS:
            return

        if executable in ALLOWED_PYTHON_EXECUTABLES:
            if (
                len(tokens) >= 3
                and tokens[1] == "-m"
                and tokens[2] in ALLOWED_PYTHON_MODULES
            ):
                return
            raise ExecutionPolicyViolationError(
                "Python invocations in the sandbox must use '-m pytest' or '-m unittest'."
            )

        if executable == "npx":
            allowed_npx_flags = {"--no-install", "--yes", "-y", "--quiet", "-q"}
            idx = 1
            while idx < len(tokens) and tokens[idx] in allowed_npx_flags:
                idx += 1
            if idx < len(tokens) and tokens[idx] in ALLOWED_NPX_PACKAGES:
                return
            raise ExecutionPolicyViolationError(
                "npx invocations in the sandbox must target 'jest' or 'vitest'."
            )

        raise ExecutionPolicyViolationError(
            f"Executable '{executable}' is not in the sandbox allowlist."
        )

    @staticmethod
    def _validate_positional_targets(tokens: list[str]) -> None:
        for token in tokens[1:]:
            if token.startswith("-"):
                continue
            normalized = token.replace("\\", "/")
            # Handle pytest node IDs like 'tests/test_app.py::test_fn'
            path_part = normalized.split("::", maxsplit=1)[0]
            posix = PurePosixPath(path_part)
            if posix.is_absolute() or ".." in posix.parts:
                raise ExecutionPolicyViolationError(
                    f"Command argument '{token}' contains an unsafe or escaping path."
                )

    @staticmethod
    def _validate_image_name(image: str) -> str:
        if not isinstance(image, str) or not IMAGE_NAME_PATTERN.fullmatch(
            image.strip()
        ):
            raise ExecutionPolicyConfigurationError(
                f"Invalid sandbox Docker image reference: '{image}'."
            )
        return image.strip()

    @staticmethod
    def _validate_container_user(user: str) -> str:
        if not isinstance(user, str) or not SAFE_USER_PATTERN.fullmatch(user.strip()):
            raise ExecutionPolicyConfigurationError(
                f"Invalid container_user format: '{user}'."
            )
        cleaned = user.strip()
        uid_part = cleaned.split(":", maxsplit=1)[0].lower()
        gid_part = (
            cleaned.split(":", maxsplit=1)[1].lower() if ":" in cleaned else ""
        )
        if uid_part in {"root", "0"} or gid_part in {"root", "0"}:
            raise ExecutionPolicyConfigurationError(
                "Sandbox containers must never run as root (UID/GID 0)."
            )
        return cleaned

    @staticmethod
    def _resolve_optional_root(path_val: Path | str | None) -> Path | None:
        if path_val is None:
            return None
        return Path(path_val).resolve()
    