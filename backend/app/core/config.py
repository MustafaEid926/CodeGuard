
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import (
    Field,
    SecretStr,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict


Environment = Literal["development", "testing", "production"]

LogLevel = Literal[
    "DEBUG",
    "INFO",
    "WARNING",
    "ERROR",
    "CRITICAL",
]


class Settings(BaseSettings):
    """
    Central application settings.

    Values are loaded from environment variables and optionally
    from a backend .env file.

    Environment variables take precedence over .env values.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
        validate_default=True,
    )

    # ---------------------------------------------------------
    # Application
    # ---------------------------------------------------------

    app_name: str = "CodeGuard"

    app_env: Environment = "development"

    debug: bool = True

    api_v1_prefix: str = "/api/v1"

    # ---------------------------------------------------------
    # Database
    # ---------------------------------------------------------

    database_url: SecretStr = SecretStr(
        "postgresql+psycopg://user:password@localhost:5432/codeguard"
    )

    # ---------------------------------------------------------
    # LLM Provider
    # ---------------------------------------------------------

    llm_provider: str | None = None

    llm_api_key: SecretStr | None = None

    llm_model: str | None = None

    embedding_model: str | None = None

    # ---------------------------------------------------------
    # Authentication
    # ---------------------------------------------------------

    secret_key: SecretStr = SecretStr("")

    access_token_expire_minutes: int = Field(
        default=30,
        gt=0,
    )

    # ---------------------------------------------------------
    # Repository Storage
    # ---------------------------------------------------------

    repository_storage_path: Path = Path("./data/repositories")

    max_upload_size_mb: int = Field(
        default=100,
        gt=0,
    )

    # ---------------------------------------------------------
    # Docker Sandbox
    # ---------------------------------------------------------

    docker_sandbox_enabled: bool = True

    sandbox_network_disabled: bool = True

    # ---------------------------------------------------------
    # Logging
    # ---------------------------------------------------------

    log_level: LogLevel = "INFO"

    # ---------------------------------------------------------
    # Validation
    # ---------------------------------------------------------

    @field_validator("app_name", "llm_provider", "llm_model", mode="before")
    @classmethod
    def strip_string_values(cls, value: object) -> object:
        """Remove accidental whitespace from string settings."""

        if isinstance(value, str):
            value = value.strip()

        return value or None if isinstance(value, str) and not value else value

    @field_validator("api_v1_prefix")
    @classmethod
    def validate_api_prefix(cls, value: str) -> str:
        """Ensure the API prefix has a consistent URL path format."""

        value = value.strip()

        if not value:
            raise ValueError("API_V1_PREFIX cannot be empty.")

        if not value.startswith("/"):
            value = f"/{value}"

        if value != "/":
            value = value.rstrip("/")

        return value

    @model_validator(mode="after")
    def validate_runtime_configuration(self) -> "Settings":
        """
        Validate settings that depend on multiple configuration values.
        """

        if self.app_env == "production":
            if not self.secret_key.get_secret_value().strip():
                raise ValueError(
                    "SECRET_KEY must be configured in production."
                )

        llm_configuration = (
            self.llm_provider,
            self.llm_model,
        )

        if any(llm_configuration) and not all(llm_configuration):
            raise ValueError(
                "LLM_PROVIDER and LLM_MODEL must be configured together."
            )

        return self

    # ---------------------------------------------------------
    # Derived Configuration
    # ---------------------------------------------------------

    @property
    def is_development(self) -> bool:
        return self.app_env == "development"

    @property
    def is_testing(self) -> bool:
        return self.app_env == "testing"

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    @property
    def max_upload_size_bytes(self) -> int:
        return self.max_upload_size_mb * 1024 * 1024


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """
    Return a cached application settings instance.

    Caching ensures that environment configuration is loaded once
    and shared across the application.
    """

    return Settings()
