from datetime import datetime
import ipaddress
import re
from typing import Any
from urllib.parse import urlparse
import uuid

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.common_schema import ORMBaseSchema, RepositorySourceType


SAFE_REPO_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,198}[A-Za-z0-9]?$")
SAFE_BRANCH_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,118}[A-Za-z0-9]?$")

BLOCKED_GIT_HOSTS = frozenset(
    {
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "::1",
        "169.254.169.254",
        "metadata.google.internal",
    }
)


def _validate_safe_git_https_url(raw_url: str) -> str:
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("Repository URL cannot be empty.")
    if any(ch in cleaned for ch in ("\x00", "\n", "\r", " ", "\t")):
        raise ValueError("Repository URL contains invalid whitespace or control characters.")

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https":
        raise ValueError(
            "Only HTTPS repository URLs are permitted (file://, ssh://, and git:// are blocked)."
        )
    if not parsed.hostname:
        raise ValueError("Repository URL must specify a valid hostname.")
    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials in repository URLs are not permitted.")

    host_lower = parsed.hostname.lower()
    if host_lower in BLOCKED_GIT_HOSTS or host_lower.endswith(".local"):
        raise ValueError(f"Repository host '{parsed.hostname}' is blocked by SSRF policy.")

    try:
        ip_obj = ipaddress.ip_address(host_lower)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
        ):
            raise ValueError(
                f"Private or internal IP address '{parsed.hostname}' is blocked by SSRF policy."
            )
    except ValueError as exc:
        if "SSRF policy" in str(exc):
            raise

    if not parsed.path or parsed.path == "/":
        raise ValueError("Repository URL must include an owner/repository path.")

    return cleaned


# ---------------------------------------------------------
# Request Schemas
# ---------------------------------------------------------


class RepositoryGitImportRequest(BaseModel):
    """Request payload for importing a public/HTTPS Git repository."""

    model_config = ConfigDict(extra="forbid")

    project_id: uuid.UUID
    name: str | None = Field(default=None, min_length=1, max_length=200)
    source_url: str = Field(min_length=10, max_length=2048)
    branch: str | None = Field(default=None, min_length=1, max_length=120)

    @field_validator("source_url")
    @classmethod
    def validate_source_url(cls, value: str) -> str:
        return _validate_safe_git_https_url(value)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not SAFE_REPO_NAME_PATTERN.fullmatch(cleaned):
            raise ValueError(
                "Repository name must contain only alphanumeric characters, '.', '_', or '-'."
            )
        return cleaned

    @field_validator("branch")
    @classmethod
    def validate_branch(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if (
            cleaned.startswith("-")
            or ".." in cleaned
            or not SAFE_BRANCH_PATTERN.fullmatch(cleaned)
        ):
            raise ValueError(f"Invalid or unsafe Git branch name: '{value}'.")
        return cleaned


class RepositoryZipUploadMeta(BaseModel):
    """Validated metadata accompanying a multipart ZIP repository upload."""

    model_config = ConfigDict(extra="forbid")

    project_id: uuid.UUID
    name: str | None = Field(default=None, min_length=1, max_length=200)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not SAFE_REPO_NAME_PATTERN.fullmatch(cleaned):
            raise ValueError(
                "Repository name must contain only alphanumeric characters, '.', '_', or '-'."
            )
        return cleaned


# ---------------------------------------------------------
# Response Schemas
# ---------------------------------------------------------


class RepositorySummaryResponse(ORMBaseSchema):
    """Lightweight repository representation for list views."""

    id: uuid.UUID
    project_id: uuid.UUID
    name: str
    source_type: RepositorySourceType | str
    source_url: str | None = None
    default_branch: str | None = None
    primary_language: str | None = None
    total_files: int = Field(ge=0)
    has_tests: bool
    test_frameworks: list[str] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime


class RepositoryDetailResponse(RepositorySummaryResponse):
    """Detailed repository inspection response including extracted structure metadata."""

    metadata_summary: dict[str, Any] = Field(default_factory=dict)