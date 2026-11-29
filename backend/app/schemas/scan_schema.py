from datetime import datetime
import re
from typing import Any
import uuid

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.common_schema import (
    ORMBaseSchema,
    ScanStatus,
    ValidationStatus,
)


SAFE_RULESET_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
DEFAULT_SCAN_RULESETS = ["p/security-audit"]


# ---------------------------------------------------------
# Request Schemas
# ---------------------------------------------------------


class ScanCreateRequest(BaseModel):
    """Request payload to trigger a new CodeGuard security scan workflow."""

    model_config = ConfigDict(extra="forbid")

    repository_id: uuid.UUID
    rulesets: list[str] = Field(
        default_factory=lambda: list(DEFAULT_SCAN_RULESETS),
        min_length=1,
        max_length=10,
    )
    max_retries: int = Field(default=2, ge=0, le=3)

    @field_validator("rulesets")
    @classmethod
    def validate_rulesets(cls, value: list[str]) -> list[str]:
        cleaned_list: list[str] = []
        for raw in value:
            item = raw.strip()
            if (
                not item
                or item.startswith("-")
                or ".." in item
                or not SAFE_RULESET_PATTERN.fullmatch(item)
            ):
                raise ValueError(f"Invalid or unsafe Semgrep ruleset identifier: '{raw}'.")
            if item not in cleaned_list:
                cleaned_list.append(item)
        if not cleaned_list:
            raise ValueError("At least one Semgrep ruleset must be specified.")
        return cleaned_list


# ---------------------------------------------------------
# Response Schemas
# ---------------------------------------------------------


class ScanSummaryResponse(ORMBaseSchema):
    """Summary representation of a security scan run."""

    id: uuid.UUID
    repository_id: uuid.UUID
    status: ScanStatus | str
    validation_status: ValidationStatus | str | None = None
    rulesets: list[str] = Field(default_factory=list)
    retry_count: int = Field(ge=0)
    max_retries: int = Field(ge=0)
    attempts_made: int = Field(ge=0)
    started_at: datetime | None = None
    completed_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class ScanDetailResponse(ScanSummaryResponse):
    """Detailed scan response including diagnostic error records and counts."""

    error_message: str | None = None
    execution_errors: list[dict[str, Any]] = Field(default_factory=list)
    vulnerabilities_count: int = Field(default=0, ge=0)
    patches_count: int = Field(default=0, ge=0)
    has_report: bool = False