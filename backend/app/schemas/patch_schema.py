from datetime import datetime
from typing import Any
import uuid

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.common_schema import (
    ORMBaseSchema,
    PatchGenerationStatus,
    PatchReviewDecision,
    PatchReviewStatus,
    ValidationStatus,
)


# ---------------------------------------------------------
# Request Schemas (Human-in-the-Loop Patch Review)
# ---------------------------------------------------------


class PatchReviewRequest(BaseModel):
    """
    Human-in-the-Loop review decision for a generated security patch.
    CodeGuard never auto-applies patches to the original repository.
    """

    model_config = ConfigDict(extra="forbid")

    decision: PatchReviewDecision
    reviewed_by: str = Field(min_length=2, max_length=255)
    review_notes: str | None = Field(default=None, max_length=2_000)

    @field_validator("reviewed_by")
    @classmethod
    def validate_reviewer(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("reviewed_by must be at least 2 non-whitespace characters.")
        return cleaned

    @field_validator("review_notes")
    @classmethod
    def normalize_notes(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


# ---------------------------------------------------------
# Response Schemas
# ---------------------------------------------------------


class PatchSummaryResponse(ORMBaseSchema):
    """Summary representation of a generated security patch."""

    id: uuid.UUID
    scan_id: uuid.UUID
    vulnerability_id: uuid.UUID
    file_path: str
    attempt_number: int = Field(ge=1)
    generation_status: PatchGenerationStatus | str
    validation_status: ValidationStatus | str
    review_status: PatchReviewStatus | str
    reviewed_by: str | None = None
    reviewed_at: datetime | None = None
    hunks_applied: int = Field(ge=0)
    lines_added: int = Field(ge=0)
    lines_removed: int = Field(ge=0)
    created_at: datetime
    updated_at: datetime


class PatchDetailResponse(PatchSummaryResponse):
    """Full patch inspection response including unified diff and source citations."""

    unified_diff: str
    explanation: str
    expected_security_improvement: str
    review_notes: str | None = None
    original_sha256: str | None = None
    patched_sha256: str | None = None
    source_references: list[dict[str, Any]] = Field(default_factory=list)
    error_message: str | None = None