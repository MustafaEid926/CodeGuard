from datetime import datetime
from typing import Any
import uuid

from pydantic import Field

from app.schemas.common_schema import (
    ORMBaseSchema,
    TestExecutionStatus,
    TestSuiteKind,
    ValidationStatus,
)


class TestResultResponse(ORMBaseSchema):
    """Serialized evidence from a baseline, regression, or security sandbox suite."""

    id: uuid.UUID
    scan_id: uuid.UUID
    patch_id: uuid.UUID | None = None
    suite_kind: TestSuiteKind | str
    runner: str
    status: TestExecutionStatus | str
    exit_code: int
    timed_out: bool
    duration_seconds: float = Field(ge=0.0)
    passed_count: int = Field(ge=0)
    failed_count: int = Field(ge=0)
    error_count: int = Field(ge=0)
    skipped_count: int = Field(ge=0)
    failed_tests: list[str] = Field(default_factory=list)
    stdout_excerpt: str = ""
    stderr_excerpt: str = ""
    created_at: datetime


class ReportSummaryResponse(ORMBaseSchema):
    """Summary metadata for a scan's final security report."""

    id: uuid.UUID
    scan_id: uuid.UUID
    validation_status: ValidationStatus | str
    human_review_required: bool = True
    original_repository_modified: bool = False
    retry_count: int = Field(ge=0)
    max_retries: int = Field(ge=0)
    attempts_made: int = Field(ge=0)
    created_at: datetime
    updated_at: datetime


class ReportDetailResponse(ReportSummaryResponse):
    """
    Complete evidence-based security report returned to users/API clients
    (Blueprint Sections 8.6, 13, and 18).
    """

    repository_summary: dict[str, Any] = Field(default_factory=dict)
    findings_summary: dict[str, Any] = Field(default_factory=dict)
    selected_vulnerability_snapshot: dict[str, Any] = Field(default_factory=dict)
    proposed_patch_snapshot: dict[str, Any] = Field(default_factory=dict)
    retrieved_sources: list[dict[str, Any]] = Field(default_factory=list)
    test_evidence: dict[str, Any] = Field(default_factory=dict)
    execution_errors: list[dict[str, Any]] = Field(default_factory=list)
    remaining_risks: list[str] = Field(default_factory=list)
    verification_scope_note: str
    test_results: list[TestResultResponse] = Field(default_factory=list)