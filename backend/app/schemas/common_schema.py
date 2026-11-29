from datetime import datetime
from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field


# ---------------------------------------------------------
# Shared Domain Literal Types
# ---------------------------------------------------------

SeverityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
ConfidenceLevel = Literal["HIGH", "MEDIUM", "LOW"]

RepositorySourceType = Literal["zip_upload", "git_url"]

ScanStatus = Literal["pending", "running", "completed", "failed", "cancelled"]
ValidationStatus = Literal[
    "Verified",
    "Failed",
    "Unverified",
    "NoActionableFindings",
]

VulnerabilityStatus = Literal[
    "open",
    "verified",
    "false_positive",
    "ignored",
    "resolved",
]

PatchGenerationStatus = Literal["applied", "failed", "skipped"]
PatchReviewStatus = Literal["pending_review", "approved", "rejected"]
PatchReviewDecision = Literal["approved", "rejected"]

TestSuiteKind = Literal["baseline", "regression", "security"]
TestExecutionStatus = Literal["passed", "failed", "timed_out", "error", "skipped"]


# ---------------------------------------------------------
# Base Schema Configuration
# ---------------------------------------------------------


class ORMBaseSchema(BaseModel):
    """Base schema supporting direct serialization from SQLAlchemy 2.0 models."""

    model_config = ConfigDict(from_attributes=True)


# ---------------------------------------------------------
# Pagination & Standard API Envelopes
# ---------------------------------------------------------

ItemT = TypeVar("ItemT")


class PaginationParams(BaseModel):
    """Validated query parameters for paginated list endpoints."""

    model_config = ConfigDict(extra="forbid")

    limit: int = Field(default=20, ge=1, le=100)
    offset: int = Field(default=0, ge=0)


class PaginatedResponse(BaseModel, Generic[ItemT]):
    """Standard paginated response wrapper."""

    items: list[ItemT]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)


class MessageResponse(BaseModel):
    """Simple operational confirmation response."""

    message: str


class APIErrorDetail(BaseModel):
    """Structured error payload returned by global API exception handlers."""

    code: str
    message: str
    details: dict[str, Any] | list[dict[str, Any]] | None = None
    request_id: str | None = None


class APIErrorResponse(BaseModel):
    """Top-level error response envelope."""

    error: APIErrorDetail


class ServiceHealthStatus(BaseModel):
    """Health status for an individual backend dependency."""

    status: Literal["healthy", "degraded", "unavailable"]
    detail: str | None = None


class HealthCheckResponse(BaseModel):
    """System readiness and dependency health report."""

    status: Literal["ok", "degraded"]
    app_name: str
    environment: str
    timestamp: datetime
    dependencies: dict[str, ServiceHealthStatus] = Field(default_factory=dict)