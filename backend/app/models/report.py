from __future__ import annotations

from typing import TYPE_CHECKING, Any
import uuid

from sqlalchemy import Boolean, ForeignKey, Integer, JSON, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from app.models.scan import Scan


class Report(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Final evidence-based security report persisted for a completed scan."""

    __tablename__ = "reports"

    scan_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        unique=True,
        index=True,
        nullable=False,
    )
    validation_status: Mapped[str] = mapped_column(
        String(32),
        index=True,
        nullable=False,
    )
    human_review_required: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False,
    )
    original_repository_modified: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False,
    )
    retry_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )
    max_retries: Mapped[int] = mapped_column(
        Integer,
        default=2,
        nullable=False,
    )
    attempts_made: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )

    repository_summary: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        default=dict,
        nullable=False,
    )
    findings_summary: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        default=dict,
        nullable=False,
    )
    selected_vulnerability_snapshot: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        default=dict,
        nullable=False,
    )
    proposed_patch_snapshot: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        default=dict,
        nullable=False,
    )
    retrieved_sources: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON,
        default=list,
        nullable=False,
    )
    test_evidence: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        default=dict,
        nullable=False,
    )
    execution_errors: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON,
        default=list,
        nullable=False,
    )
    remaining_risks: Mapped[list[str]] = mapped_column(
        JSON,
        default=list,
        nullable=False,
    )
    verification_scope_note: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    scan: Mapped[Scan] = relationship(
        "Scan",
        back_populates="report",
    )