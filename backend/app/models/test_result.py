from __future__ import annotations

from typing import TYPE_CHECKING
import uuid

from sqlalchemy import Boolean, Float, ForeignKey, Integer, JSON, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from app.models.patch import Patch
    from app.models.scan import Scan


class TestResult(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Recorded evidence from baseline, regression, or security sandbox runs."""

    __tablename__ = "test_results"

    scan_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    patch_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("patches.id", ondelete="CASCADE"),
        index=True,
        nullable=True,
    )
    suite_kind: Mapped[str] = mapped_column(
        String(32),
        index=True,
        nullable=False,
    )
    runner: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
    )
    status: Mapped[str] = mapped_column(
        String(32),
        index=True,
        nullable=False,
    )
    exit_code: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )
    timed_out: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False,
    )
    duration_seconds: Mapped[float] = mapped_column(
        Float,
        default=0.0,
        nullable=False,
    )
    passed_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )
    failed_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )
    error_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )
    skipped_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )
    failed_tests: Mapped[list[str]] = mapped_column(
        JSON,
        default=list,
        nullable=False,
    )
    stdout_excerpt: Mapped[str] = mapped_column(
        Text,
        default="",
        nullable=False,
    )
    stderr_excerpt: Mapped[str] = mapped_column(
        Text,
        default="",
        nullable=False,
    )

    scan: Mapped[Scan] = relationship(
        "Scan",
        back_populates="test_results",
    )
    patch: Mapped[Patch | None] = relationship(
        "Patch",
        back_populates="test_results",
    )