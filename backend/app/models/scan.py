from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any
import uuid

from sqlalchemy import DateTime, ForeignKey, Integer, JSON, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from app.models.patch import Patch
    from app.models.report import Report
    from app.models.repository import Repository
    from app.models.test_result import TestResult
    from app.models.vulnerability import Vulnerability


class Scan(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Represents a single CodeGuard security scan & remediation workflow run."""

    __tablename__ = "scans"

    repository_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("repositories.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    status: Mapped[str] = mapped_column(
        String(32),
        default="pending",
        index=True,
        nullable=False,
    )
    validation_status: Mapped[str | None] = mapped_column(
        String(32),
        index=True,
        nullable=True,
    )
    rulesets: Mapped[list[str]] = mapped_column(
        JSON,
        default=list,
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
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    error_message: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )
    execution_errors: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON,
        default=list,
        nullable=False,
    )

    repository: Mapped[Repository] = relationship(
        "Repository",
        back_populates="scans",
    )
    vulnerabilities: Mapped[list[Vulnerability]] = relationship(
        "Vulnerability",
        back_populates="scan",
        cascade="all, delete-orphan",
    )
    patches: Mapped[list[Patch]] = relationship(
        "Patch",
        back_populates="scan",
        cascade="all, delete-orphan",
    )
    test_results: Mapped[list[TestResult]] = relationship(
        "TestResult",
        back_populates="scan",
        cascade="all, delete-orphan",
    )
    report: Mapped[Report | None] = relationship(
        "Report",
        back_populates="scan",
        uselist=False,
        cascade="all, delete-orphan",
    )