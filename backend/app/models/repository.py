from __future__ import annotations

from typing import TYPE_CHECKING, Any
import uuid

from sqlalchemy import Boolean, ForeignKey, Integer, JSON, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from app.models.project import Project
    from app.models.scan import Scan


class Repository(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Ingested target repository stored immutably on disk."""

    __tablename__ = "repositories"

    project_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("projects.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    name: Mapped[str] = mapped_column(
        String(200),
        nullable=False,
    )
    source_type: Mapped[str] = mapped_column(
        String(32),
        default="zip_upload",
        nullable=False,
    )
    source_url: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )
    storage_path: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )
    default_branch: Mapped[str | None] = mapped_column(
        String(120),
        nullable=True,
    )
    primary_language: Mapped[str | None] = mapped_column(
        String(64),
        index=True,
        nullable=True,
    )
    total_files: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )
    has_tests: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False,
    )
    test_frameworks: Mapped[list[str]] = mapped_column(
        JSON,
        default=list,
        nullable=False,
    )
    metadata_summary: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        default=dict,
        nullable=False,
    )

    project: Mapped[Project] = relationship(
        "Project",
        back_populates="repositories",
    )
    scans: Mapped[list[Scan]] = relationship(
        "Scan",
        back_populates="repository",
        cascade="all, delete-orphan",
    )