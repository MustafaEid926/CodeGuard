"""ArchitectureVersion model (plan 7.5)."""

import uuid

from pgvector.sqlalchemy import Vector
from sqlalchemy import Column, DateTime, Enum, ForeignKey, String, func
from sqlalchemy.dialects.postgresql import JSONB, UUID

from config.database import Base
from models.base import ArchState

EMBEDDING_DIM = 768


class ArchitectureVersion(Base):
    __tablename__ = "architecture_versions"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    project_id = Column(UUID(as_uuid=True), ForeignKey("projects.id"), nullable=False)
    version = Column(String(50), nullable=False)
    schema = Column(JSONB, nullable=False)
    embedding = Column(Vector(EMBEDDING_DIM))
    state = Column(Enum(ArchState), default=ArchState.PENDING, nullable=False)
    created_by = Column(String, comment="clerk_user_id of approver")
    created_at = Column(DateTime(timezone=True), server_default=func.now())
