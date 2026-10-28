"""AgentRun model (plan 7.5)."""

import uuid

from sqlalchemy import Column, DateTime, Enum, ForeignKey, Numeric, String, func
from sqlalchemy.dialects.postgresql import JSONB, UUID

from config.database import Base
from models.base import RunStatus


class AgentRun(Base):
    __tablename__ = "agent_runs"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    conversation_id = Column(UUID(as_uuid=True), ForeignKey("conversations.id"), nullable=False)
    status = Column(Enum(RunStatus), default=RunStatus.PENDING, nullable=False)
    model_used = Column(String(255))
    tokens = Column(JSONB)
    cost_usd = Column(Numeric(10, 6), default=0)
    iterations = Column(String(10))
    max_iterations = Column(String(10), default="10")
    max_tokens = Column(String(10), default="4000")
    max_cost_usd = Column(Numeric(10, 4), default=0.10)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
