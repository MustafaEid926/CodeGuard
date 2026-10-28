"""ToolCall model (plan 7.5).

Records each tool invocation within an agent run.
"""

import uuid

from sqlalchemy import Column, DateTime, ForeignKey, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB, UUID

from config.database import Base


class ToolCall(Base):
    __tablename__ = "tool_calls"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    run_id = Column(UUID(as_uuid=True), ForeignKey("agent_runs.id"), nullable=False)
    tool_name = Column(String(255), nullable=False)
    input_args = Column(JSONB)
    output = Column(Text)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
