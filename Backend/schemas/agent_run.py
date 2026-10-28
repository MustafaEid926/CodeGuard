"""AgentRun schemas (plan 7.6)."""

import uuid

from pydantic import BaseModel

from models.base import RunStatus


class RunRead(BaseModel):
    id: uuid.UUID
    conversation_id: uuid.UUID
    status: RunStatus
    model_used: str | None
    cost_usd: float | None
    iterations: int | None

    model_config = {"from_attributes": True}


class RunCreate(BaseModel):
    conversation_id: uuid.UUID
    model_used: str | None = None
