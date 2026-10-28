"""Conversation schemas (plan 7.6)."""

import uuid

from pydantic import BaseModel


class ConversationRead(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    title: str | None = None

    model_config = {"from_attributes": True}


class ConversationCreate(BaseModel):
    project_id: uuid.UUID
    title: str | None = None
