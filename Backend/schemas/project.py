"""Project schemas (plan 7.6)."""

import uuid

from pydantic import BaseModel, Field


class ProjectRead(BaseModel):
    id: uuid.UUID
    name: str
    root_directory: str
    owner_id: uuid.UUID

    model_config = {"from_attributes": True}


class ProjectCreate(BaseModel):
    name: str = Field(..., max_length=255)
    root_directory: str = Field(..., max_length=512)


class ProjectUpdate(BaseModel):
    name: str | None = None
    root_directory: str | None = None
