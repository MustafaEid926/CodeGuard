"""User schemas (plan 7.6)."""

import uuid
from enum import Enum

from pydantic import BaseModel


class UserRole(str, Enum):
    USER = "user"
    ADMIN = "admin"


class UserRead(BaseModel):
    id: uuid.UUID
    clerk_user_id: str
    email: str | None
    role: UserRole = UserRole.USER

    model_config = {"from_attributes": True}


class UserCreate(BaseModel):
    clerk_user_id: str
    email: str | None = None
    role: UserRole = UserRole.USER
