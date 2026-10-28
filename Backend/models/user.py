"""User model (plan 7.5, 13).

Clerk provides auth session (login + JWT + user_id); this table stores app-level user state.
"""

import uuid

from sqlalchemy import Column, Enum, String
from sqlalchemy.dialects.postgresql import UUID

from config.database import Base
from models.base import UserRole


class User(Base):
    __tablename__ = "users"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    clerk_user_id = Column(String(255), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True)
    role = Column(Enum(UserRole), default=UserRole.USER)

    # Relations (lazy)
    # projects: list["Project"]
    # architecture_versions: list["ArchitectureVersion"]
