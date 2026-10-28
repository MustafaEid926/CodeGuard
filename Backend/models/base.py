"""Shared base + enums for all ORM models (plan 7.5, 13)."""

import enum


class UserRole(str, enum.Enum):
    USER = "user"
    ADMIN = "admin"


class ArchState(str, enum.Enum):
    """Architecture version approval state (plan 7)."""
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class RunStatus(str, enum.Enum):
    """Agent run status (plan 7.5)."""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
