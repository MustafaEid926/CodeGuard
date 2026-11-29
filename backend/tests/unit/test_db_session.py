import uuid

import pytest
from sqlalchemy import String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.config import Settings
from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin
from app.db.session import (
    DatabaseConfigurationError,
    DatabaseConnectionError,
    check_database_connection,
    create_db_engine,
    create_session_factory,
    session_scope,
)


class SampleAuditRecord(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "sample_audit_records"

    label: Mapped[str] = mapped_column(String(100), nullable=False)


# ---------------------------------------------------------
# Base Metadata & Mixin Tests
# ---------------------------------------------------------


def test_base_naming_conventions_and_mixins_generate_uuid_and_timestamps() -> None:
    assert "pk" in Base.metadata.naming_convention
    assert "fk" in Base.metadata.naming_convention
    assert "uq" in Base.metadata.naming_convention

    engine = create_db_engine(
        "sqlite:///:memory:",
        settings=Settings(app_env="testing"),
    )
    try:
        Base.metadata.create_all(bind=engine)
        factory = create_session_factory(engine)

        with session_scope(factory) as db:
            record = SampleAuditRecord(label="initial-scan")
            db.add(record)

        with session_scope(factory) as db:
            fetched = db.query(SampleAuditRecord).one()
            assert isinstance(fetched.id, uuid.UUID)
            assert fetched.label == "initial-scan"
            assert fetched.created_at is not None
            assert fetched.updated_at is not None
    finally:
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


# ---------------------------------------------------------
# Transaction Rollback, Health Check & Error Handling Tests
# ---------------------------------------------------------


def test_session_scope_rolls_back_on_exception() -> None:
    engine = create_db_engine(
        "sqlite:///:memory:",
        settings=Settings(app_env="testing"),
    )
    try:
        Base.metadata.create_all(bind=engine)
        factory = create_session_factory(engine)

        with pytest.raises(RuntimeError, match="Simulated failure"):
            with session_scope(factory) as db:
                db.add(SampleAuditRecord(label="should-rollback"))
                raise RuntimeError("Simulated failure")

        with session_scope(factory) as db:
            assert db.query(SampleAuditRecord).count() == 0
    finally:
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def test_health_check_and_invalid_database_url_handling() -> None:
    sqlite_engine = create_db_engine(
        "sqlite:///:memory:",
        settings=Settings(app_env="testing"),
    )
    try:
        assert check_database_connection(sqlite_engine) is True
    finally:
        sqlite_engine.dispose()

    with pytest.raises(DatabaseConfigurationError, match="cannot be empty"):
        create_db_engine("", settings=Settings(app_env="testing"))

    with pytest.raises(DatabaseConfigurationError, match="Invalid DATABASE_URL"):
        create_db_engine("://bad-url", settings=Settings(app_env="testing"))

    bad_sqlite = create_db_engine(
        "sqlite:///Z:/nonexistent_drive_path_xyz/missing.db",
        settings=Settings(app_env="testing"),
    )
    try:
        with pytest.raises(DatabaseConnectionError, match="health check failed"):
            check_database_connection(bad_sqlite)
    finally:
        bad_sqlite.dispose()