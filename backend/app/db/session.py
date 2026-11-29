from collections.abc import Generator, Iterator
from contextlib import contextmanager
from functools import lru_cache
from typing import Final

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings, get_settings


# ---------------------------------------------------------
# Constants
# ---------------------------------------------------------

DEFAULT_POOL_SIZE: Final[int] = 10
DEFAULT_MAX_OVERFLOW: Final[int] = 20
DEFAULT_POOL_TIMEOUT_SECONDS: Final[int] = 30
DEFAULT_POOL_RECYCLE_SECONDS: Final[int] = 1_800


# ---------------------------------------------------------
# Exceptions
# ---------------------------------------------------------


class DatabaseError(Exception):
    """Base exception for CodeGuard database configuration and session errors."""


class DatabaseConfigurationError(DatabaseError):
    """Raised when DATABASE_URL or engine settings are invalid."""


class DatabaseConnectionError(DatabaseError):
    """Raised when the database cannot be reached or fails a health check."""


# ---------------------------------------------------------
# Engine & Session Factory Builders
# ---------------------------------------------------------


def create_db_engine(
    database_url: str | None = None,
    *,
    settings: Settings | None = None,
    echo: bool | None = None,
    pool_size: int = DEFAULT_POOL_SIZE,
    max_overflow: int = DEFAULT_MAX_OVERFLOW,
) -> Engine:
    """
    Construct a SQLAlchemy Engine from explicit database_url or Settings.

    Supports PostgreSQL ('postgresql+psycopg://...') in development/production
    and SQLite ('sqlite://...') for isolated unit testing.
    """
    active_settings = settings or get_settings()
    raw_url = (
        database_url
        if database_url is not None
        else active_settings.database_url.get_secret_value()
    ).strip()

    if not raw_url:
        raise DatabaseConfigurationError("DATABASE_URL cannot be empty.")

    try:
        parsed_url = make_url(raw_url)
    except Exception as exc:
        raise DatabaseConfigurationError(
            f"Invalid DATABASE_URL format: {exc}"
        ) from exc

    backend = parsed_url.get_backend_name()
    effective_echo = (
        bool(echo)
        if echo is not None
        else bool(active_settings.is_development and active_settings.debug)
    )

    if backend == "sqlite":
        is_memory = parsed_url.database in (None, "", ":memory:")
        sqlite_kwargs: dict[str, object] = {
            "connect_args": {"check_same_thread": False},
            "pool_pre_ping": True,
            "echo": effective_echo,
        }
        if is_memory:
            sqlite_kwargs["poolclass"] = StaticPool
        return create_engine(raw_url, **sqlite_kwargs)

    if pool_size <= 0 or max_overflow < 0:
        raise DatabaseConfigurationError(
            "pool_size must be > 0 and max_overflow must be >= 0."
        )

    return create_engine(
        raw_url,
        pool_pre_ping=True,
        pool_size=pool_size,
        max_overflow=max_overflow,
        pool_timeout=DEFAULT_POOL_TIMEOUT_SECONDS,
        pool_recycle=DEFAULT_POOL_RECYCLE_SECONDS,
        echo=effective_echo,
    )


def create_session_factory(bind_engine: Engine) -> sessionmaker[Session]:
    """Create a configured SQLAlchemy sessionmaker bound to bind_engine."""
    return sessionmaker(
        bind=bind_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )


@lru_cache(maxsize=1)
def get_engine() -> Engine:
    """Return the cached application-wide SQLAlchemy Engine."""
    return create_db_engine()


@lru_cache(maxsize=1)
def get_session_factory() -> sessionmaker[Session]:
    """Return the cached application-wide sessionmaker."""
    return create_session_factory(get_engine())


def reset_db_engine_cache() -> None:
    """Dispose cached engine and clear cached factories (useful in tests)."""
    if get_engine.cache_info().currsize > 0:
        try:
            get_engine().dispose()
        except Exception:
            pass
    get_session_factory.cache_clear()
    get_engine.cache_clear()


# ---------------------------------------------------------
# FastAPI Dependency & Transactional Context Manager
# ---------------------------------------------------------


def get_db() -> Generator[Session, None, None]:
    """
    FastAPI dependency yielding a scoped SQLAlchemy Session per request.
    Rolls back uncommitted changes if an unhandled exception occurs and
    always closes the session cleanly.
    """
    factory = get_session_factory()
    db = factory()
    try:
        yield db
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


@contextmanager
def session_scope(
    session_factory: sessionmaker[Session] | None = None,
) -> Iterator[Session]:
    """
    Transactional context manager for background tasks and service workflows.
    Commits on clean exit, rolls back on exception, and always closes session.
    """
    factory = session_factory or get_session_factory()
    db = factory()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def check_database_connection(bind_engine: Engine | None = None) -> bool:
    """Execute a lightweight 'SELECT 1' probe against the configured database."""
    target_engine = bind_engine or get_engine()
    try:
        with target_engine.connect() as conn:
            result = conn.execute(text("SELECT 1")).scalar()
            return result == 1
    except SQLAlchemyError as exc:
        raise DatabaseConnectionError(
            f"Database health check failed: {exc}"
        ) from exc