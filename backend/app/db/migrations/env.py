from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

from app.core.config import get_settings
import app.models  # noqa: F401 - ensures all 8 ORM models register on Base.metadata
from app.db.base import Base


config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _resolve_database_url() -> str:
    """
    Resolve the SQLAlchemy URL from an explicit Alembic config override
    (used in isolated tests) or from application Settings (DATABASE_URL).
    """
    configured_url = config.get_main_option("sqlalchemy.url")
    if configured_url and not configured_url.startswith(
        "postgresql+psycopg://codeguard:codeguard_dev_password@127.0.0.1:5432/codeguard"
    ):
        return configured_url

    try:
        return get_settings().database_url.get_secret_value()
    except Exception:
        if configured_url:
            return configured_url
        raise


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode (generates SQL scripts without a live DB)."""
    url = _resolve_database_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        compare_server_default=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode against a live database connection."""
    section = config.get_section(config.config_ini_section, {})
    section["sqlalchemy.url"] = _resolve_database_url()

    connectable = engine_from_config(
        section,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            compare_server_default=True,
            render_as_batch=connection.dialect.name == "sqlite",
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()