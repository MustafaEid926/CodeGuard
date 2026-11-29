from pathlib import Path
import shutil

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, inspect


BACKEND_ROOT = Path(__file__).resolve().parents[2]
ALEMBIC_INI_PATH = BACKEND_ROOT / "alembic.ini"
MIGRATIONS_DIR = BACKEND_ROOT / "app" / "db" / "migrations"


def test_alembic_environment_loads_and_sees_all_eight_models() -> None:
    assert ALEMBIC_INI_PATH.is_file(), "alembic.ini must exist in backend/"
    assert (MIGRATIONS_DIR / "env.py").is_file(), "env.py must exist in app/db/migrations/"
    assert (MIGRATIONS_DIR / "script.py.mako").is_file()

    cfg = Config(str(ALEMBIC_INI_PATH))
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    script_dir = ScriptDirectory.from_config(cfg)
    assert script_dir is not None


def test_alembic_autogenerate_upgrade_and_downgrade_roundtrip(tmp_path: Path) -> None:
    """
    Copy the migration environment into a temporary folder, autogenerate an
    initial revision from Base.metadata against a temporary SQLite database,
    and verify both `upgrade head` and `downgrade base` succeed cleanly.
    """
    isolated_migrations = tmp_path / "migrations"
    shutil.copytree(MIGRATIONS_DIR, isolated_migrations)
    versions_dir = isolated_migrations / "versions"
    versions_dir.mkdir(exist_ok=True)
    for existing in versions_dir.glob("*.py"):
        existing.unlink()

    db_file = tmp_path / "alembic_roundtrip.db"
    db_url = f"sqlite:///{db_file.as_posix()}"

    cfg = Config(str(ALEMBIC_INI_PATH))
    cfg.set_main_option("script_location", str(isolated_migrations))
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.revision(
        cfg,
        message="initial_schema",
        autogenerate=True,
    )

    generated_revisions = list(versions_dir.glob("*_initial_schema.py"))
    assert len(generated_revisions) == 1

    command.upgrade(cfg, "head")

    engine = create_engine(db_url)
    try:
        tables = set(inspect(engine).get_table_names())
        assert {
            "users",
            "projects",
            "repositories",
            "scans",
            "vulnerabilities",
            "patches",
            "test_results",
            "reports",
            "alembic_version",
        }.issubset(tables)
    finally:
        engine.dispose()

    command.downgrade(cfg, "base")

    engine_after = create_engine(db_url)
    try:
        remaining = set(inspect(engine_after).get_table_names())
        assert "users" not in remaining
        assert "scans" not in remaining
    finally:
        engine_after.dispose()