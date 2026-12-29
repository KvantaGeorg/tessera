"""Database connection, per-request sessions and start-up schema checks."""

from collections.abc import Generator, Iterator
from contextlib import contextmanager

from sqlalchemy import Connection, create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from tessera.env import settings

# Key of the Postgres advisory lock that serialises concurrent start-ups.
_STARTUP_LOCK_KEY = 1179861588

# Columns introduced after the first release. ``create_all`` never alters an
# existing table, so each of these is added by hand when it is missing.
_LATER_COLUMNS: dict[str, dict[str, str]] = {
    "repositories": {
        "scan_mode": "VARCHAR(16) NOT NULL DEFAULT 'auto'",
    },
    "findings": {
        "cvss_score": "FLOAT",
        "cvss_vector": "VARCHAR(255)",
    },
    "finding_insights": {
        "remediation_json": "JSON",
    },
    "scan_runs": {
        "branch": "VARCHAR(255)",
        "base_branch": "VARCHAR(255)",
        "source_repository": "VARCHAR(511)",
    },
}


class Base(DeclarativeBase):
    """Declarative base shared by every table class."""


def _driver_options(url: str) -> dict[str, bool]:
    # SQLite connections are otherwise bound to the thread that opened them.
    return {"check_same_thread": False} if url.startswith("sqlite") else {}


engine = create_engine(
    settings.database_url,
    connect_args=_driver_options(settings.database_url),
    pool_pre_ping=True,
)

SessionLocal = sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency: one session per request, always closed."""
    with SessionLocal() as session:
        yield session


@contextmanager
def _startup_lock(connection: Connection) -> Iterator[None]:
    """Hold the advisory lock on Postgres; a no-op on other databases."""
    if connection.dialect.name != "postgresql":
        yield
        return
    key = {"lock_id": _STARTUP_LOCK_KEY}
    connection.execute(text("SELECT pg_advisory_lock(:lock_id)"), key)
    try:
        yield
    finally:
        connection.execute(text("SELECT pg_advisory_unlock(:lock_id)"), key)


def _add_missing_columns(connection: Connection) -> None:
    for table, additions in _LATER_COLUMNS.items():
        present = {info["name"] for info in inspect(connection).get_columns(table)}
        for column, definition in additions.items():
            if column not in present:
                connection.execute(
                    text(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
                )


def init_db() -> None:
    """Create any missing tables, then bring older databases up to date."""
    from tessera.store import schema  # noqa: F401  (registers the tables)

    with engine.begin() as connection, _startup_lock(connection):
        Base.metadata.create_all(bind=connection)
        _add_missing_columns(connection)
