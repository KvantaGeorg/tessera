"""Process-wide test setup: an isolated database and the common fixtures."""

import os
import tempfile
from pathlib import Path

import pytest

SCRATCH = Path(tempfile.mkdtemp(prefix="tessera-suite-"))

# Settings are read when ``tessera.env`` is first imported, so the environment
# has to be in place before any test module pulls the package in.
os.environ.update(
    {
        "DATABASE_URL": f"sqlite+pysqlite:///{SCRATCH / 'suite.db'}",
        "TESSERA_QUEUE_ENABLED": "false",
        "GITHUB_WEBHOOK_SECRET": "test-secret",
        "TESSERA_SCAN_WORKSPACE": str(SCRATCH / "scans"),
    }
)

# A shell that has sourced a real .env must not leak into the run: a settings
# token would make every API call a 401, a gateway key would switch on live
# model calls, and a tracked-repository list would hide the seeded projects.
LEAKY_VARIABLES = (
    "TESSERA_SETTINGS_TOKEN",
    "AGENT_GATEWAY_API_KEY",
    "AGENT_API_KEY",
    "TESSERA_TRACKED_REPOSITORIES",
)
for variable in LEAKY_VARIABLES:
    os.environ.pop(variable, None)


@pytest.fixture(autouse=True)
def empty_tables():
    """Give every test a database with all tables present and no rows."""
    from tessera.store import schema  # noqa: F401  (registers the tables)
    from tessera.store.session import Base, engine

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)


@pytest.fixture
def db():
    """A database session that is closed when the test ends."""
    from tessera.store.session import SessionLocal

    with SessionLocal() as session:
        yield session


@pytest.fixture
def client():
    """HTTP client bound to the application, with start-up hooks executed."""
    from fastapi.testclient import TestClient

    from tessera.server import app

    with TestClient(app) as http:
        yield http
