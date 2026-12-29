"""The two unauthenticated service endpoints."""

import pytest
from fastapi.testclient import TestClient

from tessera.server import app


@pytest.fixture(scope="module")
def bare_client():
    """Client that skips the application's start-up hooks."""
    return TestClient(app)


def test_health_reports_ok_and_the_service_name(bare_client):
    reply = bare_client.get("/health")

    assert reply.status_code == 200
    body = reply.json()
    assert (body["status"], body["service"]) == ("ok", "tessera-engine")


def test_root_links_to_health_and_docs(bare_client):
    reply = bare_client.get("/")

    assert reply.status_code == 200
    body = reply.json()
    assert (body["health"], body["docs"]) == ("/health", "/docs")
