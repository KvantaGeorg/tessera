"""Choosing the review model through the settings API."""

import pytest

from tessera.env import settings

ENDPOINT = "/api/settings/agent"
DEFAULT_CHOICE = {"provider": "ollama", "model": "qwen2.5-coder:14b"}


def chosen(body: dict) -> dict:
    """The provider/model pair out of a settings response."""
    return {field: body[field] for field in ("provider", "model")}


def test_fresh_install_uses_the_default_local_model(client):
    reply = client.get(ENDPOINT)

    assert reply.status_code == 200
    body = reply.json()
    assert chosen(body) == DEFAULT_CHOICE
    assert body["source"] == "default"
    assert any(chosen(option) == DEFAULT_CHOICE for option in body["allowed"])


def test_allowed_choice_is_saved_and_read_back(client):
    wanted = {"provider": "ollama", "model": "llama3.3:70b"}

    saved = client.put(ENDPOINT, json=wanted)
    assert saved.status_code == 200
    assert saved.json()["model"] == "llama3.3:70b"
    assert saved.json()["source"] == "override"

    read_back = client.get(ENDPOINT)
    assert read_back.status_code == 200
    assert chosen(read_back.json()) == wanted
    assert read_back.json()["source"] == "override"


def test_choice_outside_the_allow_list_is_refused_and_changes_nothing(client):
    refused = client.put(ENDPOINT, json={"provider": "untrusted-provider", "model": "some-model"})

    assert refused.status_code == 400
    assert "not allowed" in refused.json()["detail"]
    assert chosen(client.get(ENDPOINT).json()) == DEFAULT_CHOICE


@pytest.mark.parametrize(
    ("headers", "status"),
    [
        pytest.param({}, 401, id="no-token"),
        pytest.param({"X-Tessera-Settings-Token": "test-settings-token"}, 200, id="right-token"),
    ],
)
def test_configured_settings_token_guards_the_endpoint(client, monkeypatch, headers, status):
    monkeypatch.setattr(settings, "settings_token", "test-settings-token")

    assert client.get(ENDPOINT, headers=headers).status_code == status
