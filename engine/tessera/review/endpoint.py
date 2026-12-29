"""Which model server the analysis agent talks to.

Hosted deployments fix the endpoint in the environment and only let the
dashboard pick a model from an allowlist. Local mode may also save a model
server chosen in the dashboard, but only one on this machine (loopback), so
findings and code can never be sent elsewhere from the browser.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

import httpx
from sqlalchemy.orm import Session

from tessera.env import settings
from tessera.store.schema import Setting
from tessera.review.selection import get_active_agent

LOCAL_MODEL_KEY = "local_model"
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
LOCAL_TIMEOUT_SECONDS = 300


class LocalModelError(ValueError):
    """Raised when a local model server address or reply is not usable."""


@dataclass(frozen=True)
class AgentEndpoint:
    base_url: str
    api_key: str
    provider: str
    model: str
    response_format: str
    timeout: int
    source: str  # "saved" (chosen in the dashboard) or "startup" (environment)


def normalize_local_url(raw: str) -> str:
    """Accept only an http(s) address on this machine; default the path to /v1."""
    value = raw.strip().rstrip("/")
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise LocalModelError("Enter an address like http://127.0.0.1:11434/v1")
    if parsed.hostname not in LOOPBACK_HOSTS:
        raise LocalModelError(
            "Only a model server on this machine is allowed (localhost or 127.0.0.1)"
        )
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise LocalModelError("The address must not contain credentials or a query")
    return value if parsed.path else f"{value}/v1"


def saved_local_model(db: Session) -> dict[str, str] | None:
    if not settings.local_mode:
        return None
    row = db.get(Setting, LOCAL_MODEL_KEY)
    if row is None or not isinstance(row.value_json, dict):
        return None
    base_url = str(row.value_json.get("base_url", "")).strip()
    model = str(row.value_json.get("model", "")).strip()
    if not base_url or not model:
        return None
    try:
        base_url = normalize_local_url(base_url)
    except LocalModelError:
        return None
    return {"base_url": base_url, "model": model}


def save_local_model(db: Session, base_url: str, model: str) -> dict[str, str]:
    value = {"base_url": normalize_local_url(base_url), "model": model.strip()}
    if not value["model"]:
        raise LocalModelError("Choose a model")
    row = db.get(Setting, LOCAL_MODEL_KEY)
    if row is None:
        db.add(Setting(key=LOCAL_MODEL_KEY, value_json=value))
    else:
        row.value_json = value
    db.commit()
    return value


def clear_local_model(db: Session) -> None:
    row = db.get(Setting, LOCAL_MODEL_KEY)
    if row is not None:
        db.delete(row)
        db.commit()


def list_local_models(base_url: str) -> list[str]:
    """Ask an OpenAI-compatible server (Ollama, LM Studio, ...) what it serves."""
    url = normalize_local_url(base_url)
    try:
        response = httpx.get(f"{url}/models", timeout=5)
    except httpx.HTTPError as exc:
        raise LocalModelError(
            f"No model server answered at {url}. Is it running?"
        ) from exc
    if response.status_code >= 400:
        raise LocalModelError(f"The server at {url} answered HTTP {response.status_code}")
    try:
        items = response.json()["data"]
        return sorted(str(item["id"]) for item in items if item.get("id"))
    except (KeyError, TypeError, ValueError) as exc:
        raise LocalModelError(f"The server at {url} did not return a model list") from exc


def resolve_agent_endpoint(db: Session) -> AgentEndpoint | None:
    """The endpoint analysis should use, or None when no agent is configured."""
    saved = saved_local_model(db)
    if saved is not None:
        return AgentEndpoint(
            base_url=saved["base_url"],
            api_key="local",
            provider="local",
            model=saved["model"],
            response_format="none",
            timeout=max(settings.agent_timeout_seconds, LOCAL_TIMEOUT_SECONDS),
            source="saved",
        )
    if not settings.agent_api_key:
        return None
    selection = get_active_agent(db)
    return AgentEndpoint(
        base_url=settings.agent_base_url.rstrip("/"),
        api_key=settings.agent_api_key,
        provider=selection.provider,
        model=selection.model,
        response_format=settings.agent_response_format,
        timeout=settings.agent_timeout_seconds,
        source="startup",
    )
