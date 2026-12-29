"""Which model reviews findings: the operator's saved choice or the configured default.

The choice lives in the ``Setting`` table under one key. Only provider/model
pairs listed in the server configuration can be chosen, so a client cannot
point the reviewer at an arbitrary model.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from tessera.env import settings
from tessera.store.schema import Setting

SETTINGS_KEY = "agent"

_Pair = tuple[str, str]  # (provider, model)


class AgentSettingsError(ValueError):
    """The requested provider/model pair is empty or not on the allowlist."""


@dataclass(frozen=True)
class AgentSelection:
    """The pair in effect; ``source`` is "override" when it came from the database."""

    provider: str
    model: str
    source: str


def get_active_agent(db: Session) -> AgentSelection:
    """Return the saved choice if it is still allowed, otherwise the default."""
    saved = _saved_pair(db.get(Setting, SETTINGS_KEY))
    if saved in _allowed_pairs():
        return AgentSelection(*saved, source="override")
    return AgentSelection(*_configured_default(), source="default")


def set_active_agent(db: Session, provider: str, model: str) -> AgentSelection:
    """Validate and save a new choice."""
    choice = (provider.strip(), model.strip())
    if not all(choice):
        raise AgentSettingsError("provider and model are required")
    if choice not in _allowed_pairs():
        raise AgentSettingsError(f"agent selection is not allowed: {choice[0]} / {choice[1]}")

    record = db.get(Setting, SETTINGS_KEY)
    if record is None:
        record = Setting(key=SETTINGS_KEY)
        db.add(record)
    record.value_json = dict(zip(("provider", "model"), choice))
    db.commit()
    db.refresh(record)
    return AgentSelection(*choice, source="override")


def agent_settings_payload(db: Session) -> dict[str, Any]:
    """Everything the settings screen needs: current choice, default and options."""
    current = get_active_agent(db)
    record = db.get(Setting, SETTINGS_KEY)
    changed_at = record.updated_at if record is not None else None
    fallback_provider, fallback_model = _configured_default()
    return {
        "provider": current.provider,
        "model": current.model,
        "source": current.source,
        "default": {"provider": fallback_provider, "model": fallback_model},
        "allowed": [
            {"provider": name, "model": model, "label": f"{name} / {model}"}
            for name, model in _allowed_pairs()
        ],
        "updated_at": changed_at.isoformat() if changed_at else None,
    }


def _configured_default() -> _Pair:
    return settings.agent_provider, settings.agent_model


def _allowed_pairs() -> list[_Pair]:
    """The allowlist in configuration order, without duplicates.

    An entry is either "provider:model" or a bare model name, which belongs to
    the default provider. The configured default pair is always allowed and is
    listed first when the allowlist does not mention it.
    """
    pairs: list[_Pair] = []
    for entry in settings.agent_allowed_models:
        head, colon, tail = entry.partition(":")
        pair = (head.strip(), tail.strip()) if colon else (settings.agent_provider.strip(), entry.strip())
        if all(pair) and pair not in pairs:
            pairs.append(pair)
    default = _configured_default()
    return pairs if default in pairs else [default, *pairs]


def _saved_pair(record: Setting | None) -> _Pair | None:
    if record is None or not isinstance(record.value_json, dict):
        return None
    stored = record.value_json
    return str(stored.get("provider", "")).strip(), str(stored.get("model", "")).strip()
