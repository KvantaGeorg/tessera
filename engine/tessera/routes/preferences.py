"""Endpoints under /api/settings, and the access check the other routers reuse."""

from __future__ import annotations

import hmac
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from tessera.env import settings
from tessera.review.selection import (
    AgentSettingsError,
    agent_settings_payload,
    set_active_agent,
)
from tessera.store.session import get_db


def require_settings_token(
    x_tessera_settings_token: Annotated[str | None, Header()] = None,
) -> None:
    """Reject the request unless it carries the configured access token.

    A development environment without a token is left open; any other
    environment without one refuses to serve at all.
    """
    secret = settings.settings_token
    if secret:
        presented = x_tessera_settings_token or ""
        if not presented or not hmac.compare_digest(presented, secret):
            raise HTTPException(status_code=401, detail="Invalid settings token")
        return
    if settings.environment != "development":
        raise HTTPException(
            status_code=503, detail="Settings access token is not configured"
        )


router = APIRouter(
    prefix="/api/settings",
    tags=["settings"],
)
_guarded = [Depends(require_settings_token)]


class AgentSettingsUpdate(BaseModel):
    provider: str = Field(min_length=1, max_length=128)
    model: str = Field(min_length=1, max_length=128)


@router.get("/agent", dependencies=_guarded)
def get_agent_settings(db: Session = Depends(get_db)) -> dict:
    return agent_settings_payload(db)


@router.put("/agent", dependencies=_guarded)
def update_agent_settings(
    payload: AgentSettingsUpdate, db: Session = Depends(get_db)
) -> dict:
    try:
        set_active_agent(db, payload.provider, payload.model)
    except AgentSettingsError as rejected:
        raise HTTPException(status_code=400, detail=str(rejected)) from rejected
    return agent_settings_payload(db)
