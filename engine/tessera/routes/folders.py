"""Local mode: pick a folder on this machine and scan it.

These endpoints read the local filesystem, so they exist only when
TESSERA_LOCAL_MODE=true. They are meant for a single person running Tessera
Guard on their own computer, with the API bound to localhost.
"""

from __future__ import annotations

import shutil
import zlib
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from tessera.routes.preferences import require_settings_token
from tessera.env import settings
from tessera.store.session import get_db
from tessera.store.kinds import ScanStatus
from tessera.store.schema import GitHubInstallation, Repository, ScanRun
from tessera.review.endpoint import (
    LocalModelError,
    clear_local_model,
    list_local_models,
    resolve_agent_endpoint,
    save_local_model,
)
from tessera.pipeline.local import start_local_scan, tool_status
from tessera.pipeline.runner import LOCAL_FOLDER_COMMIT

LOCAL_INSTALLATION_ID = 999000


def require_local_mode() -> None:
    if not settings.local_mode:
        raise HTTPException(status_code=404, detail="Local mode is not enabled")


router = APIRouter(
    prefix="/api/local",
    tags=["local"],
    dependencies=[Depends(require_local_mode), Depends(require_settings_token)],
)


class FolderCreate(BaseModel):
    path: str = Field(min_length=1, max_length=1024)


def _directory(raw: str) -> Path:
    path = Path(raw).expanduser()
    if not path.is_absolute():
        raise HTTPException(status_code=400, detail="Give the full path to the folder")
    path = path.resolve()
    if not path.is_dir():
        raise HTTPException(status_code=400, detail=f"Folder not found: {path}")
    return path


class LocalModelUpdate(BaseModel):
    base_url: str = Field(max_length=512)
    # An empty model turns the saved local model off.
    model: str = Field(default="", max_length=256)


def _agent_payload(db: Session) -> dict:
    endpoint = resolve_agent_endpoint(db)
    if endpoint is None:
        return {"enabled": False, "source": "off", "model": None, "base_url": None}
    return {
        "enabled": settings.auto_analysis_enabled,
        "source": endpoint.source,
        "model": endpoint.model,
        "base_url": endpoint.base_url,
    }


@router.get("/status")
def local_status(db: Session = Depends(get_db)) -> dict:
    return {
        "tools": tool_status(),
        "docker": shutil.which("docker") is not None,
        "home": str(Path.home()),
        "agent": _agent_payload(db),
    }


@router.get("/model")
def get_local_model(db: Session = Depends(get_db)) -> dict:
    return _agent_payload(db)


@router.get("/models")
def available_local_models(base_url: str) -> dict:
    """List the models a model server on this machine offers."""
    try:
        return {"models": list_local_models(base_url)}
    except LocalModelError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.put("/model")
def put_local_model(payload: LocalModelUpdate, db: Session = Depends(get_db)) -> dict:
    try:
        if payload.model.strip():
            save_local_model(db, payload.base_url, payload.model)
        else:
            clear_local_model(db)
    except LocalModelError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _agent_payload(db)


@router.get("/browse")
def browse(path: str | None = None) -> dict:
    """List the sub-folders of a folder, so the dashboard can offer a picker."""
    current = _directory(path) if path else Path.home()
    directories: list[dict[str, str]] = []
    try:
        entries = sorted(current.iterdir(), key=lambda item: item.name.lower())
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=f"No permission to open {current}") from exc
    for entry in entries:
        if entry.name.startswith("."):
            continue
        try:
            if entry.is_dir():
                directories.append({"name": entry.name, "path": str(entry)})
        except OSError:
            continue
    return {
        "path": str(current),
        "parent": str(current.parent) if current.parent != current else None,
        "directories": directories,
    }


def _local_installation(db: Session) -> GitHubInstallation:
    installation = db.scalar(
        select(GitHubInstallation).where(
            GitHubInstallation.installation_id == LOCAL_INSTALLATION_ID
        )
    )
    if installation is None:
        installation = GitHubInstallation(
            installation_id=LOCAL_INSTALLATION_ID,
            account_login="local",
            account_type="This machine",
        )
        db.add(installation)
        db.flush()
    return installation


def _folder_repository(db: Session, path: Path) -> Repository:
    repository = db.scalar(select(Repository).where(Repository.local_path == str(path)))
    if repository is not None:
        return repository

    name = path.name or "folder"
    full_name = f"local/{name}"
    suffix = 2
    while db.scalar(select(Repository.id).where(Repository.full_name == full_name)):
        full_name = f"local/{name}-{suffix}"
        suffix += 1

    repository = Repository(
        installation_id=_local_installation(db).id,
        # GitHub ids are positive, so a negative id can never collide with one.
        github_repo_id=-(zlib.crc32(str(path).encode()) + 1),
        owner="local",
        name=full_name.split("/", 1)[1],
        full_name=full_name,
        default_branch="local folder",
        private=True,
        local_path=str(path),
        scan_mode="manual",
    )
    db.add(repository)
    db.flush()
    return repository


@router.post("/folders")
def scan_folder(payload: FolderCreate, db: Session = Depends(get_db)) -> dict:
    """Register a folder (once) and start a code check on it."""
    path = _directory(payload.path)
    repository = _folder_repository(db, path)
    scan = ScanRun(
        repository_id=repository.id,
        commit_sha=LOCAL_FOLDER_COMMIT,
        trigger_type="manual",
        scan_profile="code",
        status=ScanStatus.QUEUED.value,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    start_local_scan(scan.id)
    return {
        "repository_id": repository.id,
        "full_name": repository.full_name,
        "path": str(path),
        "scan_id": scan.id,
    }
