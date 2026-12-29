"""Endpoints under /api/repos: the projects being watched and their settings."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from tessera.env import settings
from tessera.routes.preferences import require_settings_token
from tessera.routes.shapes import iso
from tessera.store.schema import Repository, ScanRun
from tessera.store.session import get_db

router = APIRouter(
    prefix="/api/repos",
    tags=["repos"],
    dependencies=[Depends(require_settings_token)],
)

_SCAN_MODES = frozenset({"auto", "manual"})
# How far back to look for a scan that started the app.
_RUNTIME_LOOKBACK = 50


class RepositoryUpdate(BaseModel):
    scan_mode: str


def _recent_scans(db: Session, repository_id: int, count: int) -> list[ScanRun]:
    newest_first = (
        select(ScanRun)
        .where(ScanRun.repository_id == repository_id)
        .order_by(ScanRun.id.desc())
        .limit(count)
    )
    return list(db.scalars(newest_first).all())


def _scan_card(scan: ScanRun | None) -> dict | None:
    """Compact description of a scan for the project list."""
    if scan is None:
        return None
    return {
        "id": scan.id,
        "commit_sha": scan.commit_sha,
        "branch": scan.branch,
        "base_branch": scan.base_branch,
        "pull_request_number": scan.pull_request_number,
        "status": scan.status,
        "scan_profile": scan.scan_profile,
        "finding_count": scan.finding_count,
        "runtime_tested": bool(scan.runtime_url),
        "created_at": iso(scan.created_at),
    }


def _installation_card(repository: Repository) -> dict:
    installation = repository.installation
    login = installation.account_login
    if not login or login == "unknown":
        # Webhooks sometimes omit the account; the repository owner stands in.
        login = repository.owner
    return {
        "id": installation.id,
        "installation_id": installation.installation_id,
        "account_login": login,
        "account_type": installation.account_type,
    }


def _project_card(db: Session, repository: Repository) -> dict:
    total_scans = db.scalar(
        select(func.count(ScanRun.id)).where(ScanRun.repository_id == repository.id)
    )
    recent = _recent_scans(db, repository.id, _RUNTIME_LOOKBACK)
    latest = recent[0] if recent else None
    # The newest scan that actually launched the app and probed it live.
    latest_live = next((scan for scan in recent if scan.runtime_url), None)
    return {
        "id": repository.id,
        "full_name": repository.full_name,
        "owner": repository.owner,
        "name": repository.name,
        "default_branch": repository.default_branch,
        "private": repository.private,
        "language_hint": repository.language_hint,
        "local_path": repository.local_path,
        "scan_mode": repository.scan_mode,
        "installation": _installation_card(repository),
        "scan_count": total_scans or 0,
        "latest_scan": _scan_card(latest),
        "latest_runtime_scan": _scan_card(latest_live),
    }


@router.get("")
def list_repositories(db: Session = Depends(get_db)) -> list[dict]:
    query = select(Repository).options(joinedload(Repository.installation))
    allowlist = settings.tracked_repositories
    if allowlist:
        query = query.where(Repository.full_name.in_(allowlist))
    by_name = db.scalars(query.order_by(Repository.full_name)).all()
    return [_project_card(db, repository) for repository in by_name]


@router.patch("/{repository_id}")
def update_repository(
    repository_id: int,
    payload: RepositoryUpdate,
    db: Session = Depends(get_db),
) -> dict:
    repository = db.get(Repository, repository_id)
    if repository is None:
        raise HTTPException(status_code=404, detail="Repository not found")
    requested = payload.scan_mode.strip().lower()
    if requested not in _SCAN_MODES:
        raise HTTPException(status_code=400, detail="scan_mode must be auto or manual")
    repository.scan_mode = requested
    db.commit()
    db.refresh(repository)
    return {
        "id": repository.id,
        "full_name": repository.full_name,
        "scan_mode": repository.scan_mode,
    }
