"""Receiver for GitHub App webhooks.

The single endpoint authenticates the delivery, then hands it to a handler
chosen by event name. Pushes and pull requests open scans; installation
events refresh the list of repositories; everything else is acknowledged
and ignored.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from tessera.env import settings
from tessera.github.client import GitHubAppClient, GitHubAppNotConfigured
from tessera.github.sync import (
    is_repository_tracked,
    sync_installation_repositories,
    upsert_installation,
    upsert_repository,
)
from tessera.pipeline.jobs import enqueue_prepare
from tessera.store.kinds import ScanStatus
from tessera.store.schema import Repository, ScanRun
from tessera.store.session import get_db

router = APIRouter(prefix="/webhooks", tags=["github"])

_SIGNATURE_SCHEME = "sha256="
_BRANCH_REF_PREFIX = "refs/heads/"
# A push and the pull request event for the same commit arrive close
# together; within this window they share one scan.
_PAIRING_WINDOW = timedelta(minutes=30)
_SCANNED_PR_ACTIONS = frozenset({"opened", "reopened", "synchronize", "ready_for_review"})
_NOT_TRACKED = {"status": "ignored", "reason": "repository is not tracked"}

Payload = dict[str, Any]


def verify_signature(body: bytes, signature: str | None, secret: str) -> bool:
    """Check GitHub's HMAC-SHA256 signature of the raw request body."""
    if not (signature and signature.startswith(_SIGNATURE_SCHEME)):
        return False
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(_SIGNATURE_SCHEME + digest, signature)


def _bad_request(detail: str) -> HTTPException:
    return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=detail)


def _section(payload: Payload, name: str) -> Payload:
    """A nested object of the payload, or an empty one when absent or null."""
    return payload.get(name) or {}


def _account_of(installation: Payload) -> tuple[str, str]:
    """Login and type of the account behind an installation object."""
    account = _section(installation, "account")
    return account.get("login", "unknown"), account.get("type", "User")


def _pushed_branch(ref: str | None) -> str | None:
    """Branch name for a ``refs/heads/...`` ref; ``None`` for tags and the like."""
    if not ref or not ref.startswith(_BRANCH_REF_PREFIX):
        return None
    return ref.removeprefix(_BRANCH_REF_PREFIX).strip() or None


def _mirror_repository(db: Session, installation: Payload, repository_data: Payload) -> Repository:
    """Make sure local rows exist for the installation and the repository."""
    login, kind = _account_of(installation)
    owner_row = upsert_installation(
        db,
        installation_id=installation["id"],
        account_login=login,
        account_type=kind,
    )
    return upsert_repository(db, owner_row, repository_data)


def _paired_scan(
    db: Session, repository: Repository, commit_sha: str, branch: str | None
) -> ScanRun | None:
    """A recent scan of the same commit and branch that was not turned down."""
    earliest = datetime.now(timezone.utc) - _PAIRING_WINDOW
    return db.scalar(
        select(ScanRun)
        .where(
            ScanRun.repository_id == repository.id,
            ScanRun.commit_sha == commit_sha,
            ScanRun.branch == branch,
            ScanRun.created_at >= earliest,
            ScanRun.status != ScanStatus.DENIED.value,
        )
        .order_by(ScanRun.id.desc())
        .limit(1)
    )


def _open_scan(db: Session, repository: Repository, **columns: Any) -> tuple[ScanRun, bool]:
    """Store a new scan and queue it, unless the repository wants sign-off first.

    Returns the scan and whether it was placed on the queue.
    """
    needs_approval = repository.scan_mode == "manual"
    first_status = ScanStatus.AWAITING_APPROVAL if needs_approval else ScanStatus.QUEUED
    scan = ScanRun(
        repository_id=repository.id,
        scan_profile="full",
        status=first_status.value,
        **columns,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    queued = False if needs_approval else enqueue_prepare(scan.id)
    return scan, queued


def _accepted(scan: ScanRun, event: str, *, reused: bool, queued: bool = False) -> Payload:
    return {
        "status": "accepted",
        "event": event,
        "scan_run_id": scan.id,
        "branch": scan.branch,
        "base_branch": scan.base_branch,
        "pull_request_number": scan.pull_request_number,
        "queued": queued,
        "approval_required": scan.status == ScanStatus.AWAITING_APPROVAL.value,
        "reused": reused,
    }


# -- event handlers -----------------------------------------------------------


def _on_installation_change(db: Session, payload: Payload, event: str) -> Payload:
    installation = _section(payload, "installation")
    installation_id = installation.get("id")
    if installation_id is None:
        raise HTTPException(status_code=400, detail="Missing installation id")
    login, kind = _account_of(installation)
    try:
        written = sync_installation_repositories(
            db,
            installation_id=installation_id,
            account_login=login,
            account_type=kind,
            client=GitHubAppClient(),
        )
    except GitHubAppNotConfigured as missing:
        return {"status": "accepted", "event": event, "warning": str(missing)}
    return {"status": "accepted", "event": event, "repositories_synced": written}


def _on_push(db: Session, payload: Payload, event: str) -> Payload:
    repository_data = _section(payload, "repository")
    installation = _section(payload, "installation")
    if installation.get("id") is None or not repository_data.get("id"):
        raise HTTPException(status_code=400, detail="Incomplete push payload")

    head = payload.get("after") or ""
    if not head.strip("0"):
        # GitHub reports a deleted branch as an all-zero (or missing) commit.
        return {"status": "ignored", "reason": "branch deletion"}
    ref = payload.get("ref") or ""
    branch = _pushed_branch(ref)
    if branch is None:
        return {"status": "ignored", "reason": "push is not for a branch", "ref": ref}
    if not is_repository_tracked(repository_data.get("full_name", "")):
        return dict(_NOT_TRACKED)

    repository = _mirror_repository(db, installation, repository_data)
    earlier = _paired_scan(db, repository, head, branch)
    if earlier is not None:
        return _accepted(earlier, event, reused=True)
    scan, queued = _open_scan(
        db, repository, commit_sha=head, branch=branch, trigger_type="push"
    )
    return _accepted(scan, event, reused=False, queued=queued)


def _on_pull_request(db: Session, payload: Payload, event: str) -> Payload:
    action = payload.get("action")
    if action not in _SCANNED_PR_ACTIONS:
        return {"status": "ignored", "event": event, "action": action}

    repository_data = _section(payload, "repository")
    installation = _section(payload, "installation")
    pull = _section(payload, "pull_request")
    head, base = _section(pull, "head"), _section(pull, "base")
    head_sha = head.get("sha") or ""
    number = payload.get("number") or pull.get("number")
    branch = head.get("ref") or None

    if installation.get("id") is None or not repository_data.get("id") or not head_sha:
        raise HTTPException(status_code=400, detail="Incomplete pull request payload")
    if not number:
        raise HTTPException(status_code=400, detail="Missing pull request number")
    if not branch:
        raise HTTPException(status_code=400, detail="Missing pull request head branch")
    if not is_repository_tracked(repository_data.get("full_name", "")):
        return dict(_NOT_TRACKED)

    repository = _mirror_repository(db, installation, repository_data)
    # Only a fork is worth recording as the source; same-repo PRs store nothing.
    fork = _section(head, "repo").get("full_name") or None
    if fork == repository.full_name:
        fork = None
    pull_columns = {
        "trigger_type": event,
        "pull_request_number": int(number),
        "base_branch": base.get("ref") or None,
        "source_repository": fork,
    }

    earlier = _paired_scan(db, repository, head_sha, branch)
    if earlier is None:
        scan, queued = _open_scan(
            db, repository, commit_sha=head_sha, branch=branch, **pull_columns
        )
        return _accepted(scan, event, reused=False, queued=queued)

    if earlier.pull_request_number is None:
        # The push got here first; attach the pull request details to its scan.
        for column, value in pull_columns.items():
            setattr(earlier, column, value)
        db.commit()
        db.refresh(earlier)
    return _accepted(earlier, event, reused=True)


_HANDLERS = {
    "installation": _on_installation_change,
    "installation_repositories": _on_installation_change,
    "push": _on_push,
    "pull_request": _on_pull_request,
}


# -- endpoint -----------------------------------------------------------------


def _authenticate(body: bytes, signature: str | None) -> None:
    secret = settings.github_webhook_secret
    if not secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GitHub webhook secret is not configured",
        )
    if not verify_signature(body, signature, secret):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid GitHub webhook signature",
        )


@router.post("/github")
async def github_webhook(
    request: Request,
    x_github_event: str | None = Header(default=None, alias="X-GitHub-Event"),
    x_hub_signature_256: str | None = Header(
        default=None, alias="X-Hub-Signature-256"
    ),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    raw = await request.body()
    _authenticate(raw, x_hub_signature_256)
    if not x_github_event:
        raise _bad_request("Missing X-GitHub-Event header")
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as malformed:
        raise _bad_request("Invalid JSON payload") from malformed

    if x_github_event == "ping":
        return {"status": "ok", "event": "ping"}
    handler = _HANDLERS.get(x_github_event)
    if handler is None:
        return {"status": "ignored", "event": x_github_event}
    return handler(db, payload, x_github_event)
