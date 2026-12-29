"""Mirror GitHub installations and their repositories into local rows."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from tessera.env import settings
from tessera.github.client import GitHubAppClient
from tessera.store.schema import GitHubInstallation, Repository


def is_repository_tracked(full_name: str) -> bool:
    """Whether events for this repository should be acted on.

    With no allowlist configured every repository counts as tracked.
    """
    allowlist = settings.tracked_repositories
    if not allowlist:
        return True
    return full_name in allowlist


def _repository_columns(installation: GitHubInstallation, data: dict[str, Any]) -> dict[str, Any]:
    """Translate GitHub's repository object into our column values."""
    return {
        "installation_id": installation.id,
        "owner": data["owner"]["login"],
        "name": data["name"],
        "full_name": data["full_name"],
        "default_branch": data.get("default_branch", "main"),
        "private": bool(data.get("private", True)),
        "language_hint": data.get("language"),
    }


def upsert_repository(
    db: Session,
    installation: GitHubInstallation,
    data: dict[str, Any],
) -> Repository:
    """Insert the repository, or refresh the row that already mirrors it."""
    github_id = data["id"]
    columns = _repository_columns(installation, data)
    known = db.scalar(select(Repository).where(Repository.github_repo_id == github_id))
    if known is not None:
        for column, value in columns.items():
            setattr(known, column, value)
        return known
    created = Repository(github_repo_id=github_id, **columns)
    db.add(created)
    db.flush()
    return created


def upsert_installation(
    db: Session,
    installation_id: int,
    account_login: str,
    account_type: str = "User",
) -> GitHubInstallation:
    """Insert the installation, or update the account details on file."""
    known = db.scalar(
        select(GitHubInstallation).where(
            GitHubInstallation.installation_id == installation_id
        )
    )
    if known is not None:
        known.account_login = account_login
        known.account_type = account_type
        return known
    created = GitHubInstallation(
        installation_id=installation_id,
        account_login=account_login,
        account_type=account_type,
    )
    db.add(created)
    db.flush()
    return created


def sync_installation_repositories(
    db: Session,
    installation_id: int,
    account_login: str,
    account_type: str = "User",
    client: GitHubAppClient | None = None,
) -> int:
    """Pull the installation's repository list and store the tracked ones.

    Returns how many repositories were written.
    """
    remote = (client or GitHubAppClient()).list_installation_repositories(installation_id)
    installation = upsert_installation(
        db,
        installation_id=installation_id,
        account_login=account_login,
        account_type=account_type,
    )
    tracked = [item for item in remote if is_repository_tracked(item["full_name"])]
    for item in tracked:
        upsert_repository(db, installation, item)
    db.commit()
    return len(tracked)
