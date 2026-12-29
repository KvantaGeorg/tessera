"""Register the sample app as a project and queue one check for it.

Server mode only: it needs the database and the queue from docker/compose.yml.

    DATABASE_URL=postgresql://tessera:tessera@localhost:5432/tessera \\
    REDIS_URL=redis://localhost:6379/0 \\
    TESSERA_QUEUE_ENABLED=true \\
    python bin/seed.py [check type] [path to the app]

The check type defaults to "demo" and the path to /workspace/sample-app, where
compose mounts sample-app/ inside the runners.
"""

from __future__ import annotations

import sys

from sqlalchemy import select

from tessera.pipeline.jobs import enqueue_prepare
from tessera.store.kinds import ScanStatus
from tessera.store.schema import GitHubInstallation, Repository, ScanRun
from tessera.store.session import SessionLocal, init_db

# Made-up GitHub identifiers: the sample project is not on GitHub.
PLACEHOLDER_ID = 999001
OWNER = "example-org"
NAME = "tessera-demo-app"


def _installation(db) -> GitHubInstallation:
    existing = db.scalar(
        select(GitHubInstallation).where(GitHubInstallation.installation_id == PLACEHOLDER_ID)
    )
    if existing is not None:
        return existing
    created = GitHubInstallation(
        installation_id=PLACEHOLDER_ID, account_login=OWNER, account_type="User"
    )
    db.add(created)
    db.flush()
    return created


def _project(db, folder: str) -> Repository:
    full_name = f"{OWNER}/{NAME}"
    project = db.scalar(select(Repository).where(Repository.full_name == full_name))
    if project is None:
        project = Repository(
            installation_id=_installation(db).id,
            github_repo_id=PLACEHOLDER_ID,
            owner=OWNER,
            name=NAME,
            full_name=full_name,
            default_branch="main",
            private=True,
            language_hint="Python",
        )
        db.add(project)
    project.local_path = folder
    db.flush()
    return project


def main(arguments: list[str]) -> None:
    check_type = arguments[0] if arguments else "demo"
    folder = arguments[1] if len(arguments) > 1 else "/workspace/sample-app"

    init_db()
    with SessionLocal() as db:
        check = ScanRun(
            repository_id=_project(db, folder).id,
            commit_sha="demo-local",
            trigger_type="manual",
            scan_profile=check_type,
            status=ScanStatus.QUEUED.value,
        )
        db.add(check)
        db.commit()
        db.refresh(check)
        print(f"scan_run_id={check.id} queued={enqueue_prepare(check.id)}")


if __name__ == "__main__":
    main(sys.argv[1:])
