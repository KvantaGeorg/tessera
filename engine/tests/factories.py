"""Builders shared by the test modules.

Rows are written through the session the caller passes in and committed
before they are returned, so a test can use the ids straight away (also from
another session or through the HTTP API).  Every builder takes keyword
overrides; the defaults only exist so that a test names the fields it cares
about and nothing else.
"""

from __future__ import annotations

import itertools
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from tessera.pipeline.tools import ScannerFinding
from tessera.store.kinds import FindingStatus, JobStatus, ScanStatus
from tessera.store.schema import (
    Finding,
    FindingOccurrence,
    GitHubInstallation,
    Repository,
    ScanJob,
    ScanRun,
)

_serial = itertools.count(1000)


def sha(seed: str) -> str:
    """A 40 character commit id made by repeating ``seed``."""
    return (seed * 40)[:40]


def add_repository(
    db: Session,
    slug: str = "acme/app",
    *,
    account_type: str = "Organization",
    installation_id: int | None = None,
    github_repo_id: int | None = None,
    local_path: str | Path | None = None,
    **columns: Any,
) -> Repository:
    """Store an installation and one repository ``owner/name`` under it."""
    owner, name = slug.split("/", 1)
    account = GitHubInstallation(
        installation_id=installation_id if installation_id is not None else next(_serial),
        account_login=owner,
        account_type=account_type,
    )
    db.add(account)
    db.flush()
    columns.setdefault("default_branch", "main")
    columns.setdefault("private", True)
    repo = Repository(
        installation_id=account.id,
        github_repo_id=github_repo_id if github_repo_id is not None else next(_serial),
        owner=owner,
        name=name,
        full_name=slug,
        local_path=None if local_path is None else str(local_path),
        **columns,
    )
    db.add(repo)
    db.commit()
    db.refresh(repo)
    return repo


def add_run(
    db: Session,
    repo: Repository,
    commit: str = "a",
    *,
    profile: str = "full",
    status: ScanStatus | str = ScanStatus.QUEUED,
    **columns: Any,
) -> ScanRun:
    """Store a check of ``repo``; a one-letter ``commit`` is expanded to a sha."""
    run = ScanRun(
        repository_id=repo.id,
        commit_sha=sha(commit) if len(commit) == 1 else commit,
        scan_profile=profile,
        status=getattr(status, "value", status),
        **columns,
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return run


def add_job(db: Session, run: ScanRun, tool: str, **columns: Any) -> ScanJob:
    """Store a finished tool job for ``run``."""
    columns.setdefault("job_type", "code_scan")
    columns.setdefault("status", JobStatus.COMPLETE.value)
    job = ScanJob(scan_run_id=run.id, tool=tool, **columns)
    db.add(job)
    db.commit()
    return job


def add_finding(db: Session, run: ScanRun, **columns: Any) -> Finding:
    """Store an open SQL injection finding seen once, in ``run``."""
    fields: dict[str, Any] = {
        "tool": "semgrep",
        "rule_id": "python.sqli",
        "title": "SQL injection",
        "severity": "high",
        "confidence": "high",
        "status": FindingStatus.OPEN.value,
        "owasp_category": "A03:2021",
        "cwe": "CWE-89",
        "file_path": "app.py",
        "line_start": 12,
        "fingerprint": f"fp-{next(_serial)}",
        "first_seen_commit": run.commit_sha,
        "last_seen_commit": run.commit_sha,
    }
    fields.update(columns)
    row = Finding(scan_run_id=run.id, repository_id=run.repository_id, **fields)
    db.add(row)
    db.flush()
    db.add(
        FindingOccurrence(finding_id=row.id, scan_run_id=run.id, commit_sha=run.commit_sha)
    )
    db.commit()
    db.refresh(row)
    return row


def reported(tool: str = "semgrep", rule_id: str = "rule", **fields: Any) -> ScannerFinding:
    """A finding as a scanner hands it over, before it is stored."""
    fields.setdefault("title", rule_id)
    fields.setdefault("description", "reported by a test")
    fields.setdefault("severity", "high")
    fields.setdefault("confidence", "medium")
    return ScannerFinding(tool=tool, rule_id=rule_id, **fields)


def write_tree(root: Path, files: dict[str, str]) -> Path:
    """Create ``files`` (relative path -> text) below ``root`` and return it."""
    for relative, text in files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return root
