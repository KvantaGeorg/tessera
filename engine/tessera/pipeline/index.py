"""File-level index of a repository.

Every scan records a hash of each source file. Comparing that record with the
previous one tells the scanners which files are new or edited, so an
incremental scan only looks at those.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from tessera.store.schema import CodeIndexSnapshot
from tessera.triage import inventory

# Version-control metadata, dependency trees, caches and build output.
EXCLUDED_DIRS = {
    ".git", ".hg", ".svn",
    "node_modules", ".venv", "venv",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    ".next", "dist", "build", "coverage",
}

# Compiled objects, images and archives: nothing a source scanner can read.
EXCLUDED_SUFFIXES = {
    ".pyc", ".pyo", ".so", ".dll", ".dylib",
    ".png", ".jpg", ".jpeg", ".gif", ".ico",
    ".pdf", ".zip", ".gz", ".tar",
}


def store_snapshot(
    db: Session,
    repository_id: int,
    commit_sha: str,
    root: Path,
    current_hashes: dict[str, str],
) -> CodeIndexSnapshot:
    """Save the index of one commit, with the inventory derived from it."""
    record = CodeIndexSnapshot(
        repository_id=repository_id,
        commit_sha=commit_sha,
        file_hashes_json=current_hashes,
        languages_json=inventory.language_summary(current_hashes),
        dependencies_json=inventory.extract_dependencies(root),
        routes_json=inventory.extract_routes(root, current_hashes),
        sinks_json=inventory.extract_sinks(root, current_hashes),
    )
    db.add(record)
    db.flush()
    return record


def latest_snapshot(db: Session, repository_id: int) -> CodeIndexSnapshot | None:
    """Most recently stored index of the repository, if it has one."""
    newest_first = (
        CodeIndexSnapshot.created_at.desc(),
        CodeIndexSnapshot.id.desc(),
    )
    query = (
        select(CodeIndexSnapshot)
        .filter_by(repository_id=repository_id)
        .order_by(*newest_first)
        .limit(1)
    )
    return db.scalar(query)


def build_scan_plan(
    previous_hashes: dict[str, str] | None,
    current_hashes: dict[str, str],
) -> dict[str, Any]:
    """Sort files into added, modified and deleted relative to the last index.

    Without an earlier index every file counts as added and the scan is full.
    """
    baseline = previous_hashes or {}
    added: list[str] = []
    modified: list[str] = []
    for path in sorted(current_hashes):
        if path not in baseline:
            added.append(path)
        elif baseline[path] != current_hashes[path]:
            modified.append(path)

    return {
        "added": added,
        "modified": modified,
        "deleted": sorted(baseline.keys() - current_hashes.keys()),
        "scan_files": sorted(added + modified),
        "unchanged_count": len(current_hashes) - len(added) - len(modified),
        "full_scan": not previous_hashes,
    }


def file_hashes(root: Path) -> dict[str, str]:
    """Map each indexed file, as a POSIX path relative to ``root``, to its SHA-256."""
    return {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in iter_repository_files(root)
    }


def iter_repository_files(root: Path) -> list[Path]:
    """List the files worth scanning below ``root``, in sorted order."""
    # Excluded names apply below ``root`` only. A project that itself lives
    # under a folder called "build" or "dist" is still scanned.
    kept: list[Path] = []
    for folder, subfolders, names in os.walk(root):
        # Pruning in place stops the walk from entering excluded directories.
        subfolders[:] = [name for name in subfolders if name not in EXCLUDED_DIRS]
        for name in names:
            if name in EXCLUDED_DIRS:
                continue
            candidate = Path(folder, name)
            if candidate.suffix.lower() in EXCLUDED_SUFFIXES:
                continue
            if candidate.is_file():
                kept.append(candidate)
    return sorted(kept)
