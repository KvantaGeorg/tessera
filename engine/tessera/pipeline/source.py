"""Gets the source tree a scan will read.

A repository registered with a local path is scanned where it lies. Anything
else is fetched from GitHub into a scratch directory at the exact commit.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from tessera.env import settings
from tessera.github.client import GitHubAppClient
from tessera.store.schema import Repository, ScanRun

_GIT_TIMEOUT_SECONDS = 300


class CheckoutError(RuntimeError):
    """The source tree could not be obtained."""


def prepare_repository(
    repository: Repository,
    scan_run: ScanRun,
) -> tuple[Path, bool]:
    """Return the directory to scan and whether it is a throwaway copy."""
    if repository.local_path:
        folder = Path(repository.local_path).resolve()
        if folder.is_dir():
            return folder, False
        raise CheckoutError(f"Local repository path does not exist: {folder}")

    scratch = Path(settings.scan_workspace)
    scratch.mkdir(parents=True, exist_ok=True)
    checkout = scratch / f"scan-{scan_run.id}"
    if checkout.exists():
        # Left behind by an earlier attempt at the same scan.
        shutil.rmtree(checkout)

    access_token = GitHubAppClient().installation_token(repository.installation_github_id)
    pull_number = scan_run.pull_request_number
    clone_at_commit(
        f"https://x-access-token:{access_token}@github.com/{repository.full_name}.git",
        scan_run.commit_sha,
        checkout,
        ref=f"refs/pull/{pull_number}/head" if pull_number else None,
    )
    return checkout, True


def cleanup_repository(path: Path) -> None:
    """Delete a scratch checkout; a missing directory is not an error."""
    if path.exists():
        shutil.rmtree(path, ignore_errors=True)


def clone_at_commit(
    clone_url: str,
    commit_sha: str,
    destination: Path,
    *,
    ref: str | None = None,
) -> Path:
    """Fetch a single commit into ``destination`` and check it out.

    When ``ref`` is given (a pull request head, say) that ref is fetched
    instead, and the result must still be ``commit_sha``.
    """
    destination.mkdir(parents=True, exist_ok=True)
    # Fetch straight from the URL: a named remote would keep the access token
    # in .git/config, and this checkout can become a Docker build context.
    steps = (
        ("init",),
        ("fetch", "--depth", "1", clone_url, ref or commit_sha),
        ("checkout", "--detach", "FETCH_HEAD"),
    )
    for step in steps:
        _git(destination, *step)
    # FETCH_HEAD records the URL it was fetched from, token included.
    (destination / ".git" / "FETCH_HEAD").unlink(missing_ok=True)

    actual = _git(destination, "rev-parse", "HEAD").strip()
    if actual != commit_sha:
        raise CheckoutError(f"checked out commit {actual}, expected {commit_sha}")
    return destination


def _git(workdir: Path, subcommand: str, *arguments: str) -> str:
    """Run one git subcommand and return what it printed.

    Failures are reported without git's own output: the clone URL carries an
    access token that must not end up in an error message.
    """
    try:
        completed = subprocess.run(
            ["git", subcommand, *arguments],
            cwd=str(workdir),
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
            capture_output=True,
            text=True,
            timeout=_GIT_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as exc:
        raise CheckoutError(f"git {subcommand} timed out") from exc
    except FileNotFoundError as exc:
        raise CheckoutError("git is not installed") from exc
    if completed.returncode:
        raise CheckoutError(
            f"git {subcommand} failed with exit code {completed.returncode}"
        )
    return completed.stdout
