"""Fetching one exact commit of a repository into a fresh folder."""

import subprocess
from pathlib import Path

import pytest

from tessera.pipeline.source import clone_at_commit


class Upstream:
    """A throwaway git repository that tests commit into."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        folder.mkdir()
        self.git("init")
        self.git("config", "user.email", "tessera@example.com")
        self.git("config", "user.name", "Tessera Tests")

    def git(self, *arguments: str) -> str:
        return head_or_output(self.folder, *arguments)

    def commit(self, content: str) -> str:
        """Write ``content`` to app.py, commit it and return the new commit id."""
        (self.folder / "app.py").write_text(content)
        self.git("add", "app.py")
        self.git("commit", "-m", content.strip())
        return self.git("rev-parse", "HEAD")


def head_or_output(folder: Path, *arguments: str) -> str:
    """Run git in ``folder`` and return its trimmed standard output."""
    done = subprocess.run(
        ["git", *arguments], cwd=folder, check=True, capture_output=True, text=True
    )
    return done.stdout.strip()


@pytest.fixture
def upstream(tmp_path: Path) -> Upstream:
    return Upstream(tmp_path / "source")


def test_older_commit_is_checked_out_even_though_the_branch_moved_on(upstream, tmp_path):
    wanted = upstream.commit("first\n")
    upstream.commit("second\n")
    target = tmp_path / "checkout"

    clone_at_commit(str(upstream.folder), wanted, target)

    assert (target / "app.py").read_text() == "first\n"
    assert head_or_output(target, "rev-parse", "HEAD") == wanted


def test_commit_that_only_exists_on_another_ref_is_fetched_through_that_ref(upstream, tmp_path):
    upstream.commit("main\n")
    upstream.git("checkout", "-b", "feature/login")
    wanted = upstream.commit("feature\n")
    target = tmp_path / "pr-checkout"

    clone_at_commit(str(upstream.folder), wanted, target, ref="refs/heads/feature/login")

    assert (target / "app.py").read_text() == "feature\n"
    assert head_or_output(target, "rev-parse", "HEAD") == wanted
