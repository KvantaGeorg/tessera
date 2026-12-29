"""Check runs and pull request comments sent back to GitHub."""

from __future__ import annotations

import pytest

from factories import add_finding, add_repository, add_run, sha
from tessera.github import report
from tessera.store.kinds import ScanStatus

CHECK_URL = "https://github.example/check/501"


class RecordingGitHub:
    """Answers like the GitHub client and remembers every call it received."""

    def __init__(self) -> None:
        self.log: list[tuple[str, dict]] = []

    @property
    def methods(self) -> list[str]:
        return [method for method, _ in self.log]

    def sent(self, method: str) -> dict:
        """Keyword arguments of the first call to ``method``."""
        return next(arguments for name, arguments in self.log if name == method)

    def create_check_run(self, *positional, **named):
        self.log.append(("create_check_run", named))
        return {"id": 501, "html_url": CHECK_URL}

    def update_check_run(self, *positional, **named):
        self.log.append(("update_check_run", named))
        return {"id": named.get("check_run_id", 501), "html_url": CHECK_URL}

    def create_pull_request_comment(self, *positional, **named):
        text = named.get("body")
        if text is None and positional:
            text = positional[-1]
        self.log.append(("create_pull_request_comment", {**named, "body": text}))
        return {"id": 701, "html_url": "https://github.example/comment/701"}


@pytest.fixture
def github():
    return RecordingGitHub()


@pytest.fixture
def run_with_finding(db):
    """Factory: a check in ``status`` that has one open SQL finding with evidence."""

    def build(status: ScanStatus, pull_request: int | None = None):
        repo = add_repository(db, "acme/app", installation_id=42, github_repo_id=99)
        run = add_run(
            db,
            repo,
            status=status,
            trigger_type="pull_request" if pull_request else "push",
            pull_request_number=pull_request,
        )
        add_finding(
            db,
            run,
            rule_id="python.lang.security.audit",
            title="Unsanitized SQL",
            line_start=10,
            evidence="cursor.execute('SELECT * FROM users WHERE id=' + user_id)",
            remediation="Use parameterized queries.",
        )
        return run

    return build


def test_starting_feedback_opens_a_check_run_and_keeps_its_id(db, github, run_with_finding):
    run = run_with_finding(ScanStatus.SCANNING_CODE)

    outcome = report.start_scan_feedback(db, run, client=github)

    assert outcome["check_run_id"] == 501
    assert outcome["check_run_url"] == CHECK_URL
    assert github.methods[0] == "create_check_run"
    opened = github.log[0][1]
    assert opened["status"] == "in_progress"
    assert opened["head_sha"] == sha("a")


def test_failed_pull_request_check_is_closed_and_commented(db, github, run_with_finding):
    run = run_with_finding(ScanStatus.FAILED, pull_request=7)

    report.start_scan_feedback(db, run, client=github)
    outcome = report.finish_scan_feedback(db, run, client=github)

    assert outcome["completed"] is True
    assert outcome["conclusion"] == "failure"
    assert outcome["comment_id"] == 701
    assert github.methods == [
        "create_check_run",
        "update_check_run",
        "create_pull_request_comment",
    ]
    # The comment names the finding but must never quote the offending code.
    comment = github.log[-1][1]["body"]
    assert "Tessera security scan" in comment
    assert "Unsanitized SQL" in comment
    assert "cursor.execute" not in comment


def test_passed_push_check_concludes_success_without_a_comment(db, github, run_with_finding):
    run = run_with_finding(ScanStatus.PASSED)

    report.start_scan_feedback(db, run, client=github)
    outcome = report.finish_scan_feedback(db, run, client=github)

    assert outcome["conclusion"] == "success"
    assert github.log[1][0] == "update_check_run"
    assert github.log[1][1]["conclusion"] == "success"
    assert "create_pull_request_comment" not in github.methods


def test_feedback_is_skipped_when_no_github_app_is_configured(db, run_with_finding, monkeypatch):
    for credential in ("github_app_id", "github_private_key"):
        monkeypatch.setattr(report.settings, credential, "")

    outcome = report.start_scan_feedback(db, run_with_finding(ScanStatus.SCANNING_CODE))

    assert outcome["status"] == "skipped"
