"""Report a check's progress and outcome back to GitHub.

A check run is opened when the check starts and closed when it ends; for a
pull request a summary comment is posted as well. What has already been sent
is remembered under ``github_feedback`` in the scan's metrics, so repeating a
call never produces a second check run or comment. Nothing in this module is
allowed to make the check itself fail.
"""

from __future__ import annotations

import logging
import string
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from tessera.env import settings
from tessera.github.client import GitHubAppClient
from tessera.store.kinds import ScanStatus
from tessera.store.schema import Finding, FindingOccurrence, ScanRun

logger = logging.getLogger("tessera.notifier")

CHECK_NAME = "Tessera"
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

_STATE_KEY = "github_feedback"
_SHA_LENGTH = 40
_SHORT_SHA_LENGTH = 12
_COMMENT_FINDING_LIMIT = 8
_COMMENT_CHAR_LIMIT = 12000
_ERROR_CHAR_LIMIT = 500

_CONCLUSIONS = {
    ScanStatus.PASSED.value: "success",
    ScanStatus.FAILED.value: "failure",
}


# -- public entry points ------------------------------------------------------


def start_scan_feedback(
    db: Session,
    scan: ScanRun,
    client: GitHubAppClient | None = None,
) -> dict[str, Any]:
    """Open an in-progress check run for the scan's commit."""
    state = _load_state(scan)
    if state.get("check_run_id"):
        return state
    if _mark_skipped(state, scan, client):
        return _save_state(db, scan, state)

    github = client or GitHubAppClient()
    try:
        repository = scan.repository
        opened = github.create_check_run(
            repository.installation.installation_id,
            repository.owner,
            repository.name,
            name=CHECK_NAME,
            head_sha=scan.commit_sha,
            status="in_progress",
            details_url=_dashboard_link(scan),
            output={
                "title": f"Tessera scan #{scan.id} in progress",
                "summary": f"Scanning {repository.full_name} at `{_short_sha(scan)}`.",
            },
            external_id=_external_id(scan),
        )
        state.update(
            status="in_progress",
            check_run_id=opened.get("id"),
            check_run_url=opened.get("html_url"),
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("could not create check run for scan %s: %s", scan.id, exc)
        state["status"] = "error"
        state["error"] = _describe(exc)
    return _save_state(db, scan, state)


def finish_scan_feedback(
    db: Session,
    scan: ScanRun,
    client: GitHubAppClient | None = None,
) -> dict[str, Any]:
    """Close the check run with the verdict and comment on the pull request."""
    state = _load_state(scan)
    if state.get("completed"):
        return state
    if _mark_skipped(state, scan, client):
        return _save_state(db, scan, state)

    github = client or GitHubAppClient()
    _close_check_run(db, scan, github, state)
    if scan.pull_request_number and not state.get("comment_id"):
        _post_comment(db, scan, github, state)
    state["completed"] = True
    return _save_state(db, scan, state)


# -- the two GitHub writes made when a check ends -----------------------------


def _close_check_run(
    db: Session, scan: ScanRun, github: GitHubAppClient, state: dict[str, Any]
) -> None:
    repository = scan.repository
    verdict = _CONCLUSIONS.get(scan.status, "neutral")
    title, summary = _headline(db, scan)
    shared = {
        "status": "completed",
        "conclusion": verdict,
        "details_url": _dashboard_link(scan),
        "output": {"title": title, "summary": summary},
    }
    existing_id = state.get("check_run_id")
    try:
        target = (
            repository.installation.installation_id,
            repository.owner,
            repository.name,
        )
        if existing_id:
            closed = github.update_check_run(*target, int(existing_id), **shared)
        else:
            # The opening call never succeeded, so report the result in one go.
            closed = github.create_check_run(
                *target,
                name=CHECK_NAME,
                head_sha=scan.commit_sha,
                external_id=_external_id(scan),
                **shared,
            )
        state.update(
            status="completed",
            check_run_id=closed.get("id") or existing_id,
            check_run_url=closed.get("html_url"),
            conclusion=verdict,
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("could not complete check run for scan %s: %s", scan.id, exc)
        state["status"] = "error"
        state["error"] = _describe(exc)


def _post_comment(
    db: Session, scan: ScanRun, github: GitHubAppClient, state: dict[str, Any]
) -> None:
    repository = scan.repository
    try:
        posted = github.create_pull_request_comment(
            repository.installation.installation_id,
            repository.owner,
            repository.name,
            scan.pull_request_number,
            _comment_markdown(db, scan),
        )
        state["comment_id"] = posted.get("id")
        state["comment_url"] = posted.get("html_url")
    except Exception as exc:  # noqa: BLE001
        logger.warning("could not comment on pull request for scan %s: %s", scan.id, exc)
        state["comment_error"] = _describe(exc)


# -- remembered state and preconditions ---------------------------------------


def _load_state(scan: ScanRun) -> dict[str, Any]:
    """A private copy of what has been reported for this scan so far."""
    return dict((scan.metrics_json or {}).get(_STATE_KEY) or {})


def _save_state(db: Session, scan: ScanRun, state: dict[str, Any]) -> dict[str, Any]:
    scan.metrics_json = {**(scan.metrics_json or {}), _STATE_KEY: state}
    db.commit()
    return state


def _mark_skipped(
    state: dict[str, Any], scan: ScanRun, client: GitHubAppClient | None
) -> bool:
    """Flag the state as skipped when GitHub cannot be told about this scan."""
    reason = _why_not_reportable(scan, client)
    if reason is None:
        return False
    state["status"] = "skipped"
    state["reason"] = reason
    return True


def _why_not_reportable(scan: ScanRun, client: GitHubAppClient | None) -> str | None:
    sha = scan.commit_sha
    if len(sha) != _SHA_LENGTH or set(sha) - set(string.hexdigits):
        # Local folders and demo data carry placeholder commit ids.
        return "scan commit is not a GitHub commit SHA"
    app_configured = bool(settings.github_app_id and settings.github_private_key)
    if client is None and not app_configured:
        return "GitHub App is not configured"
    return None


def _describe(exc: Exception) -> str:
    return f"{type(exc).__name__}: {str(exc)[:_ERROR_CHAR_LIMIT]}"


# -- wording ------------------------------------------------------------------


def _dashboard_link(scan: ScanRun) -> str:
    return f"{settings.dashboard_url}/checks/{scan.id}"


def _external_id(scan: ScanRun) -> str:
    return f"tessera-scan-{scan.id}"


def _short_sha(scan: ScanRun) -> str:
    return scan.commit_sha[:_SHORT_SHA_LENGTH]


def _seen_in(scan_id: int, *columns: Any):
    """Select ``columns`` of the findings that occurred in the given scan."""
    return (
        select(*columns)
        .join(FindingOccurrence, FindingOccurrence.finding_id == Finding.id)
        .where(FindingOccurrence.scan_run_id == scan_id)
    )


def _count_by_severity(db: Session, scan_id: int) -> dict[str, int]:
    query = _seen_in(scan_id, Finding.severity, func.count(Finding.id))
    tallies = db.execute(query.group_by(Finding.severity)).all()
    return {str(level): int(number) for level, number in tallies}


def _headline(db: Session, scan: ScanRun) -> tuple[str, str]:
    """Title and summary shown on the finished check run."""
    by_severity = _count_by_severity(db, scan.id)
    total = sum(by_severity.values())

    if scan.status == ScanStatus.ERROR.value:
        outcome = "error"
    elif scan.status == ScanStatus.PASSED.value:
        outcome = "passed"
    else:
        outcome = "failed"
    noun = "finding" if total == 1 else "findings"
    title = f"Tessera scan {outcome}: {total} {noun}"

    breakdown = [
        f"{level}: {by_severity[level]}"
        for level in SEVERITY_ORDER
        if by_severity.get(level)
    ]
    paragraphs = [
        f"Scan #{scan.id} for {scan.repository.full_name} at `{_short_sha(scan)}` "
        f"finished with status **{scan.status}**. "
        f"Findings: {', '.join(breakdown) or 'none'}."
    ]
    if scan.error_message:
        paragraphs.append(f"Scanner error: {scan.error_message[:_ERROR_CHAR_LIMIT]}")
    if scan.pull_request_number:
        paragraphs.append(f"Pull request: #{scan.pull_request_number}")
    return title, "\n\n".join(paragraphs)


def _where(finding: Finding) -> str:
    place = finding.file_path or "repository"
    return f"{place}:{finding.line_start}" if finding.line_start else place


def _reading_order(finding: Finding) -> tuple[int, str, int]:
    """Worst severity first, then by file and line."""
    return (
        SEVERITY_ORDER.get(finding.severity, 99),
        finding.file_path or "",
        finding.line_start or 0,
    )


def _comment_markdown(db: Session, scan: ScanRun) -> str:
    """Markdown summary posted on the pull request."""
    by_severity = _count_by_severity(db, scan.id)
    total = sum(by_severity.values())
    findings = db.scalars(_seen_in(scan.id, Finding).order_by(Finding.id)).all()

    out = [
        "## Tessera security scan",
        "",
        f"**Result:** `{scan.status}`  ",
        f"**Commit:** `{_short_sha(scan)}`  ",
        f"**Findings:** {total}",
        "",
        "| Severity | Count |",
        "|---|---:|",
    ]
    out += [
        f"| {level} | {by_severity[level]} |"
        for level in SEVERITY_ORDER
        if by_severity.get(level)
    ]
    out.append("")
    if total:
        out += ["### Top findings", ""]
        worst_first = sorted(findings, key=_reading_order)
        out += [
            f"- **{finding.severity}** `{_where(finding)}` - {finding.title}"
            for finding in worst_first[:_COMMENT_FINDING_LIMIT]
        ]
    else:
        out.append("No findings were reported by this scan.")
    out += ["", f"[Open scan #{scan.id}]({_dashboard_link(scan)})"]
    return "\n".join(out)[:_COMMENT_CHAR_LIMIT]
