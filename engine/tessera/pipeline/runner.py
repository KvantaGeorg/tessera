"""Drives one check from checkout to verdict.

A check moves through three entry points, each safe to call from a worker:

* ``prepare_scan`` obtains the source tree, works out which files changed,
  decides which scanners take part and queues one job per scanner.
* ``run_tool_job`` executes a single code scanner and saves what it found.
* ``finalize_scan_if_ready`` settles the verdict once no job is pending.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from tessera.env import settings
from tessera.github.report import finish_scan_feedback, start_scan_feedback
from tessera.pipeline.index import (
    EXCLUDED_DIRS,
    build_scan_plan,
    file_hashes,
    latest_snapshot,
    store_snapshot,
)
from tessera.pipeline.jobs import enqueue_dast, enqueue_tool
from tessera.pipeline.planner import (
    ScanExecutionPlan,
    build_execution_plan,
    normalize_agent_plan,
)
from tessera.pipeline.source import cleanup_repository, prepare_repository
from tessera.pipeline.tools import (
    SCANNER_SPECS,
    ScannerSpec,
    ScanTarget,
)
from tessera.review.fixes import (
    apply_deterministic_remediation,
    run_post_scan_analysis,
)
from tessera.review.gateway import run_agent_scan_plan
from tessera.store.kinds import JobStatus, ScanStatus
from tessera.store.schema import Finding, FindingOccurrence, Repository, ScanJob, ScanRun
from tessera.store.session import SessionLocal
from tessera.triage.evidence import attach_code_evidence
from tessera.triage.records import store_findings

logger = logging.getLogger("tessera.scan_runner")

# Stored in place of a commit hash when the user points Tessera at a folder.
LOCAL_FOLDER_COMMIT = "local-folder"

_PENDING_JOB_STATES = frozenset({JobStatus.QUEUED.value, JobStatus.RUNNING.value})
_BLOCKING_SEVERITIES = ("critical", "high")

# Scans whose follow-up analysis thread is still alive.
_analysis_guard = threading.Lock()
_analysis_running: set[int] = set()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _record_metrics(scan_run: ScanRun, **values: Any) -> None:
    """Add entries to the scan metrics.

    The column is reassigned rather than mutated so the ORM notices the change.
    """
    scan_run.metrics_json = {**(scan_run.metrics_json or {}), **values}


def _require_scan_run(db: Session, scan_run_id: int) -> ScanRun:
    scan_run = db.get(ScanRun, scan_run_id)
    if scan_run is None:
        raise ValueError(f"Scan run {scan_run_id} not found")
    return scan_run


def _report_outcome(db: Session, scan_run: ScanRun, failure_note: str) -> None:
    """Publish the result to GitHub; a publishing problem never fails the scan."""
    try:
        finish_scan_feedback(db, scan_run)
    except Exception:  # noqa: BLE001
        logger.exception(failure_note, scan_run.id)


def drop_generated_findings(findings: list) -> list:
    """Filter out findings located in build output or installed packages.

    Git checkouts do not carry such directories, local folders do, and the
    scanners then flag things like "API keys" inside `.next` manifests.
    """

    def in_generated_dir(finding) -> bool:
        if not finding.file_path:
            return False
        return not EXCLUDED_DIRS.isdisjoint(Path(finding.file_path).parts)

    return [finding for finding in findings if not in_generated_dir(finding)]


# --------------------------------------------------------------------------
# Preparing a scan
# --------------------------------------------------------------------------


def _queued_job(db: Session, scan_run: ScanRun, tool: str, job_type: str) -> ScanJob:
    """Return this scan's job for ``tool`` in a state ready to be picked up.

    A missing job is created. A job left over from an earlier attempt is reset
    unless it already completed, so a retried scan does not redo finished work.
    """
    existing = db.scalar(
        select(ScanJob).where(
            ScanJob.scan_run_id == scan_run.id,
            ScanJob.tool == tool,
        )
    )
    if existing is None:
        created = ScanJob(
            scan_run_id=scan_run.id,
            job_type=job_type,
            tool=tool,
            status=JobStatus.QUEUED.value,
        )
        db.add(created)
        db.flush()
        return created

    if existing.status != JobStatus.COMPLETE.value:
        existing.status = JobStatus.QUEUED.value
        existing.error_message = None
        existing.started_at = existing.finished_at = None
    return existing


def _index_checkout(
    db: Session,
    scan_run: ScanRun,
    repository: Repository,
    root: Path,
) -> tuple[dict[str, Any], int]:
    """Hash the tree, compare it with the last snapshot and save a new one.

    Returns the changed-file plan and the number of files in the tree.
    """
    hashes = file_hashes(root)
    earlier = latest_snapshot(db, repository.id)

    # Folder scans have no commit history, so there is nothing meaningful to
    # compare against: an untouched folder must still be checked completely.
    baseline = None
    if earlier is not None and scan_run.commit_sha != LOCAL_FOLDER_COMMIT:
        baseline = earlier.file_hashes_json

    plan = build_scan_plan(baseline, hashes)
    store_snapshot(
        db,
        repository_id=repository.id,
        commit_sha=scan_run.commit_sha,
        root=root,
        current_hashes=hashes,
    )

    to_scan = len(plan["scan_files"])
    untouched = plan["unchanged_count"]
    _record_metrics(
        scan_run,
        total_files=len(hashes),
        changed_files=to_scan,
        scanned_files=to_scan,
        unchanged_files=untouched,
        skipped_files=untouched,
        full_scan=plan["full_scan"],
        previous_commit=earlier.commit_sha if earlier else None,
        plan=plan,
    )
    return plan, len(hashes)


def _choose_execution(
    db: Session,
    scan_run: ScanRun,
    tool_names: list[str],
    plan: dict[str, Any],
    total_files: int,
) -> tuple[ScanExecutionPlan, dict[str, object]]:
    """Pick the scanners for this check.

    The profile alone gives a deterministic answer. When agent planning is
    switched on, the agent may narrow it; any failure there falls back to the
    deterministic answer. The second value describes what the agent did.
    """
    execution = build_execution_plan(scan_run.scan_profile, available_tools=tool_names)
    if not (settings.agent_scan_planning_enabled and settings.gateway_api_key):
        return execution, {"status": "disabled"}

    try:
        proposal, audit = run_agent_scan_plan(
            db,
            scan_run,
            changed_files=list(plan["scan_files"]),
            total_files=total_files,
            available_tools=tool_names,
        )
        execution = normalize_agent_plan(
            proposal,
            scan_run.scan_profile,
            available_tools=tool_names,
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "agent scan planning failed for scan %s; using deterministic plan: %s",
            scan_run.id,
            exc,
        )
        return execution, {"status": "fallback", "error": str(exc)[:1000]}

    return execution, {
        "status": "applied",
        "run_id": audit.run_id,
        "session_id": audit.session_id,
        "raw": proposal,
        "execution": execution.as_dict(),
    }


def prepare_scan(
    db: Session,
    scan_run_id: int,
    scanner_specs: Sequence[ScannerSpec] | None = None,
    include_dast: bool = True,
) -> ScanRun:
    """Check out the code, plan the work and queue a job for every scanner."""
    scan_run = _require_scan_run(db, scan_run_id)
    repository = db.get(Repository, scan_run.repository_id)
    if repository is None:
        raise ValueError(f"Repository for scan run {scan_run_id} not found")

    specs = scanner_specs or SCANNER_SPECS
    tool_names = [spec.tool for spec in specs]

    if scan_run.started_at is None:
        scan_run.started_at = _utcnow()
    scan_run.status = ScanStatus.CHECKING_OUT.value
    db.commit()

    checkout: Path | None = None
    disposable = False
    try:
        checkout, disposable = prepare_repository(repository, scan_run)
        _record_metrics(scan_run, workdir=str(checkout), temporary_workspace=disposable)
        scan_run.status = ScanStatus.INDEXING.value
        db.commit()

        plan, total_files = _index_checkout(db, scan_run, repository, checkout)
        scan_run.status = ScanStatus.SCANNING_CODE.value
        db.commit()
        start_scan_feedback(db, scan_run)

        execution, agent_plan = _choose_execution(
            db, scan_run, tool_names, plan, total_files
        )
        _record_metrics(
            scan_run,
            agent_plan=agent_plan,
            execution_plan=execution.as_dict(),
        )
        db.commit()

        code_jobs = [
            _queued_job(db, scan_run, spec.tool, spec.job_type)
            for spec in specs
            if spec.tool in execution.code_tools
        ]
        runtime_job = None
        if include_dast and execution.dast_profile is not None:
            runtime_job = _queued_job(db, scan_run, "zap", "dast")
        db.commit()

        for code_job in code_jobs:
            enqueue_tool(scan_run.id, code_job.id)
        if runtime_job is not None:
            enqueue_dast(scan_run.id, runtime_job.id)
    except Exception as exc:
        if disposable and checkout is not None:
            cleanup_repository(checkout)
        scan_run.status = ScanStatus.ERROR.value
        scan_run.error_message = str(exc)
        scan_run.finished_at = _utcnow()
        db.commit()
        _report_outcome(
            db, scan_run, "could not publish failure feedback for scan %s"
        )
        raise
    return scan_run


# --------------------------------------------------------------------------
# Running one scanner
# --------------------------------------------------------------------------


def _close_job(db: Session, job: ScanJob, status: JobStatus, error: str | None) -> None:
    job.status = status.value
    job.error_message = error
    job.finished_at = _utcnow()
    db.commit()


def _target_for(scan_run: ScanRun) -> ScanTarget:
    """Describe where a scanner should look and where it may write reports."""
    if not scan_run.workdir:
        raise ValueError("Scan run has no prepared workdir")
    plan = scan_run.scan_plan
    return ScanTarget(
        root=Path(scan_run.workdir),
        artifacts_dir=Path(settings.scan_workspace) / "artifacts" / f"scan-{scan_run.id}",
        scan_files=plan.get("scan_files"),
        full_scan=bool(plan.get("full_scan", True)),
    )


def run_tool_job(
    db: Session,
    scan_job_id: int,
    scanner_specs: Sequence[ScannerSpec] | None = None,
) -> ScanRun:
    """Run the scanner behind one queued job and store its findings."""
    job = db.get(ScanJob, scan_job_id)
    if job is None:
        raise ValueError(f"Scan job {scan_job_id} not found")
    scan_run = _require_scan_run(db, job.scan_run_id)

    # A job delivered twice must not scan twice.
    if job.status == JobStatus.COMPLETE.value:
        return finalize_scan_if_ready(db, scan_run.id)

    candidates = scanner_specs or SCANNER_SPECS
    spec = next((entry for entry in candidates if entry.tool == job.tool), None)
    if spec is None:
        _close_job(db, job, JobStatus.ERROR, f"Unknown scanner tool: {job.tool}")
        return finalize_scan_if_ready(db, scan_run.id)

    job.status = JobStatus.RUNNING.value
    if job.started_at is None:
        job.started_at = _utcnow()
    scan_run.status = ScanStatus.SCANNING_CODE.value
    db.commit()

    try:
        target = _target_for(scan_run)
        outcome = spec.runner(target)
        kept = drop_generated_findings(outcome.findings)
        attach_code_evidence(target.root, kept)
        store_findings(db, scan_run, kept)
        job.log_path = outcome.artifact_path
        _close_job(
            db,
            job,
            JobStatus.ERROR if outcome.error else JobStatus.COMPLETE,
            outcome.error,
        )
        return finalize_scan_if_ready(db, scan_run.id)
    except Exception as exc:
        _close_job(db, job, JobStatus.ERROR, str(exc))
        finalize_scan_if_ready(db, scan_run.id)
        raise


# --------------------------------------------------------------------------
# Settling the verdict
# --------------------------------------------------------------------------


def _launch_follow_up_analysis(scan_run_id: int) -> None:
    """Hand the gateway triage to its own thread so the worker is free at once.

    At most one analysis thread exists per scan.
    """
    if not settings.auto_analysis_enabled:
        return
    with _analysis_guard:
        if scan_run_id in _analysis_running:
            return
        _analysis_running.add(scan_run_id)

    def analyse() -> None:
        try:
            with SessionLocal() as session:
                run_post_scan_analysis(session, scan_run_id)
        except Exception:  # noqa: BLE001
            logger.exception("background analysis failed for scan %s", scan_run_id)
        finally:
            with _analysis_guard:
                _analysis_running.discard(scan_run_id)

    thread = threading.Thread(
        target=analyse,
        name=f"tessera-analysis-{scan_run_id}",
        daemon=True,
    )
    thread.start()


def _elapsed_seconds(scan_run: ScanRun) -> float:
    began = scan_run.started_at or scan_run.created_at
    if not began:
        return 0
    # SQLite hands back naive datetimes; they were written as UTC.
    if began.tzinfo is None:
        began = began.replace(tzinfo=timezone.utc)
    return (_utcnow() - began).total_seconds()


def _has_blocking_finding(db: Session, scan_run_id: int) -> bool:
    first_match = db.scalar(
        select(Finding.id)
        .join(FindingOccurrence, FindingOccurrence.finding_id == Finding.id)
        .where(
            FindingOccurrence.scan_run_id == scan_run_id,
            Finding.severity.in_(_BLOCKING_SEVERITIES),
        )
        .limit(1)
    )
    return first_match is not None


def finalize_scan_if_ready(db: Session, scan_run_id: int) -> ScanRun:
    """Give the scan its final status once every job has ended.

    Does nothing while a job is still queued or running, and nothing again
    after the first successful call.
    """
    scan_run = _require_scan_run(db, scan_run_id)
    if (scan_run.metrics_json or {}).get("finalized"):
        return scan_run

    jobs = db.scalars(select(ScanJob).where(ScanJob.scan_run_id == scan_run.id)).all()
    if not jobs:
        return scan_run
    if any(job.status in _PENDING_JOB_STATES for job in jobs):
        return scan_run

    scanner_errors = {
        job.tool: job.error_message
        for job in jobs
        if job.error_message and job.status == JobStatus.ERROR.value
    }
    occurrences = db.scalar(
        select(func.count(FindingOccurrence.id)).where(
            FindingOccurrence.scan_run_id == scan_run.id
        )
    )
    occurrences = occurrences or 0

    # Scanner failures only sink the scan when nothing at all was found;
    # otherwise the findings that did arrive decide the verdict.
    if scanner_errors and not occurrences:
        scan_run.status = ScanStatus.ERROR.value
        scan_run.error_message = "; ".join(
            f"{tool}: {reason}" for tool, reason in scanner_errors.items()
        )
    elif _has_blocking_finding(db, scan_run.id):
        scan_run.status = ScanStatus.FAILED.value
    else:
        scan_run.status = ScanStatus.PASSED.value

    _record_metrics(
        scan_run,
        findings=occurrences,
        scanner_errors=scanner_errors,
        duration_seconds=round(_elapsed_seconds(scan_run), 2),
    )
    scan_run.finished_at = _utcnow()
    db.commit()

    # The follow-up steps are best effort: none of them may undo the verdict.
    try:
        apply_deterministic_remediation(db, scan_run.id)
    except Exception:  # noqa: BLE001
        logger.exception(
            "could not apply deterministic remediation for scan %s", scan_run.id
        )
    _report_outcome(db, scan_run, "could not publish GitHub feedback for scan %s")
    try:
        _launch_follow_up_analysis(scan_run.id)
    except Exception:  # noqa: BLE001
        logger.exception(
            "could not start post-scan analysis for scan %s", scan_run.id
        )

    _record_metrics(scan_run, finalized=True)
    db.commit()

    if scan_run.temporary_workspace and scan_run.workdir:
        cleanup_repository(Path(scan_run.workdir))
    return scan_run
