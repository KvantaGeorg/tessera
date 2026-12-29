"""Endpoints under /api/scans: start checks, decide on held ones, read results."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from tessera.env import settings
from tessera.github.sync import is_repository_tracked
from tessera.pipeline.jobs import enqueue_prepare
from tessera.pipeline.local import start_local_scan
from tessera.pipeline.planner import ScanPlanError, build_execution_plan
from tessera.pipeline.runner import LOCAL_FOLDER_COMMIT
from tessera.pipeline.sarif import build_sarif
from tessera.review.prompt import build_scan_fix_prompt
from tessera.routes.preferences import require_settings_token
from tessera.routes.shapes import finding_columns, finding_timestamps, iso
from tessera.store.kinds import ScanStatus
from tessera.store.schema import (
    Finding,
    FindingInsight,
    FindingOccurrence,
    Repository,
    RuntimeEnvironment,
    ScanJob,
    ScanRun,
)
from tessera.store.session import get_db
from tessera.triage.cvss import for_finding
from tessera.triage.grouping import build_issues, issue_dict, summarize
from tessera.triage.ranking import priority_for
from tessera.triage.records import get_insight

router = APIRouter(
    prefix="/api/scans",
    tags=["scans"],
    dependencies=[Depends(require_settings_token)],
)

_LOGS_NOTE = "Raw scanner logs are not exposed; job status and safe errors are shown."


class ScanCreate(BaseModel):
    repository_id: int
    scan_profile: str = Field(default="full", max_length=64)
    commit_sha: str | None = Field(default=None, max_length=64)


class ScanDeny(BaseModel):
    reason: str | None = Field(default=None, max_length=500)


# -- lookups ------------------------------------------------------------------


def _scan_or_404(db: Session, scan_id: int) -> ScanRun:
    found = db.get(ScanRun, scan_id)
    if found is None:
        raise HTTPException(status_code=404, detail="Scan run not found")
    return found


def _held_scan_or_409(db: Session, scan_id: int, verb: str) -> ScanRun:
    """Load a scan that is waiting for a human decision."""
    held = _scan_or_404(db, scan_id)
    if held.status != ScanStatus.AWAITING_APPROVAL.value:
        raise HTTPException(
            status_code=409,
            detail=f"Only scans awaiting approval can be {verb}",
        )
    return held


def _findings_seen_in(scan_id: int):
    """Query for the findings that occurred in a scan (new or seen again)."""
    return (
        select(Finding)
        .join(FindingOccurrence, FindingOccurrence.finding_id == Finding.id)
        .where(FindingOccurrence.scan_run_id == scan_id)
    )


def scan_issue_rows(db: Session, scan_id: int) -> list[tuple[Finding, FindingInsight | None]]:
    """Each finding of a scan paired with its insight, oldest finding first."""
    seen = db.scalars(_findings_seen_in(scan_id).order_by(Finding.id)).all()
    return [(item, get_insight(db, item.id)) for item in seen]


def _commit_for_manual_scan(db: Session, repository: Repository) -> str:
    """Pick the commit to check when the caller did not name one."""
    if repository.local_path:
        return LOCAL_FOLDER_COMMIT if settings.local_mode else "demo-local"
    previous = db.scalar(
        select(ScanRun.commit_sha)
        .where(ScanRun.repository_id == repository.id)
        .order_by(ScanRun.id.desc())
        .limit(1)
    )
    if previous is None:
        raise HTTPException(
            status_code=400,
            detail="commit_sha is required for a repository without a prior scan",
        )
    return previous


# -- response shapes ----------------------------------------------------------


def _job_view(job: ScanJob) -> dict:
    return {
        "id": job.id,
        "job_type": job.job_type,
        "tool": job.tool,
        "status": job.status,
        "started_at": iso(job.started_at),
        "finished_at": iso(job.finished_at),
        "error_message": job.error_message,
    }


def _runtime_view(db: Session, scan: ScanRun) -> dict | None:
    """State of the app instance the scan probed, if there was one."""
    environment = db.scalar(
        select(RuntimeEnvironment).where(RuntimeEnvironment.scan_run_id == scan.id)
    )
    if environment is not None:
        return {
            "status": environment.status,
            "app_url": environment.app_url,
            "destroyed_at": iso(environment.destroyed_at),
        }
    if scan.runtime_url:
        # The scan remembers a URL but its environment row is gone.
        return {"status": "unknown", "app_url": scan.runtime_url, "destroyed_at": None}
    return None


def _scan_view(db: Session, scan: ScanRun, *, with_jobs: bool = False) -> dict:
    project = scan.repository
    view = {
        "id": scan.id,
        "repository": {
            "id": project.id,
            "full_name": project.full_name,
            "owner": project.owner,
            "name": project.name,
        },
        "commit_sha": scan.commit_sha,
        "branch": scan.branch,
        "base_branch": scan.base_branch,
        "source_repository": scan.source_repository,
        "trigger_type": scan.trigger_type,
        "pull_request_number": scan.pull_request_number,
        "scan_profile": scan.scan_profile,
        "status": scan.status,
        "finding_count": scan.finding_count,
        "metrics": scan.metrics_json or {},
        "error_message": scan.error_message,
        "created_at": iso(scan.created_at),
        "started_at": iso(scan.started_at),
        "finished_at": iso(scan.finished_at),
        "runtime": _runtime_view(db, scan),
    }
    if with_jobs:
        view["jobs"] = [_job_view(job) for job in sorted(scan.jobs, key=lambda job: job.id)]
    return view


def _finding_view(
    finding: Finding,
    times_seen: int = 1,
    insight: FindingInsight | None = None,
) -> dict:
    score, vector = for_finding(finding, insight)
    retest = (insight.verification_json if insight else None) or {}
    return {
        "priority": priority_for(finding, insight),
        "proven": bool(insight and insight.proof_json),
        "has_attack_path": bool(insight and insight.attack_path_json),
        "fix_verified": retest.get("status") == "fixed_verified",
        "cvss_score": score,
        "cvss_vector": vector,
        "cvss": (
            None
            if score is None
            else {"version": "3.1", "score": score, "vector": vector}
        ),
        "id": finding.id,
        **finding_columns(finding),
        "occurrence_count": times_seen,
        **finding_timestamps(finding),
    }


def _decision(outcome: str, **details: str | None) -> dict:
    """Audit entry stored in the scan's metrics when someone rules on it."""
    return {
        "decision": outcome,
        **details,
        "at": datetime.now(timezone.utc).isoformat(),
    }


# -- collection ---------------------------------------------------------------


@router.get("")
def list_scans(
    repository_id: int | None = None,
    limit: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
) -> list[dict]:
    query = select(ScanRun).options(joinedload(ScanRun.repository))
    if repository_id is not None:
        query = query.where(ScanRun.repository_id == repository_id)
    allowlist = settings.tracked_repositories
    if allowlist:
        query = query.where(ScanRun.repository.has(Repository.full_name.in_(allowlist)))
    newest_first = query.order_by(ScanRun.id.desc()).limit(limit)
    return [_scan_view(db, scan) for scan in db.scalars(newest_first).all()]


@router.post("")
def create_scan(payload: ScanCreate, db: Session = Depends(get_db)) -> dict:
    try:
        build_execution_plan(payload.scan_profile)
    except ScanPlanError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    repository = db.get(Repository, payload.repository_id)
    if repository is None:
        raise HTTPException(status_code=404, detail="Repository not found")
    if not is_repository_tracked(repository.full_name):
        raise HTTPException(status_code=403, detail="Repository is not tracked")

    scan = ScanRun(
        repository_id=repository.id,
        commit_sha=payload.commit_sha or _commit_for_manual_scan(db, repository),
        trigger_type="manual",
        scan_profile=payload.scan_profile,
        status=ScanStatus.QUEUED.value,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    queued = enqueue_prepare(scan.id)
    if settings.local_mode and not queued:
        # No queue to pick the job up, so run it in this process.
        start_local_scan(scan.id)
    return {**_scan_view(db, scan), "queued": queued}


# -- one scan -----------------------------------------------------------------


@router.post("/{scan_id}/approve")
def approve_scan(scan_id: int, db: Session = Depends(get_db)) -> dict:
    scan = _held_scan_or_409(db, scan_id, "approved")
    scan.status = ScanStatus.QUEUED.value
    scan.metrics_json = {**(scan.metrics_json or {}), "approval": _decision("approved")}
    db.commit()
    queued = enqueue_prepare(scan.id)
    return {**_scan_view(db, scan, with_jobs=True), "queued": queued}


@router.post("/{scan_id}/deny")
def deny_scan(
    scan_id: int,
    payload: ScanDeny | None = None,
    db: Session = Depends(get_db),
) -> dict:
    scan = _held_scan_or_409(db, scan_id, "denied")
    stated_reason = ((payload.reason if payload else None) or "").strip()
    scan.status = ScanStatus.DENIED.value
    scan.finished_at = datetime.now(timezone.utc)
    scan.metrics_json = {
        **(scan.metrics_json or {}),
        "approval": _decision("denied", reason=stated_reason or None),
    }
    db.commit()
    return _scan_view(db, scan, with_jobs=True)


@router.get("/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db)) -> dict:
    return _scan_view(db, _scan_or_404(db, scan_id), with_jobs=True)


@router.get("/{scan_id}/findings")
def list_scan_findings(
    scan_id: int,
    severity: str | None = None,
    status: str | None = None,
    tool: str | None = None,
    db: Session = Depends(get_db),
) -> list[dict]:
    _scan_or_404(db, scan_id)
    query = _findings_seen_in(scan_id)
    for column, wanted in (
        (Finding.severity, severity),
        (Finding.status, status),
        (Finding.tool, tool),
    ):
        if wanted:
            query = query.where(column == wanted)

    views = []
    for finding in db.scalars(query.order_by(Finding.severity, Finding.id)).all():
        times_seen = db.scalar(
            select(func.count(FindingOccurrence.id)).where(
                FindingOccurrence.finding_id == finding.id
            )
        )
        views.append(_finding_view(finding, times_seen, get_insight(db, finding.id)))
    # Most urgent first; the sort is stable, so ties keep the query order.
    return sorted(views, key=lambda view: view["priority"]["score"], reverse=True)


def _fixes_confirmed_by(db: Session, scan: ScanRun) -> list[dict]:
    """Findings of this repository whose fix was re-tested by the given scan."""
    confirmed = []
    retested = db.scalars(
        select(FindingInsight).where(FindingInsight.verification_json.is_not(None))
    ).all()
    for insight in retested:
        retest = insight.verification_json or {}
        if retest.get("scan_run_id") != scan.id:
            continue
        finding = db.get(Finding, insight.finding_id)
        if finding is None or finding.repository_id != scan.repository_id:
            continue
        confirmed.append(
            {
                "finding_id": finding.id,
                "title": finding.title,
                "replayed": retest.get("replayed"),
                "verified_at": retest.get("verified_at"),
            }
        )
    return confirmed


@router.get("/{scan_id}/issues")
def list_scan_issues(scan_id: int, db: Session = Depends(get_db)) -> dict:
    scan = _scan_or_404(db, scan_id)
    grouped = [issue_dict(issue) for issue in build_issues(scan_issue_rows(db, scan_id))]
    grouped.sort(
        key=lambda entry: (entry["priority"]["score"], entry["proven"]),
        reverse=True,
    )
    fixed = _fixes_confirmed_by(db, scan)
    return {
        "summary": {**summarize(grouped), "fixed": len(fixed)},
        "issues": grouped,
        "fixed": fixed,
    }


def _prompt_urgency(issue) -> tuple[int, bool]:
    """Sort key: highest member priority, then whether the issue is proven."""
    top_score = max((member.priority["score"] for member in issue.members), default=0)
    lead_insight = issue.primary.insight
    return top_score, bool(lead_insight and lead_insight.proof_json)


@router.get("/{scan_id}/fix-prompt")
def get_scan_fix_prompt(scan_id: int, db: Session = Depends(get_db)) -> dict:
    scan = _scan_or_404(db, scan_id)
    repository = db.get(Repository, scan.repository_id)
    if repository is None:
        raise HTTPException(status_code=404, detail="Scan repository not found")
    issues = sorted(
        build_issues(scan_issue_rows(db, scan_id)), key=_prompt_urgency, reverse=True
    )
    text, included, total, truncated = build_scan_fix_prompt(scan, repository, issues)
    return {
        "prompt": text,
        "issue_count": total,
        "included_issue_count": included,
        "truncated": truncated,
    }


@router.get("/{scan_id}/sarif")
def get_scan_sarif(scan_id: int, db: Session = Depends(get_db)) -> dict:
    """Export the findings attached to this scan as SARIF 2.1.0."""
    scan = db.get(ScanRun, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    own_findings = db.scalars(
        select(Finding).where(Finding.scan_run_id == scan_id).order_by(Finding.id)
    ).all()
    return build_sarif(own_findings, commit_sha=getattr(scan, "commit_sha", None))


@router.get("/{scan_id}/logs")
def get_scan_logs(scan_id: int, db: Session = Depends(get_db)) -> dict:
    _scan_or_404(db, scan_id)
    jobs = db.scalars(
        select(ScanJob).where(ScanJob.scan_run_id == scan_id).order_by(ScanJob.id)
    ).all()
    return {
        "scan_id": scan_id,
        "note": _LOGS_NOTE,
        "jobs": [
            {
                "tool": job.tool,
                "status": job.status,
                "error_message": job.error_message,
                "started_at": iso(job.started_at),
                "finished_at": iso(job.finished_at),
            }
            for job in jobs
        ],
    }
