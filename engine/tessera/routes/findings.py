"""Endpoints under /api/findings: browse findings, open one, triage it."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from tessera.review.prompt import build_fix_prompt
from tessera.routes.preferences import require_settings_token
from tessera.routes.shapes import finding_columns, finding_timestamps, iso
from tessera.store.kinds import FindingStatus
from tessera.store.schema import (
    Finding,
    FindingInsight,
    FindingOccurrence,
    Repository,
    ScanRun,
)
from tessera.store.session import get_db
from tessera.triage.cvss import for_finding
from tessera.triage.grouping import build_issues, issue_dict
from tessera.triage.ranking import insight_dict, priority_for
from tessera.triage.records import get_insight

router = APIRouter(
    prefix="/api/findings",
    tags=["findings"],
    dependencies=[Depends(require_settings_token)],
)


class FindingStatusUpdate(BaseModel):
    status: FindingStatus


def _finding_or_404(db: Session, finding_id: int) -> Finding:
    found = db.get(Finding, finding_id)
    if found is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return found


def _overview(
    finding: Finding,
    repository: Repository,
    insight: FindingInsight | None = None,
) -> dict:
    """The fields every finding response carries."""
    score, vector = for_finding(finding, insight)
    return {
        "priority": priority_for(finding, insight),
        "insight": insight_dict(insight),
        "cvss_score": score,
        "cvss_vector": vector,
        "id": finding.id,
        "repository": {"id": repository.id, "full_name": repository.full_name},
        **finding_columns(finding),
        **finding_timestamps(finding),
    }


def _same_issue(db: Session, finding: Finding) -> list[dict]:
    """Sibling findings that the scan grouped into one issue with this one."""
    from tessera.routes.checks import scan_issue_rows

    for issue in build_issues(scan_issue_rows(db, finding.scan_run_id)):
        if any(member.finding.id == finding.id for member in issue.members):
            siblings = issue_dict(issue)["members"]
            return [entry for entry in siblings if entry["id"] != finding.id]
    return []


def _sightings(db: Session, finding: Finding) -> list[dict]:
    """Every scan that saw the finding, most recent first."""
    history = db.scalars(
        select(FindingOccurrence)
        .where(FindingOccurrence.finding_id == finding.id)
        .order_by(FindingOccurrence.seen_at.desc())
    ).all()
    sightings = []
    for sighting in history:
        scan = db.get(ScanRun, sighting.scan_run_id)
        sightings.append(
            {
                "scan_run_id": sighting.scan_run_id,
                "commit_sha": sighting.commit_sha,
                "seen_at": iso(sighting.seen_at),
                "scan_status": scan.status if scan else None,
            }
        )
    return sightings


def _full_view(db: Session, finding: Finding) -> dict:
    """Overview plus fix prompt, sibling findings and sighting history."""
    repository = db.get(Repository, finding.repository_id)
    if repository is None:
        raise HTTPException(status_code=404, detail="Finding repository not found")
    insight = get_insight(db, finding.id)
    return {
        **_overview(finding, repository, insight),
        "fix_prompt": build_fix_prompt(finding, repository, insight),
        "related": _same_issue(db, finding),
        "occurrences": _sightings(db, finding),
    }


@router.get("")
def list_findings(
    repository_id: int | None = None,
    scan_id: int | None = None,
    severity: str | None = None,
    status: str | None = None,
    tool: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
) -> list[dict]:
    query = select(Finding)
    if repository_id is not None:
        query = query.where(Finding.repository_id == repository_id)
    if scan_id is not None:
        seen_there = FindingOccurrence.finding_id == Finding.id
        query = (
            query.join(FindingOccurrence, seen_there)
            .where(FindingOccurrence.scan_run_id == scan_id)
            .distinct()
        )
    exact_matches = {
        Finding.severity: severity,
        Finding.status: status,
        Finding.tool: tool,
    }
    for column, wanted in exact_matches.items():
        if wanted:
            query = query.where(column == wanted)

    listing = []
    for finding in db.scalars(query.order_by(Finding.id.desc()).limit(limit)).all():
        repository = db.get(Repository, finding.repository_id)
        if repository is None:
            # Orphaned rows are left out rather than failing the whole list.
            continue
        listing.append(_overview(finding, repository, get_insight(db, finding.id)))
    return listing


@router.get("/{finding_id}")
def get_finding(finding_id: int, db: Session = Depends(get_db)) -> dict:
    return _full_view(db, _finding_or_404(db, finding_id))


@router.post("/{finding_id}/status")
def update_finding_status(
    finding_id: int,
    payload: FindingStatusUpdate,
    db: Session = Depends(get_db),
) -> dict:
    finding = _finding_or_404(db, finding_id)
    finding.status = payload.status.value
    db.commit()
    db.refresh(finding)
    return _full_view(db, finding)
