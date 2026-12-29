"""Write scanner findings to the database.

A finding is identified across scans by a fingerprint of where and what it
is. Storing a scan therefore updates the existing row for a known finding,
creates a row for a new one, and records that the finding was seen in this
scan.
"""

from __future__ import annotations

import hashlib

from sqlalchemy import select
from sqlalchemy.orm import Session

from tessera.pipeline.tools import ScannerFinding
from tessera.store.kinds import FindingStatus
from tessera.store.schema import (
    Finding,
    FindingInsight,
    FindingOccurrence,
    ScanRun,
    utcnow,
)
from tessera.triage.cvss import for_scanner_finding

# Columns copied one-to-one from a scanner finding onto its database row.
_COPIED_COLUMNS = (
    "tool",
    "rule_id",
    "title",
    "description",
    "severity",
    "confidence",
    "owasp_category",
    "cwe",
    "file_path",
    "line_start",
    "line_end",
    "evidence",
    "remediation",
)
_EVIDENCE_KINDS = ("code_snippet", "attack_path", "proof", "reachability")


def store_findings(
    db: Session,
    scan_run: ScanRun,
    scanner_findings: list[ScannerFinding],
) -> int:
    """Save one scan's findings and return how many distinct ones there were."""
    by_fingerprint: dict[str, ScannerFinding] = {}
    for reported in scanner_findings:
        # Only the first report of a fingerprint within a scan counts.
        by_fingerprint.setdefault(make_fingerprint(reported), reported)

    for fingerprint, reported in by_fingerprint.items():
        row = _upsert(db, scan_run, fingerprint, reported)
        store_insight(db, row, reported)
        _mark_seen(db, row, scan_run)
    db.commit()
    return len(by_fingerprint)


def make_fingerprint(finding: ScannerFinding) -> str:
    identity = (
        finding.tool,
        finding.rule_id,
        finding.file_path or "",
        str(finding.line_start or ""),
        finding.cwe or "",
        finding.owasp_category or "",
    )
    return hashlib.sha256("|".join(identity).encode("utf-8")).hexdigest()


def apply_fields(row: Finding, finding: ScannerFinding) -> None:
    for column in _COPIED_COLUMNS:
        setattr(row, column, getattr(finding, column))
    row.cvss_score, row.cvss_vector = for_scanner_finding(finding)
    row.references_json = finding.references


def get_insight(db: Session, finding_id: int) -> FindingInsight | None:
    query = select(FindingInsight).where(FindingInsight.finding_id == finding_id)
    return db.scalar(query)


def store_insight(db: Session, row: Finding, finding: ScannerFinding) -> None:
    """Save the evidence that came with a finding.

    Nothing is written when the finding carries no evidence at all. Otherwise
    each kind that is present replaces the stored one and absent kinds are left
    as they were.
    """
    supplied = {kind: getattr(finding, kind) for kind in _EVIDENCE_KINDS}
    if not any(supplied.values()):
        return
    insight = get_insight(db, row.id)
    if insight is None:
        insight = FindingInsight(finding_id=row.id)
        db.add(insight)
    for kind, payload in supplied.items():
        if payload is not None:
            setattr(insight, f"{kind}_json", payload)
    if supplied["proof"] is not None:
        # The attack worked again, so an earlier "fix verified" no longer holds.
        insight.verification_json = None


def _upsert(db: Session, scan_run: ScanRun, fingerprint: str, reported: ScannerFinding) -> Finding:
    """Return the repository's row for this fingerprint, refreshed from the report."""
    same_fingerprint = (
        Finding.repository_id == scan_run.repository_id,
        Finding.fingerprint == fingerprint,
    )
    row = db.scalar(select(Finding).where(*same_fingerprint).order_by(Finding.id.asc()).limit(1))
    if row is not None:
        extras = db.scalars(select(Finding).where(*same_fingerprint, Finding.id != row.id)).all()
        _absorb(db, row, extras)
        apply_fields(row, reported)
        row.scan_run_id = scan_run.id
        row.last_seen_commit = scan_run.commit_sha
        return row

    row = Finding(
        scan_run_id=scan_run.id,
        repository_id=scan_run.repository_id,
        status=FindingStatus.OPEN.value,
        fingerprint=fingerprint,
        first_seen_commit=scan_run.commit_sha,
        last_seen_commit=scan_run.commit_sha,
    )
    apply_fields(row, reported)
    db.add(row)
    db.flush()
    return row


def _occurrence(db: Session, finding_id: int, scan_run_id: int) -> FindingOccurrence | None:
    return db.scalar(
        select(FindingOccurrence).where(
            FindingOccurrence.finding_id == finding_id,
            FindingOccurrence.scan_run_id == scan_run_id,
        )
    )


def _absorb(db: Session, keeper: Finding, extras: list[Finding]) -> None:
    """Fold rows that duplicate ``keeper`` into it, then delete them.

    The keeper inherits each duplicate's scan history, except for scans it was
    already seen in.
    """
    for extra in extras:
        history = db.scalars(
            select(FindingOccurrence).where(FindingOccurrence.finding_id == extra.id)
        ).all()
        for seen in history:
            if _occurrence(db, keeper.id, seen.scan_run_id) is None:
                seen.finding_id = keeper.id
            else:
                db.delete(seen)
        db.delete(extra)
    db.flush()


def _mark_seen(db: Session, row: Finding, scan_run: ScanRun) -> None:
    if _occurrence(db, row.id, scan_run.id) is not None:
        return
    db.add(
        FindingOccurrence(
            finding_id=row.id,
            scan_run_id=scan_run.id,
            commit_sha=scan_run.commit_sha,
            seen_at=utcnow(),
        )
    )
