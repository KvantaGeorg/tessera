"""Fix advice for findings: built-in playbook text plus the optional AI review.

The playbook guarantees every finding has remediation text even when no model
is configured. The AI review, when available, replaces that text with advice
written for the specific finding and may close findings it judges to be false
positives.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from tessera.env import settings
from tessera.review.analyst import AnalysisAgentError, AnalysisResult, analyze_scan
from tessera.review.endpoint import resolve_agent_endpoint
from tessera.review.gateway import GatewayError, run_agent_analysis
from tessera.store.kinds import FindingStatus
from tessera.store.schema import Finding, FindingInsight, FindingOccurrence, ScanRun
from tessera.triage.records import get_insight

logger = logging.getLogger("tessera.remediation")

_NO_AGENT_CONFIGURED = "AGENT_GATEWAY_API_KEY and AGENT_API_KEY are not configured"
_ERROR_TEXT_LIMIT = 1000


@dataclass(frozen=True)
class _Play:
    """One playbook entry: it applies when a marker appears in the finding text
    or the finding came from one of the listed tools."""

    markers: tuple[str, ...]
    advice: str
    tools: tuple[str, ...] = ()

    def covers(self, finding: Finding, haystack: str) -> bool:
        return finding.tool in self.tools or any(marker in haystack for marker in self.markers)


# Checked top to bottom; the first entry that covers a finding wins.
_PLAYBOOK = (
    _Play(
        markers=("cwe-89", "sql"),
        advice=(
            "Use parameterized queries or an ORM binding for every database statement. "
            "Never concatenate request data into SQL, and add a regression test for the "
            "affected route."
        ),
    ),
    _Play(
        markers=("cwe-79", "xss", "cross-site scripting"),
        advice=(
            "Render untrusted input through an auto-escaping template and keep HTML "
            "sanitization server-side. Add a regression test with a script payload for "
            "the affected field."
        ),
    ),
    _Play(
        markers=("cwe-918", "ssrf", "server-side request"),
        advice=(
            "Validate outbound URLs against an explicit host allowlist, reject private "
            "and link-local addresses after DNS resolution, and disable redirects to "
            "untrusted hosts."
        ),
    ),
    _Play(
        markers=("cwe-78", "command injection", "shell"),
        advice=(
            "Pass arguments to subprocess APIs as a list with shell disabled. Validate "
            "the value against a strict allowlist and never build a shell command from "
            "request data."
        ),
    ),
    _Play(
        markers=("cwe-22", "path traversal", "directory traversal"),
        advice=(
            "Resolve the requested path against an allowed base directory, reject absolute "
            "paths and parent traversal, and verify the resolved path remains inside that "
            "directory."
        ),
    ),
    _Play(
        tools=("gitleaks",),
        markers=("secret", "credential"),
        advice=(
            "Revoke the exposed credential, rotate it in the issuing system, and load the "
            "replacement from a secret manager or environment variable. Remove the value "
            "from the repository and its history."
        ),
    ),
    _Play(
        tools=("trivy",),
        markers=("cve-", "dependency"),
        advice=(
            "Upgrade the affected package to a fixed release, regenerate the lockfile, and "
            "re-run the dependency scan. If no fixed release exists, apply the vendor "
            "mitigation or remove the dependency."
        ),
    ),
)
_GENERIC_ADVICE = (
    "Review the affected code path, apply the scanner guidance, and add a focused "
    "regression test that exercises the untrusted input."
)


def deterministic_remediation(finding: Finding) -> str:
    """Pick playbook advice for a finding from its tool, CWE and wording."""
    scanner_advice = finding.remediation or ""
    if finding.tool == "trivy" and "upgrade" in scanner_advice.lower():
        # Trivy already names the fixed version; nothing generic beats that.
        return scanner_advice

    described_by = (
        finding.title,
        finding.rule_id,
        finding.cwe,
        finding.owasp_category,
        finding.description,
    )
    haystack = " ".join(value or "" for value in described_by).lower()
    for play in _PLAYBOOK:
        if play.covers(finding, haystack):
            return play.advice
    return _GENERIC_ADVICE


def apply_deterministic_remediation(db: Session, scan_run_id: int) -> int:
    """Give playbook advice to the scan's findings that have none; return how many."""
    lacking = [
        finding
        for finding in _scan_findings(db, scan_run_id)
        if not (finding.remediation or "").strip()
    ]
    for finding in lacking:
        finding.remediation = deterministic_remediation(finding)
    if lacking:
        db.commit()
    return len(lacking)


def apply_analysis_result(db: Session, scan_run_id: int, result: AnalysisResult) -> int:
    """Copy the model's verdicts onto the scan's findings, matched by fingerprint.

    Verdicts for fingerprints that are not part of this scan are ignored.
    Returns the number of findings updated.
    """
    known = {finding.fingerprint: finding for finding in _scan_findings(db, scan_run_id)}
    updated = 0
    for verdict in result.findings:
        target = known.get(verdict.fingerprint)
        if target is None:
            continue
        updated += 1
        target.confidence = verdict.confidence
        target.remediation = verdict.remediation
        if verdict.walkthrough is not None:
            _insight_for(db, target).remediation_json = verdict.walkthrough
        dismissed = verdict.triage == "false_positive"
        if dismissed and target.status == FindingStatus.OPEN.value:
            target.status = FindingStatus.FALSE_POSITIVE.value
    if updated:
        db.commit()
    return updated


def analysis_payload(result: AnalysisResult, applied: int) -> dict[str, Any]:
    """The JSON summary of a finished review, as stored in the scan metrics."""
    per_finding = [
        {
            "fingerprint": verdict.fingerprint,
            "triage": verdict.triage,
            "remediation": verdict.remediation,
            "walkthrough": verdict.walkthrough,
            "confidence": verdict.confidence,
        }
        for verdict in result.findings
    ]
    return {
        "status": "complete",
        "provider": result.provider,
        "model": result.model,
        "summary": result.summary,
        "applied": applied,
        "findings": per_finding,
    }


def run_analysis(db: Session, scan_run_id: int) -> dict[str, Any]:
    """Review a scan's findings with the AI agent and store the outcome.

    The agent gateway is tried first when it has a key. If it fails and a direct
    model endpoint is configured, that endpoint is used instead.
    """
    scan = db.get(ScanRun, scan_run_id)
    if scan is None:
        raise AnalysisAgentError(f"scan run {scan_run_id} does not exist")
    if not _scan_findings(db, scan_run_id):
        raise AnalysisAgentError(f"scan run {scan_run_id} has no findings to analyze")
    if not _agent_available(db):
        raise AnalysisAgentError(_NO_AGENT_CONFIGURED)

    summary = _review_through_gateway(db, scan) if settings.gateway_api_key else None
    if summary is None:
        direct = analyze_scan(db, scan_run_id)
        summary = analysis_payload(direct, apply_analysis_result(db, scan_run_id, direct))
    _save_outcome(db, scan, dict(scan.metrics_json or {}), summary)
    return summary


def run_post_scan_analysis(db: Session, scan_run_id: int) -> dict[str, Any]:
    """Automatic review at the end of a scan. Failures are recorded, never raised."""
    scan = db.get(ScanRun, scan_run_id)
    if scan is None:
        return {"status": "skipped", "reason": "scan not found"}
    metrics = dict(scan.metrics_json or {})

    if not _scan_findings(db, scan_run_id):
        skip_reason = "no findings"
    elif not settings.auto_analysis_enabled:
        skip_reason = "automatic analysis disabled"
    elif not _agent_available(db):
        skip_reason = _NO_AGENT_CONFIGURED
    else:
        skip_reason = None
    if skip_reason is not None:
        return _save_outcome(db, scan, metrics, {"status": "skipped", "reason": skip_reason})

    try:
        return run_analysis(db, scan_run_id)
    except (AnalysisAgentError, GatewayError) as exc:
        logger.warning("post-scan analysis failed for scan %s: %s", scan_run_id, exc)
        failure = str(exc)[:_ERROR_TEXT_LIMIT]
    except Exception as exc:  # noqa: BLE001
        logger.exception("unexpected analysis failure for scan %s", scan_run_id)
        failure = f"{type(exc).__name__}: {str(exc)[:_ERROR_TEXT_LIMIT]}"
    return _save_outcome(db, scan, metrics, {"status": "error", "error": failure})


def _review_through_gateway(db: Session, scan: ScanRun) -> dict[str, Any] | None:
    """Run the gateway review and return its summary.

    Returns None when the gateway failed but a direct endpoint can take over;
    without such an endpoint the gateway error is re-raised.
    """
    try:
        outcome = run_agent_analysis(db, scan)
        applied = apply_analysis_result(db, scan.id, outcome.result)
    except GatewayError as exc:
        if resolve_agent_endpoint(db) is None:
            raise
        logger.warning(
            "the gateway analysis failed for scan %s; falling back to the direct agent: %s",
            scan.id,
            exc,
        )
        return None
    summary = analysis_payload(outcome.result, applied)
    summary["gateway_run_id"] = outcome.audit.run_id
    summary["gateway_session_id"] = outcome.audit.session_id
    batches = outcome.audits or (outcome.audit,)
    if len(batches) > 1:
        summary["gateway_run_ids"] = [batch.run_id for batch in batches if batch.run_id]
    return summary


def _agent_available(db: Session) -> bool:
    return bool(settings.gateway_api_key) or resolve_agent_endpoint(db) is not None


def _save_outcome(
    db: Session, scan: ScanRun, metrics: dict[str, Any], outcome: dict[str, Any]
) -> dict[str, Any]:
    """Store ``outcome`` under the "analysis" key of the scan metrics and return it."""
    metrics["analysis"] = outcome
    scan.metrics_json = metrics
    db.commit()
    return outcome


def _insight_for(db: Session, finding: Finding) -> FindingInsight:
    existing = get_insight(db, finding.id)
    if existing is not None:
        return existing
    created = FindingInsight(finding_id=finding.id)
    db.add(created)
    return created


def _scan_findings(db: Session, scan_run_id: int) -> list[Finding]:
    """Findings seen in the given scan, oldest first."""
    seen_in_scan = (
        select(Finding)
        .join(FindingOccurrence, FindingOccurrence.finding_id == Finding.id)
        .where(FindingOccurrence.scan_run_id == scan_run_id)
        .order_by(Finding.id)
    )
    return list(db.scalars(seen_in_scan))
