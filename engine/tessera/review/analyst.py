"""Direct model review of a scan's findings, with strict checking of the reply.

One chat-completions request carries every finding of the scan. The model must
answer with a JSON object in a fixed shape; anything outside that shape is
rejected rather than stored. The same parser and validator are reused by the
gateway review.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, replace
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from tessera.review.context import code_context
from tessera.review.endpoint import resolve_agent_endpoint
from tessera.store.schema import Finding, FindingInsight, FindingOccurrence, ScanRun

TRIAGE_VALUES = {"confirmed", "false_positive", "needs_review"}
CONFIDENCE_VALUES = {"high", "medium", "low"}

# Size limits, in characters, for text taken from a model reply.
_SUMMARY_LIMIT = 4000
_REMEDIATION_LIMIT = 8000
_WHAT_IS_WRONG_LIMIT = 4000
_STEP_LIMIT = 1200
_STEP_COUNT_LIMIT = 12
_SNIPPET_LIMIT = 12000
_CODE_LIMIT = 16000
_VERIFICATION_LIMIT = 3000
# How much of a finding's free text is sent to the model.
_PROMPT_FIELD_LIMIT = 1200
_PLAIN_TEXT_FORMATS = ("", "none", "off", "text")

_SYSTEM_PROMPT = (
    "You are a bounded security finding analyst. Review only the supplied findings. "
    "Return one JSON object with a short summary and a findings array. Each finding "
    "object must contain the exact fingerprint, a triage value of confirmed, "
    "false_positive, or needs_review, a specific remediation, and a confidence value "
    "of high, medium, or low. Also include a walkthrough object for every finding: "
    "what_is_wrong, a short why_it_matters, steps (an array of concrete actions), "
    "vulnerable_code (file, line_start, line_end, snippet) when code is supplied, "
    "fixed_code (a complete, drop-in replacement that includes any helper it "
    "references or an inline equivalent), an optional diff in unified diff form, and "
    "verification (how to prove the fix). Base the code excerpt and fix only on "
    "code_context and the supplied evidence; never invent a file, line, or snippet. "
    "If there is no code context, describe configuration or runtime steps and set "
    "vulnerable_code to null. Do not return markdown. Use exactly the keys in this "
    "contract and no others. For false positives, needs_review, and low-value "
    "hardening findings such as missing headers or version disclosure, set "
    "walkthrough to null and keep remediation to one sentence."
)


class AnalysisAgentError(RuntimeError):
    """The review could not be run: nothing to review, no model, or a failed call."""


class AnalysisValidationError(AnalysisAgentError):
    """The model answered, but not in the required shape."""


@dataclass(frozen=True)
class AnalysisFinding:
    """The model's verdict on one finding."""

    fingerprint: str
    triage: str
    remediation: str
    confidence: str
    walkthrough: dict[str, Any] | None = None


@dataclass(frozen=True)
class AnalysisResult:
    summary: str
    findings: list[AnalysisFinding]
    provider: str
    model: str


# --- running the review -----------------------------------------------------


def analyze_scan(db: Session, scan_run_id: int) -> AnalysisResult:
    """Send the scan's findings to the configured model and return its checked verdicts."""
    if db.get(ScanRun, scan_run_id) is None:
        raise AnalysisAgentError(f"scan run {scan_run_id} does not exist")
    findings = findings_of_scan(db, scan_run_id)
    if not findings:
        raise AnalysisAgentError(f"scan run {scan_run_id} has no findings to analyze")
    snippets = insights_by_finding(db, findings)
    endpoint = resolve_agent_endpoint(db)
    if endpoint is None:
        raise AnalysisAgentError("AGENT_API_KEY is not configured")

    request_body: dict[str, Any] = {
        "model": endpoint.model,
        "messages": _messages(findings, snippets),
        "temperature": 0.1,
    }
    if endpoint.response_format.lower() not in _PLAIN_TEXT_FORMATS:
        request_body["response_format"] = {"type": endpoint.response_format}
    reply = httpx.post(
        f"{endpoint.base_url}/chat/completions",
        json=request_body,
        headers={
            "Authorization": f"Bearer {endpoint.api_key}",
            "Content-Type": "application/json",
        },
        timeout=endpoint.timeout,
    )
    if reply.status_code >= 400:
        raise AnalysisAgentError(f"agent request failed with HTTP {reply.status_code}")
    try:
        answer = reply.json()["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        raise AnalysisValidationError("agent response is missing message content") from exc

    try:
        decoded = parse_json_object(answer)
    except ValueError as exc:  # includes json.JSONDecodeError
        raise AnalysisValidationError("agent response is not valid JSON") from exc
    checked = validate_analysis(decoded, findings)
    return replace(checked, provider=endpoint.provider, model=endpoint.model)


def findings_of_scan(db: Session, scan_run_id: int) -> list[Finding]:
    """Findings seen in the scan, ordered by severity name and then by id."""
    in_scan = (
        select(Finding)
        .join(FindingOccurrence, FindingOccurrence.finding_id == Finding.id)
        .where(FindingOccurrence.scan_run_id == scan_run_id)
        .order_by(Finding.severity, Finding.id)
    )
    return list(db.scalars(in_scan))


def insights_by_finding(db: Session, findings: list[Finding]) -> dict[int, FindingInsight]:
    """Insight rows (which hold the code snippets) keyed by finding id."""
    finding_ids = [finding.id for finding in findings]
    if not finding_ids:
        return {}
    wanted = select(FindingInsight).where(FindingInsight.finding_id.in_(finding_ids))
    return {insight.finding_id: insight for insight in db.scalars(wanted)}


def describe_finding(finding: Finding, insight: FindingInsight | None) -> dict[str, Any]:
    """What the model is told about one finding; long free text is cut short."""
    return {
        "fingerprint": finding.fingerprint,
        "tool": finding.tool,
        "rule_id": finding.rule_id,
        "title": finding.title,
        "severity": finding.severity,
        "confidence": finding.confidence,
        "file_path": finding.file_path,
        "line_start": finding.line_start,
        "evidence": (finding.evidence or "")[:_PROMPT_FIELD_LIMIT],
        "remediation": (finding.remediation or "")[:_PROMPT_FIELD_LIMIT],
        "code_context": code_context(insight),
    }


def _messages(
    findings: list[Finding], insights: dict[int, FindingInsight]
) -> list[dict[str, str]]:
    """The chat messages: fixed instructions, then the findings as one JSON document."""
    briefs = [describe_finding(finding, insights.get(finding.id)) for finding in findings]
    return [
        {"role": "system", "content": _SYSTEM_PROMPT},
        {"role": "user", "content": json.dumps({"findings": briefs}, ensure_ascii=True)},
    ]


# --- reading JSON out of a model reply --------------------------------------


def parse_json_object(text: str) -> dict[str, Any]:
    """Extract the JSON object from a model reply.

    Handles three common defects: a Markdown code fence around the JSON, stray
    text before or after the object, and one missing closing brace. Raises
    ValueError (json.JSONDecodeError is a subclass) when no object can be read.
    """
    body = _without_code_fence(text.strip())
    try:
        decoded = json.loads(body)
    except json.JSONDecodeError:
        opening, closing = body.find("{"), body.rfind("}")
        if opening < 0 or closing <= opening:
            raise
        decoded = _decode_or_repair(body[opening : closing + 1])
    if isinstance(decoded, dict):
        return decoded
    raise ValueError("response must be a JSON object")


def _without_code_fence(text: str) -> str:
    if not text.startswith("```"):
        return text
    inner = text.splitlines()[1:]
    if inner and inner[-1].strip() == "```":
        inner.pop()
    return "\n".join(inner).strip()


def _decode_or_repair(candidate: str) -> Any:
    try:
        return json.loads(candidate)
    except json.JSONDecodeError:
        pass
    # Models sometimes drop one "}" in the middle of nested output. Try putting
    # one back in front of each closing bracket, starting from the end.
    for position in reversed(range(len(candidate))):
        if candidate[position] not in "]}":
            continue
        patched = f"{candidate[:position]}}}{candidate[position:]}"
        try:
            decoded = json.loads(patched)
        except json.JSONDecodeError:
            continue
        if isinstance(decoded, dict):
            return decoded
    raise ValueError("response has no recoverable JSON object")


# --- checking the reply against the contract --------------------------------


def validate_analysis(
    value: dict[str, Any],
    findings: list[Finding],
    *,
    ignore_unknown: bool = False,
) -> AnalysisResult:
    """Check a decoded reply and convert it to an AnalysisResult.

    Every verdict must name a fingerprint from ``findings`` exactly once. With
    ``ignore_unknown`` verdicts for other fingerprints are dropped instead of
    rejected. Provider and model are left empty for the caller to fill in.
    """
    summary = value.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        raise AnalysisValidationError("analysis summary is required")
    if len(summary) > _SUMMARY_LIMIT:
        raise AnalysisValidationError("analysis summary is too long")
    entries = value.get("findings")
    if not isinstance(entries, list):
        raise AnalysisValidationError("analysis findings must be an array")

    expected = {finding.fingerprint for finding in findings}
    verdicts: dict[str, AnalysisFinding] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise AnalysisValidationError("analysis finding must be an object")
        # The walkthrough is checked first so that a malformed one is always reported.
        walkthrough = _checked_walkthrough(entry.get("walkthrough"))
        fingerprint = entry.get("fingerprint")
        if fingerprint not in expected:
            if ignore_unknown:
                continue
            raise AnalysisValidationError(f"unknown finding fingerprint: {fingerprint!r}")
        fingerprint = str(fingerprint)
        if fingerprint in verdicts:
            raise AnalysisValidationError(f"duplicate finding fingerprint: {fingerprint!r}")
        verdicts[fingerprint] = _checked_verdict(fingerprint, entry, walkthrough)

    return AnalysisResult(
        summary=summary.strip(), findings=list(verdicts.values()), provider="", model=""
    )


def _checked_verdict(
    fingerprint: str, entry: dict[str, Any], walkthrough: dict[str, Any] | None
) -> AnalysisFinding:
    triage, confidence = entry.get("triage"), entry.get("confidence")
    if triage not in TRIAGE_VALUES:
        raise AnalysisValidationError(f"invalid triage value: {triage!r}")
    if confidence not in CONFIDENCE_VALUES:
        raise AnalysisValidationError(f"invalid confidence value: {confidence!r}")
    remediation = entry.get("remediation")
    if not isinstance(remediation, str) or not remediation.strip():
        raise AnalysisValidationError("analysis remediation is required")
    if len(remediation) > _REMEDIATION_LIMIT:
        raise AnalysisValidationError("analysis remediation is too long")
    return AnalysisFinding(
        fingerprint=fingerprint,
        triage=str(triage),
        remediation=remediation.strip(),
        confidence=str(confidence),
        walkthrough=walkthrough,
    )


def _checked_walkthrough(raw: Any) -> dict[str, Any] | None:
    """Validate the optional step-by-step fix guide and return it in canonical form."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise AnalysisValidationError("analysis walkthrough must be an object")

    problem = raw.get("what_is_wrong")
    if not isinstance(problem, str) or not problem.strip():
        raise AnalysisValidationError("walkthrough what_is_wrong is required")
    if len(problem) > _WHAT_IS_WRONG_LIMIT:
        raise AnalysisValidationError("walkthrough what_is_wrong is too long")

    # Fields are checked in contract order; the first violation is the one reported.
    impact = _optional_text(raw, "why_it_matters")
    steps = _checked_steps(raw.get("steps") or raw.get("how_to_fix"))
    vulnerable_code = _checked_vulnerable_code(raw.get("vulnerable_code"))
    fixed_code = _optional_text(raw, "fixed_code", _CODE_LIMIT)
    diff = _optional_text(raw, "diff", _CODE_LIMIT)
    verification = _optional_text(raw, "verification", _VERIFICATION_LIMIT)
    return {
        "what_is_wrong": problem.strip(),
        "why_it_matters": impact,
        "steps": steps,
        "vulnerable_code": vulnerable_code,
        "fixed_code": fixed_code,
        "diff": diff,
        "verification": verification,
    }


def _optional_text(source: dict[str, Any], key: str, limit: int | None = None) -> str | None:
    """A trimmed optional string field; blank and missing both become None."""
    text = source.get(key)
    if text is None:
        return None
    if not isinstance(text, str):
        raise AnalysisValidationError(f"walkthrough {key} must be text")
    if limit is not None and len(text) > limit:
        raise AnalysisValidationError(f"walkthrough {key} is too long")
    return text.strip() or None


def _checked_steps(raw: Any) -> list[str]:
    if not isinstance(raw, list) or not raw:
        raise AnalysisValidationError("walkthrough steps must be a non-empty array")
    cleaned: list[str] = []
    for action in raw:
        if not isinstance(action, str) or not action.strip():
            raise AnalysisValidationError("walkthrough steps must contain text")
        if len(action) > _STEP_LIMIT:
            raise AnalysisValidationError("walkthrough step is too long")
        cleaned.append(action.strip())
    if len(cleaned) > _STEP_COUNT_LIMIT:
        raise AnalysisValidationError("walkthrough has too many steps")
    return cleaned


def _checked_vulnerable_code(raw: Any) -> dict[str, Any] | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise AnalysisValidationError("walkthrough vulnerable_code must be an object")
    # Models use either name for these two fields.
    code = raw.get("snippet") or raw.get("code")
    location = raw.get("file") or raw.get("path")
    if not isinstance(code, str) or not code.strip():
        raise AnalysisValidationError("walkthrough vulnerable_code snippet is required")
    if location is not None and not isinstance(location, str):
        raise AnalysisValidationError("walkthrough vulnerable_code file must be text")
    span = {}
    for edge in ("line_start", "line_end"):
        span[edge] = raw.get(edge)
        if span[edge] is not None and not isinstance(span[edge], int):
            raise AnalysisValidationError(f"walkthrough {edge} must be an integer")
    if len(code) > _SNIPPET_LIMIT:
        raise AnalysisValidationError("walkthrough vulnerable_code snippet is too long")
    return {"file": location, **span, "snippet": code}
