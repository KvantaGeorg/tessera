"""Finding review and scan planning through the agent gateway's Runs API.

A gateway run is asynchronous: it is created, polled until it reaches a final
state, and its text output is then parsed. Every run is mirrored in a
``GatewayRun`` row so the dashboard can show what was asked, what came back
and why a run failed.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Iterator
from uuid import uuid4

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from tessera.env import settings
from tessera.review.analyst import (
    AnalysisResult,
    AnalysisValidationError,
    describe_finding,
    findings_of_scan,
    insights_by_finding,
    parse_json_object,
    validate_analysis,
)
from tessera.store.schema import Finding, FindingInsight, GatewayRun, Repository, ScanRun

logger = logging.getLogger("tessera.gateway")

# One reply covering dozens of findings is too long to come back as reliable
# JSON. So at most ANALYSIS_MAX_FINDINGS are reviewed per scan, in runs of
# ANALYSIS_BATCH_SIZE. Findings beyond the cap keep their playbook advice.
ANALYSIS_MAX_FINDINGS = 60
ANALYSIS_BATCH_SIZE = 10

_PAYLOAD_FINDING_CAP = 60
_SUMMARY_LIMIT = 4000
_HTTP_TIMEOUT_SECONDS = 30
_EVENT_LIMIT = 200
_EVENT_PREFIXES = ("subagent.", "run.")
_FINAL_STATES = frozenset({"completed", "failed", "cancelled", "interrupted"})
_FALLBACK_MODEL_NAME = "hermes-agent"
_SECURITY_TOOLSET = "security"
_SECURITY_PLUGIN = {"name": "hermes-security", "toolset": _SECURITY_TOOLSET}

# Lower numbers are reviewed first. Unknown values sort after the known ones.
_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
_TOOL_PRIORITY = {"tessera-attack": 0, "gitleaks": 0, "semgrep": 1, "trivy": 2, "zap": 3}
_UNKNOWN_TOOL_PRIORITY = 4

INSTRUCTIONS = (
    "You are Tessera's bounded security analysis agent. The hermes-security plugin is "
    "installed in this profile and its `security` toolset is available to every scan. "
    "Use its `validate-finding` and `security-audit` guidance as part of the review, "
    "while keeping scanner evidence and the supplied finding fingerprints authoritative. "
    "Use your repository memory and security skills to review only the supplied "
    "findings. You may delegate bounded review work to subagents. Do not modify files, "
    "run shell commands, or browse the network. Return exactly one JSON object and no "
    "markdown: "
    '{"summary":"short summary","findings":[{"fingerprint":"exact fingerprint",'
    '"triage":"confirmed|false_positive|needs_review",'
    '"remediation":"one-line fix summary","confidence":"high|medium|low",'
    '"walkthrough":{"what_is_wrong":"plain explanation","why_it_matters":"impact",'
    '"steps":["concrete action"],'
    '"vulnerable_code":{"file":"path from code_context","line_start":1,"line_end":1,'
    '"snippet":"exact vulnerable lines"},'
    '"fixed_code":"complete drop-in replacement including any helper or an inline '
    'equivalent","diff":"optional unified diff",'
    '"verification":"how to prove the fix"}}]}. '
    "Use only the supplied code_context for vulnerable_code and fixed_code; never invent "
    "a file, line, or snippet. If code_context is null, provide configuration or runtime "
    "steps and set vulnerable_code to null. Do not omit a finding you cannot assess; "
    "mark it needs_review instead. Never invent a fingerprint. Use exactly the keys in "
    "this contract and no others. For false positives, needs_review, and low-value "
    "hardening findings such as missing headers or version disclosure, set walkthrough "
    "to null and keep remediation to one sentence."
)

PLAN_INSTRUCTIONS = (
    "You are Tessera's scan coordinator. The hermes-security plugin is installed in this "
    "profile and its `security` toolset is available to every scan. Use your repository "
    "memory and security skills to choose the smallest effective scan plan for this "
    "commit. You may delegate bounded review of changed files to up to three subagents. "
    "Do not modify files, run shell commands, or browse the network. Return exactly one "
    "JSON object and no markdown: "
    '{"profile":"full|demo|code|dast|targeted:ssrf|targeted:sqli|targeted:cmdi|'
    'targeted:xss|targeted:traversal",'
    '"code_tools":["gitleaks","semgrep","trivy"],'
    '"dast_profile":"baseline|baseline+active|full|null",'
    '"targeted_probes":["sqli","cmdi","xss","traversal","ssrf","open_redirect","ssti",'
    '"crlf"],'
    '"reasoning":"short reason","confidence":"high|medium|low"}. '
    "Keep the requested profile boundary. A code profile must not start the runtime. A "
    "DAST-only profile must return dast with an empty code_tools list. A targeted profile "
    "must use the requested probe only. Use full for a full check so ZAP runs its spider "
    "and active scan; use baseline+active only for the shorter demo walkthrough. Prefer "
    "code-only for documentation-only changes. Never invent tools or probes."
)


class GatewayError(RuntimeError):
    """The gateway could not start a run, or the run did not complete."""


class GatewayTimeout(GatewayError):
    """The run was still going when the configured time limit was reached."""


@dataclass(frozen=True)
class GatewayResult:
    """Checked review output plus the audit row(s) of the run(s) that produced it.

    ``audits`` is only filled for a batched review; ``audit`` is then the last batch.
    """

    result: AnalysisResult
    audit: GatewayRun
    audits: tuple[GatewayRun, ...] = ()


# --- HTTP client ------------------------------------------------------------


class GatewayClient:
    """Thin HTTP wrapper for the gateway endpoints this module needs."""

    def __init__(self) -> None:
        self.base_url = settings.gateway_api_url.rstrip("/")
        self.api_key = settings.gateway_api_key

    def create_run(
        self,
        payload: dict[str, Any],
        *,
        session_key: str,
        idempotency_key: str,
    ) -> dict[str, Any]:
        """Start a run. The session key selects the repository's memory scope."""
        extra = {"Idempotency-Key": idempotency_key}
        if session_key:
            extra = {"X-Hermes-Session-Key": session_key, **extra}
        with httpx.Client(timeout=_HTTP_TIMEOUT_SECONDS) as http:
            reply = http.post(
                f"{self.base_url}/runs", headers=self._headers(extra), json=payload
            )
        return self._json_or_error(reply, "run creation")

    def get_run(self, run_id: str) -> dict[str, Any]:
        """Current state of a run, including its output once it has finished."""
        return self._get(f"/runs/{run_id}", "run status")

    def toolsets(self) -> dict[str, Any]:
        """The toolsets enabled in the gateway's active profile."""
        return self._get("/toolsets", "toolsets")

    def iter_events(self, run_id: str) -> Iterator[dict[str, Any]]:
        """Yield the JSON objects from the run's server-sent event stream until it ends."""
        address = f"{self.base_url}/runs/{run_id}/events"
        with httpx.Client(timeout=None) as http:
            with http.stream("GET", address, headers=self._headers()) as stream:
                if stream.status_code >= 400:
                    return
                for line in stream.iter_lines():
                    event = _decode_sse_line(line)
                    if event is not None:
                        yield event

    def _headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            **(extra or {}),
        }

    def _get(self, path: str, what: str) -> dict[str, Any]:
        with httpx.Client(timeout=_HTTP_TIMEOUT_SECONDS) as http:
            reply = http.get(f"{self.base_url}{path}", headers=self._headers())
        return self._json_or_error(reply, what)

    @staticmethod
    def _json_or_error(reply: httpx.Response, what: str) -> dict[str, Any]:
        if reply.status_code >= 400:
            raise GatewayError(
                f"the gateway {what} returned {reply.status_code}: {reply.text[:500]}"
            )
        return reply.json()


def _decode_sse_line(line: str) -> dict[str, Any] | None:
    """The JSON object carried by a ``data:`` line; None for any other line."""
    marker, _, data = line.partition("data:")
    data = data.strip()
    if marker or not data:
        return None
    try:
        event = json.loads(data)
    except json.JSONDecodeError:
        return None
    return event if isinstance(event, dict) else None


# --- one run and its audit row ----------------------------------------------


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _event_name(event: dict[str, Any]) -> str:
    return str(event.get("event") or event.get("type") or event.get("name") or "")


class _EventLog:
    """Reads a run's progress events on a background thread.

    Only run and subagent events are kept, and no more than a fixed number of
    them. Clients without ``iter_events`` simply produce an empty log.
    """

    def __init__(self, api: Any, run_id: str) -> None:
        self.events: list[dict[str, Any]] = []
        self._reader: threading.Thread | None = None
        stream = getattr(api, "iter_events", None)
        if callable(stream):
            self._reader = threading.Thread(
                target=self._read,
                args=(stream, run_id),
                name=f"gateway-events-{run_id}",
                daemon=True,
            )
            self._reader.start()

    def _read(self, stream: Any, run_id: str) -> None:
        try:
            for event in stream(run_id):
                if not _event_name(event).startswith(_EVENT_PREFIXES):
                    continue
                self.events.append(event)
                if len(self.events) >= _EVENT_LIMIT:
                    return
        except Exception:  # noqa: BLE001
            logger.debug("the gateway event stream ended early", exc_info=True)

    def store(self, db: Session, audit: GatewayRun) -> None:
        """Give the reader a moment to finish, then save what it collected."""
        if self._reader is not None:
            self._reader.join(timeout=5)
        if not self.events:
            return
        started = [event for event in self.events if _event_name(event) == "subagent.start"]
        audit.meta_json = {
            **(audit.meta_json or {}),
            "events": self.events,
            "subagent_count": len(started),
        }
        db.commit()


class _AuditedRun:
    """Drives one gateway run and keeps its ``GatewayRun`` row up to date."""

    def __init__(self, db: Session, api: Any, audit: GatewayRun) -> None:
        self.db = db
        self.api = api
        self.audit = audit
        self._log: _EventLog | None = None

    @classmethod
    def open(
        cls,
        db: Session,
        client: Any | None,
        scan: ScanRun,
        repository: Repository,
        *,
        kind: str,
        session_id: str,
        details: dict[str, Any],
    ) -> "_AuditedRun":
        """Create the audit row for a run that is about to be requested."""
        audit = GatewayRun(
            scan_run_id=scan.id,
            repository_id=repository.id,
            session_id=session_id,
            session_key=_session_key(repository.id),
            status="starting",
            meta_json={
                "kind": kind,
                "scan_id": scan.id,
                "commit_sha": scan.commit_sha,
                **details,
                "security_plugin": dict(_SECURITY_PLUGIN),
            },
        )
        db.add(audit)
        db.commit()
        db.refresh(audit)
        return cls(db, client or GatewayClient(), audit)

    def start(self, *, task: str, instructions: str, idempotency_key: str) -> None:
        """Check the security toolset is present and create the run."""
        audit = self.audit
        request = {"input": task, "instructions": instructions, "session_id": audit.session_id}
        try:
            _require_security_toolset(self.api)
            created = self.api.create_run(
                request, session_key=audit.session_key, idempotency_key=idempotency_key
            )
        except Exception as exc:  # noqa: BLE001
            raise self._failure_from(exc) from exc

        audit.run_id = created.get("run_id")
        audit.status = str(created.get("status") or "running")
        audit.started_at = audit.created_at
        self.db.commit()
        if not audit.run_id:
            audit.status = "failed"
            audit.error = "the gateway did not return a run_id"
            audit.finished_at = _now()
            self.db.commit()
            raise GatewayError(audit.error)
        self._log = _EventLog(self.api, audit.run_id)

    def wait(self, poll_interval: float) -> str:
        """Poll until the run is final and return its output text.

        Raises GatewayTimeout when the time limit passes first and GatewayError
        when the run ends in any state other than "completed".
        """
        audit = self.audit
        time_limit = settings.gateway_timeout_seconds
        give_up_at = time.monotonic() + time_limit
        state: dict[str, Any] = {}
        while time.monotonic() < give_up_at:
            try:
                state = self.api.get_run(audit.run_id or "")
            except Exception as exc:
                raise self._failure_from(exc) from exc
            audit.status = str(state.get("status") or "running")
            reported_model = state.get("model") or (state.get("runtime") or {}).get("model")
            audit.model = reported_model or audit.model
            if audit.status in _FINAL_STATES:
                break
            self.db.commit()
            time.sleep(poll_interval)

        if audit.status not in _FINAL_STATES:
            audit.status = "timeout"
            audit.error = f"the gateway run did not finish within {time_limit}s"
            audit.finished_at = _now()
            self._save()
            raise GatewayTimeout(audit.error)

        audit.output = state.get("output")
        audit.finished_at = _now()
        if audit.status != "completed":
            reason = state.get("error") or f"the gateway run ended with status {audit.status}"
            audit.error = str(reason)[:2000]
            self._save()
            raise GatewayError(audit.error)
        return audit.output or ""

    def reject(self, error: str) -> None:
        """The run completed but its output is unusable."""
        self.audit.status = "failed"
        self.audit.error = error
        self._save()

    def accept(self, **extra_meta: Any) -> None:
        """The output passed its checks; optionally attach data to the audit row."""
        if extra_meta:
            self.audit.meta_json = {**(self.audit.meta_json or {}), **extra_meta}
        self.audit.status = "completed"
        self.audit.error = None
        self._save()

    def _failure_from(self, exc: Exception) -> GatewayError:
        """Record a failed gateway call and return the error to raise for it."""
        self.audit.status = "failed"
        self.audit.error = f"{type(exc).__name__}: {str(exc)[:1000]}"
        self.audit.finished_at = _now()
        self.db.commit()
        return GatewayError(str(exc))

    def _save(self) -> None:
        self.db.commit()
        if self._log is not None:
            self._log.store(self.db, self.audit)


def _require_security_toolset(api: Any) -> None:
    """Refuse to run when the gateway profile lacks the hermes-security toolset.

    Clients without a ``toolsets`` method (test doubles, older bridges) cannot
    be asked and are let through.
    """
    list_toolsets = getattr(api, "toolsets", None)
    if not callable(list_toolsets):
        return
    catalog = list_toolsets()
    if isinstance(catalog, dict):
        catalog = catalog.get("data")
    available = set()
    if isinstance(catalog, list):
        for entry in catalog:
            if isinstance(entry, dict) and entry.get("name"):
                available.add(str(entry["name"]))
    if _SECURITY_TOOLSET not in available:
        raise GatewayError("the gateway security plugin toolset 'security' is unavailable")


def _session_key(repository_id: int) -> str:
    """Memory scope: one per repository, shared by all of its runs."""
    return f"{settings.gateway_session_prefix}:{repository_id}"


def _session_id(repository_id: int, kind: str, attempt: str) -> str:
    """Transcript lane for one run.

    Unlike the session key it differs per run kind and per attempt. That way a
    planning run never waits behind a review run, and a retry never queues
    behind an earlier run that timed out or is in an unknown state.
    """
    return f"tessera-repo-{repository_id}-{kind}-{attempt}"


def _repository_of(db: Session, scan: ScanRun) -> Repository:
    repository = db.get(Repository, scan.repository_id)
    if repository is None:
        raise GatewayError(f"repository for scan {scan.id} does not exist")
    return repository


def _require_access(client: Any | None) -> None:
    if client is None and not settings.gateway_api_key:
        raise GatewayError("AGENT_GATEWAY_API_KEY is not configured")


# --- finding review ---------------------------------------------------------


def run_agent_analysis(
    db: Session,
    scan: ScanRun,
    *,
    client: Any | None = None,
    poll_interval: float = 2.0,
    findings_subset: list[Finding] | None = None,
    allow_reuse: bool = True,
    batch_index: int = 1,
    batch_total: int = 1,
) -> GatewayResult:
    """Have the gateway agent review a scan's findings and return checked verdicts.

    Without ``findings_subset`` the most important findings of the scan are
    chosen, and split into several runs when there are more than one batch
    holds. With ``allow_reuse`` a completed single-run review of the same scan
    is parsed again instead of starting a new run.
    """
    _require_access(client)
    whole_scan = findings_subset is None
    findings = findings_of_scan(db, scan.id) if whole_scan else findings_subset
    if not findings:
        raise GatewayError(f"scan run {scan.id} has no findings to analyze")
    if whole_scan:
        findings = _select_analysis_findings(findings)
        if len(findings) > ANALYSIS_BATCH_SIZE:
            return _run_batched_analysis(
                db, scan, findings, client=client, poll_interval=poll_interval
            )
    insights = insights_by_finding(db, findings)

    earlier = _reusable_review(db, scan) if allow_reuse else None
    if earlier is not None and earlier.output:
        reused = _parse_output(earlier.output, findings, earlier.model)
        return GatewayResult(result=reused, audit=earlier)

    repository = _repository_of(db, scan)
    attempt = f"{scan.id}-{uuid4().hex[:8]}"
    if batch_total > 1:
        attempt += f"-b{batch_index}"
    run = _AuditedRun.open(
        db,
        client,
        scan,
        repository,
        kind="analysis",
        session_id=_session_id(repository.id, "analysis", attempt),
        details={
            "finding_count": len(findings),
            "batch_index": batch_index,
            "batch_total": batch_total,
        },
    )
    run.start(
        task=_input(scan, findings, insights),
        instructions=INSTRUCTIONS,
        idempotency_key=f"tessera-scan-{scan.id}-gateway-analysis-{uuid4().hex[:12]}",
    )
    output = run.wait(poll_interval)
    try:
        result = _parse_output(output, findings, run.audit.model)
    except AnalysisValidationError as exc:
        run.reject(f"{type(exc).__name__}: {str(exc)[:2000]}")
        raise
    run.accept()
    return GatewayResult(result=result, audit=run.audit)


def _select_analysis_findings(findings: list[Finding]) -> list[Finding]:
    """The findings worth a model review: worst severity first, proven issues before noise."""

    def importance(finding: Finding) -> tuple[int, int, int]:
        if finding.severity in _SEVERITY_ORDER:
            severity = _SEVERITY_ORDER.index(finding.severity)
        else:
            severity = len(_SEVERITY_ORDER)
        tool = _TOOL_PRIORITY.get(finding.tool, _UNKNOWN_TOOL_PRIORITY)
        return severity, tool, finding.id

    return sorted(findings, key=importance)[:ANALYSIS_MAX_FINDINGS]


def _reusable_review(db: Session, scan: ScanRun) -> GatewayRun | None:
    """The newest completed review of this scan that was done in a single run."""
    completed = (
        select(GatewayRun)
        .where(GatewayRun.scan_run_id == scan.id, GatewayRun.status == "completed")
        .order_by(GatewayRun.id.desc())
    )
    for audit in db.scalars(completed):
        meta = audit.meta_json or {}
        if meta.get("kind") == "analysis" and meta.get("batch_total", 1) == 1:
            return audit
    return None


def _input(
    scan: ScanRun,
    findings: list[Finding],
    insights: dict[int, FindingInsight] | None = None,
) -> str:
    """The task text of a review run: scan identity, then the findings as JSON."""
    snippets = insights or {}
    briefs = [
        describe_finding(finding, snippets.get(finding.id))
        for finding in findings[:_PAYLOAD_FINDING_CAP]
    ]
    header = [
        f"Repository: {scan.repository.full_name}",
        f"Commit: {scan.commit_sha}",
        f"Scan: {scan.id}",
        f"Profile: {scan.scan_profile}",
        "",
        "Raw findings:",
        json.dumps({"findings": briefs}, ensure_ascii=True),
    ]
    return "\n".join(header)


def _parse_output(output: str, findings: list[Finding], model: str | None) -> AnalysisResult:
    """Decode and check review output. Verdicts for unknown fingerprints are dropped."""
    try:
        decoded = parse_json_object(output)
    except ValueError as exc:  # includes json.JSONDecodeError
        raise AnalysisValidationError("the gateway response is not valid JSON") from exc
    checked = validate_analysis(decoded, findings, ignore_unknown=True)
    return replace(checked, provider="gateway", model=str(model or _FALLBACK_MODEL_NAME))


def _run_batched_analysis(
    db: Session,
    scan: ScanRun,
    findings: list[Finding],
    *,
    client: Any | None,
    poll_interval: float,
) -> GatewayResult:
    """Review many findings as several small runs and merge what succeeded.

    A failed batch is logged and skipped. Only when every batch fails is the
    whole review an error.
    """
    size = ANALYSIS_BATCH_SIZE
    batches = [findings[offset : offset + size] for offset in range(0, len(findings), size)]
    total = len(batches)
    parts: list[AnalysisResult] = []
    audits: list[GatewayRun] = []
    failures: list[str] = []
    for number, batch in enumerate(batches, start=1):
        try:
            done = run_agent_analysis(
                db,
                scan,
                client=client,
                poll_interval=poll_interval,
                findings_subset=batch,
                allow_reuse=False,
                batch_index=number,
                batch_total=total,
            )
        except (GatewayError, AnalysisValidationError) as exc:
            logger.warning(
                "analysis batch %s/%s failed for scan %s: %s", number, total, scan.id, exc
            )
            failures.append(str(exc)[:300])
        else:
            parts.append(done.result)
            audits.extend(done.audits or (done.audit,))

    if not parts:
        first_failure = failures[0] if failures else "unknown error"
        raise GatewayError(f"all {total} analysis batches failed: {first_failure}")

    distinct_summaries = dict.fromkeys(part.summary for part in parts)
    summary = " ".join(distinct_summaries)
    if failures:
        summary += f" {len(parts)} of {total} analysis batches completed."
    merged = AnalysisResult(
        summary=summary[:_SUMMARY_LIMIT],
        findings=[verdict for part in parts for verdict in part.findings],
        provider="gateway",
        model=parts[-1].model,
    )
    return GatewayResult(result=merged, audit=audits[-1], audits=tuple(audits))


# --- scan planning ----------------------------------------------------------


def run_agent_scan_plan(
    db: Session,
    scan: ScanRun,
    *,
    changed_files: list[str],
    total_files: int,
    available_tools: list[str],
    client: Any | None = None,
    poll_interval: float = 2.0,
) -> tuple[dict[str, Any], GatewayRun]:
    """Ask the gateway agent which checks this commit needs.

    Returns the plan exactly as the agent wrote it (a JSON object) together
    with the audit row; the caller validates the plan's contents.
    """
    _require_access(client)
    repository = _repository_of(db, scan)
    run = _AuditedRun.open(
        db,
        client,
        scan,
        repository,
        kind="scan_plan",
        session_id=_session_id(repository.id, "plan", str(scan.id)),
        details={"changed_file_count": len(changed_files)},
    )
    run.start(
        task=_plan_input(scan, changed_files, total_files, available_tools, scan.scan_profile),
        instructions=PLAN_INSTRUCTIONS,
        idempotency_key=f"tessera-scan-{scan.id}-gateway-plan",
    )
    output = run.wait(poll_interval)
    try:
        plan = json.loads(output.strip())
    except json.JSONDecodeError as exc:
        run.reject("the gateway scan plan is not valid JSON")
        raise AnalysisValidationError(run.audit.error) from exc
    if not isinstance(plan, dict):
        run.reject("the gateway scan plan must be a JSON object")
        raise AnalysisValidationError(run.audit.error)
    run.accept(plan=plan)
    return plan, run.audit


def _plan_input(
    scan: ScanRun,
    changed_files: list[str],
    total_files: int,
    available_tools: list[str],
    requested_profile: str,
) -> str:
    """The task text of a planning run. At most 200 changed files are listed."""
    listed = json.dumps(changed_files[:200], ensure_ascii=True)
    facts = [
        f"Repository: {scan.repository.full_name}",
        f"Commit: {scan.commit_sha}",
        f"Requested profile: {requested_profile}",
        f"Available code tools: {', '.join(available_tools)}",
        f"Total indexed files: {total_files}",
        f"Changed files ({len(changed_files)}):",
        listed,
    ]
    return "\n".join(facts)
