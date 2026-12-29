"""The runtime-testing job: start the app, scan it with ZAP, attack it, record results.

``run_dast_job`` is what the live worker executes. What exactly runs is decided
by the scan's execution plan: an optional ZAP pass (passive baseline or full
active scan) and an optional set of targeted attacks that only report proven
issues.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from urllib.parse import quote
from urllib.request import urlopen

import docker
from docker.errors import DockerException
from sqlalchemy.orm import Session

from tessera.env import settings
from tessera.pipeline.normalize import normalize_zap_report
from tessera.pipeline.planner import build_execution_plan, execution_plan_from_dict
from tessera.pipeline.runner import finalize_scan_if_ready
from tessera.pipeline.tools import ScannerFinding
from tessera.sandbox.access import AuthConfigError, run_access_checks
from tessera.sandbox.attacks import ALL_CLASSES, AttackReport, run_attacks
from tessera.sandbox.canary import start_canary, stop_canary
from tessera.sandbox.launcher import start_runtime, stop_runtime
from tessera.sandbox.recheck import apply_attack_results
from tessera.store.kinds import JobStatus, ScanStatus
from tessera.store.schema import RuntimeEnvironment, ScanJob, ScanRun, utcnow
from tessera.triage.records import store_findings
from tessera.triage.surface import Endpoint, discover_endpoints

logger = logging.getLogger(__name__)

_ZAP_PROFILES = frozenset({"baseline", "baseline+active", "full"})
_ZAP_WORKDIR = "/zap/wrk"
_ZAP_REPORT = "zap.json"


class DastError(RuntimeError):
    """The runtime-testing job cannot continue."""


# --- the job ----------------------------------------------------------------


def run_dast_job(db: Session, scan_job_id: int) -> ScanRun:
    """Execute one runtime-testing job and return its (possibly finalized) scan.

    A job that is already complete is not run again. Any failure is stored on
    the job and re-raised; the sandboxed app is stopped either way.
    """
    job = db.get(ScanJob, scan_job_id)
    if job is None:
        raise ValueError(f"Scan job {scan_job_id} not found")
    scan_run = db.get(ScanRun, job.scan_run_id)
    if scan_run is None:
        raise ValueError(f"Scan run {job.scan_run_id} not found")
    if job.status == JobStatus.COMPLETE.value:
        return finalize_scan_if_ready(db, scan_run.id)

    if job.started_at is None:
        job.started_at = utcnow()
    job.status = JobStatus.RUNNING.value
    scan_run.status = ScanStatus.BUILDING_APP.value
    db.commit()

    runtime: RuntimeEnvironment | None = None
    try:
        if not scan_run.workdir:
            raise DastError("Scan run has no prepared workdir")
        checkout = Path(scan_run.workdir)
        artifacts = Path(settings.scan_workspace) / "artifacts" / f"scan-{scan_run.id}"
        runtime = start_runtime(db, scan_run, checkout)
        if not runtime.app_url:
            raise DastError("Runtime environment did not provide a target URL")

        _test_running_app(db, scan_run, checkout, runtime.app_url, artifacts)

        job.log_path = str(artifacts)
        _close_job(db, job, JobStatus.COMPLETE, error=None)
        return finalize_scan_if_ready(db, scan_run.id)
    except Exception as exc:
        _close_job(db, job, JobStatus.ERROR, error=str(exc))
        finalize_scan_if_ready(db, scan_run.id)
        raise
    finally:
        if runtime is not None:
            stop_runtime(db, runtime)


def _close_job(db: Session, job: ScanJob, status: JobStatus, *, error: str | None) -> None:
    job.status = status.value
    job.error_message = error
    job.finished_at = utcnow()
    db.commit()


def _test_running_app(
    db: Session, scan_run: ScanRun, checkout: Path, app_url: str, artifacts: Path
) -> None:
    """Run the planned ZAP pass and attacks against ``app_url`` and store the findings."""
    scan_run.status = ScanStatus.SCANNING_RUNTIME.value
    surface = discover_endpoints(checkout)
    metrics = scan_run.metrics_json or {}
    plan = execution_plan_from_dict(metrics.get("execution_plan"))
    if not plan:
        plan = build_execution_plan(scan_run.scan_profile)
    profile = plan.dast_profile
    if profile is None:
        raise DastError("Scan plan has no DAST profile")

    # The "full" profile attacks every route even after an incremental code
    # scan. The other profiles only attack routes defined in changed files.
    attack_everything = profile == "full" or bool(metrics.get("full_scan"))
    changed_files = (metrics.get("plan") or {}).get("scan_files") or []
    targets, target_summary = select_affected_endpoints(surface, changed_files, attack_everything)
    scan_run.metrics_json = {**metrics, "dast_targets": target_summary}
    db.commit()

    findings: list[ScannerFinding] = []
    if profile in _ZAP_PROFILES:
        findings += _run_zap(scan_run, app_url, artifacts, full_scan=profile == "full")

    requested = plan.targeted_probes
    unsupported = [name for name in requested if name not in ALL_CLASSES]
    if unsupported:
        raise DastError(f"Unknown DAST probe: {', '.join(unsupported)}")
    attack_classes = tuple(requested)
    attacks = None
    if attack_classes:
        attacks = _attack(scan_run, checkout, app_url, attack_classes, targets)
        findings += attacks.findings

    store_findings(db, scan_run, findings)
    if attacks is None:
        return
    replay_outcome = apply_attack_results(db, scan_run, attacks.attempts)
    attack_summary = {
        "endpoints": attacks.endpoints,
        "requests": attacks.requests,
        "attempts": len(attacks.attempts),
        "proven": len(attacks.findings),
        "canary": "ssrf" in attack_classes,
    }
    attack_summary.update(replay_outcome)
    scan_run.metrics_json = {**(scan_run.metrics_json or {}), "attacks": attack_summary}
    db.commit()


def _attack(
    scan_run: ScanRun,
    checkout: Path,
    app_url: str,
    attack_classes: tuple[str, ...],
    targets: list[Endpoint],
) -> AttackReport:
    """Run the targeted attacks and, with the full set, the signed-in access checks."""
    needs_canary = "ssrf" in attack_classes
    canary = start_canary(docker.from_env(), scan_run.id) if needs_canary else None
    try:
        report = run_attacks(
            checkout, app_url, classes=attack_classes, canary=canary, endpoints=targets
        )
    finally:
        stop_canary(canary)

    if len(attack_classes) != len(ALL_CLASSES):
        return report
    # Access-control checks need two sandbox users, which the repository
    # declares in tessera.runtime.json. Without them the checks are skipped.
    try:
        access = run_access_checks(checkout, app_url)
    except AuthConfigError as exc:
        logger.warning("access checks skipped for scan %s: %s", scan_run.id, exc)
        return report
    report.findings.extend(access.findings)
    report.attempts.extend(access.attempts)
    report.requests += access.requests
    return report


def select_affected_endpoints(
    endpoints: list[Endpoint],
    affected_files: list[str] | set[str] | None,
    full_scan: bool,
) -> tuple[list[Endpoint], dict]:
    """Choose which endpoints to attack and describe the choice for the scan metrics.

    A full scan keeps every endpoint. An incremental scan keeps only endpoints
    whose handler lives in one of ``affected_files``.
    """
    changed = set(affected_files or ())
    if full_scan:
        chosen = list(endpoints)
    else:
        chosen = [endpoint for endpoint in endpoints if endpoint.file in changed]
    summary = {
        "mode": "full" if full_scan else "incremental",
        "discovered_endpoints": len(endpoints),
        "selected_endpoints": len(chosen),
        "affected_files": sorted(changed),
    }
    return chosen, summary


# --- OWASP ZAP --------------------------------------------------------------


def _zap_command(base_url: str, *, full_scan: bool) -> list[str]:
    """Arguments for the ZAP container: the scan script, target, reports and limits."""
    reports = ["-J", _ZAP_REPORT, "-r", "zap.html", "-w", "zap.md"]
    if not full_scan:
        return ["zap-baseline.py", "-t", base_url, *reports, "-m", "2", "-T", "120"]
    # Full scan: crawl for a fixed number of minutes, then run the active rules
    # with a hard time cap, so that a slow app cannot block the worker.
    active_minutes = settings.zap_active_minutes
    limits = [
        "-m",
        str(settings.zap_spider_minutes),
        "-T",
        str(active_minutes + 2),
        "-z",
        f"-config scanner.maxScanDurationInMins={active_minutes}",
    ]
    return ["zap-full-scan.py", "-t", base_url, *reports, *limits]


def _run_zap(
    scan_run: ScanRun,
    base_url: str,
    artifacts_dir: Path,
    *,
    full_scan: bool,
) -> list[ScannerFinding]:
    """Run ZAP in a container next to the app and parse the JSON report it leaves."""
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    engine = docker.from_env()
    container_name = f"tessera-zap-{scan_run.id}"
    patience = settings.zap_full_timeout_seconds if full_scan else settings.dast_timeout_seconds
    try:
        zap = engine.containers.run(
            settings.zap_image,
            name=container_name,
            command=_zap_command(base_url, full_scan=full_scan),
            network=settings.docker_network,
            user="root",
            working_dir=_ZAP_WORKDIR,
            volumes={str(artifacts_dir): {"bind": _ZAP_WORKDIR, "mode": "rw"}},
            detach=True,
            pids_limit=256,
            mem_limit="1g",
        )
        zap.wait(timeout=patience)
        output = zap.logs().decode("utf-8", errors="replace")
        zap.remove(force=True)
    except DockerException as exc:
        raise DastError(f"ZAP container failed: {exc}") from exc
    except Exception:
        # Typically a wait timeout: the container is still running, remove it.
        try:
            engine.containers.get(container_name).remove(force=True)
        except DockerException:
            pass
        raise

    report_file = artifacts_dir / _ZAP_REPORT
    if not report_file.exists():
        raise DastError(f"ZAP produced no report. Last output: {output[-1500:]}")
    return normalize_zap_report(json.loads(report_file.read_text(errors="ignore")), base_url)


# --- fixed checks for the bundled demo app -----------------------------------


def _http_get(url: str, timeout: int = 10) -> str | None:
    """Body of a GET response as text, or None when the request fails."""
    try:
        with urlopen(url, timeout=timeout) as response:
            raw = response.read(200_000)
    except Exception:  # noqa: BLE001
        return None
    return raw.decode("utf-8", errors="replace")


def probe_ssrf(base_url: str) -> list[ScannerFinding]:
    """Ask the demo app's /fetch route to fetch the app itself."""
    own_page = quote(f"{base_url}/", safe="")
    fetched = _http_get(f"{base_url}/fetch?url={own_page}")
    if not fetched or "Tessera Demo App" not in fetched:
        return []
    finding = ScannerFinding(
        tool="tessera-dast",
        rule_id="ssrf-user-controlled-url",
        title="Server-side request forgery",
        severity="high",
        confidence="high",
        cwe="CWE-918",
        owasp_category="A10:2021",
        file_path="/fetch",
        description=(
            "The application fetched a user-controlled URL and returned content "
            "from an internal target."
        ),
        evidence=f"GET /fetch?url={base_url}/ returned the target app page",
        remediation=(
            "Validate URLs against an allowlist, block private address ranges, and do "
            "not return raw upstream responses."
        ),
    )
    return [finding]


def probe_sqli(base_url: str) -> list[ScannerFinding]:
    """Check whether ``OR 1=1`` makes the demo app's /user route return another user."""
    honest = _http_get(f"{base_url}/user?id=2")
    tampered = _http_get(f"{base_url}/user?id=2%20OR%201=1")
    if not (honest and tampered and "bob" in honest and "alice" in tampered):
        return []
    finding = ScannerFinding(
        tool="tessera-dast",
        rule_id="sqli-boolean-bypass",
        title="SQL injection",
        severity="critical",
        confidence="high",
        cwe="CWE-89",
        owasp_category="A03:2021",
        file_path="/user",
        description=(
            "A boolean SQL payload changed the returned user record, indicating "
            "unsanitized query construction."
        ),
        evidence="GET /user?id=2 returned bob; GET /user?id=2 OR 1=1 returned alice",
        remediation=(
            "Use parameterized queries and never interpolate request data into SQL strings."
        ),
    )
    return [finding]
