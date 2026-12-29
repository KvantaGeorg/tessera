"""Run scans in-process for local mode.

Hosted deployments hand scan jobs to Redis workers. Local mode has neither
Redis nor Docker, so a scan runs on a background thread with whichever
scanner binaries are installed on this machine. Runtime (DAST) checks need
Docker and are skipped.
"""

from __future__ import annotations

import logging
import shutil
import threading
from datetime import datetime, timezone

from sqlalchemy import select

from tessera.store.session import SessionLocal
from tessera.store.kinds import JobStatus, ScanStatus
from tessera.store.schema import ScanJob, ScanRun
from tessera.pipeline.runner import prepare_scan, run_tool_job
from tessera.pipeline.tools import SCANNER_SPECS, ScannerSpec

logger = logging.getLogger("tessera.local_runner")

# Every binary the code scanners can call, with what it adds and how to get it.
TOOLS: tuple[dict[str, str | bool], ...] = (
    {
        "name": "gitleaks",
        "finds": "Leaked secrets and keys",
        "install": "brew install gitleaks",
        "required": True,
    },
    {
        "name": "semgrep",
        "finds": "Unsafe code patterns: injection, broken access checks, risky calls",
        "install": "brew install semgrep",
        "required": True,
    },
    {
        "name": "trivy",
        "finds": "Vulnerable dependencies and misconfigured Docker or IaC files",
        "install": "brew install trivy",
        "required": True,
    },
    {
        "name": "osv-scanner",
        "finds": "Extra dependency advisories from OSV (runs with trivy)",
        "install": "brew install osv-scanner",
        "required": False,
    },
    {
        "name": "trufflehog",
        "finds": "Checks whether a leaked secret is still live (runs with gitleaks)",
        "install": "brew install trufflehog",
        "required": False,
    },
)


def tool_status() -> list[dict[str, str | bool]]:
    return [{**tool, "installed": shutil.which(str(tool["name"])) is not None} for tool in TOOLS]


def installed_specs() -> tuple[ScannerSpec, ...]:
    return tuple(spec for spec in SCANNER_SPECS if shutil.which(spec.tool))


def _fail(scan_run_id: int, message: str) -> None:
    with SessionLocal() as db:
        scan = db.get(ScanRun, scan_run_id)
        if scan is None:
            return
        scan.status = ScanStatus.ERROR.value
        scan.error_message = message
        scan.finished_at = datetime.now(timezone.utc)
        db.commit()


def run_local_scan(scan_run_id: int) -> None:
    """Prepare the scan, then run each installed code scanner in turn."""
    specs = installed_specs()
    if not specs:
        _fail(
            scan_run_id,
            "No scanner is installed. Install at least one of gitleaks, semgrep "
            "or trivy, then run the check again.",
        )
        return

    skipped = [spec.tool for spec in SCANNER_SPECS if spec not in specs]
    with SessionLocal() as db:
        scan = prepare_scan(db, scan_run_id, scanner_specs=specs, include_dast=False)
        scan.metrics_json = {
            **(scan.metrics_json or {}),
            "local_mode": True,
            "skipped_tools": skipped,
        }
        db.commit()
        job_ids = list(
            db.scalars(
                select(ScanJob.id)
                .where(
                    ScanJob.scan_run_id == scan_run_id,
                    ScanJob.status == JobStatus.QUEUED.value,
                )
                .order_by(ScanJob.id)
            )
        )
        if not job_ids:
            _fail(
                scan_run_id,
                "This check type only tests a running app, which needs Docker. "
                "In local mode choose a code check.",
            )
            return
        for job_id in job_ids:
            try:
                run_tool_job(db, job_id, scanner_specs=specs)
            except Exception:  # noqa: BLE001
                # run_tool_job already recorded the error on the job.
                logger.exception("local scan %s: job %s failed", scan_run_id, job_id)
                db.rollback()


def start_local_scan(scan_run_id: int) -> None:
    def worker() -> None:
        try:
            run_local_scan(scan_run_id)
        except Exception as exc:  # noqa: BLE001
            logger.exception("local scan %s failed", scan_run_id)
            _fail(scan_run_id, str(exc))

    threading.Thread(
        target=worker,
        name=f"tessera-local-scan-{scan_run_id}",
        daemon=True,
    ).start()
