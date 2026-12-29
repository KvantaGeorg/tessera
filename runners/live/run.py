"""Runtime (DAST) worker: runs queued sandbox checks one at a time."""

from __future__ import annotations

import logging
import time

from tessera.pipeline.jobs import ScanJobMessage, pop_dast_job
from tessera.sandbox.probe import run_dast_job
from tessera.store.session import SessionLocal, init_db

POLL_SECONDS = 5

logging.basicConfig(format="%(asctime)s %(levelname)s %(name)s %(message)s", level=logging.INFO)
logger = logging.getLogger("tessera.dast")


def _handle(message: ScanJobMessage) -> None:
    """Run the DAST job a message points at; errors are logged, not raised."""
    job_id = message.scan_job_id
    if job_id is None:
        logger.warning("DAST message has no scan_job_id: %s", message)
        return
    try:
        with SessionLocal() as db:
            scan = run_dast_job(db, job_id)
        logger.info(
            "scan_run_id=%s dast_job_id=%s status=%s findings=%s",
            scan.id, job_id, scan.status, scan.finding_count,
        )
    except Exception:  # noqa: BLE001
        logger.exception("DAST job failed: %s", message)


def main() -> None:
    init_db()
    logger.info("DAST worker started")
    while True:
        try:
            message = pop_dast_job(timeout=POLL_SECONDS)
        except Exception as exc:  # noqa: BLE001
            logger.warning("DAST queue unavailable: %s", exc)
            time.sleep(POLL_SECONDS)
        else:
            if message is not None:
                _handle(message)


if __name__ == "__main__":
    main()
