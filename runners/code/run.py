"""Code-scan worker.

Takes messages off the scan queue and handles several at once on a thread
pool. A message either asks for a scan to be prepared or for one scanner job
of an already prepared scan to be run.
"""

from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from tessera.env import settings
from tessera.pipeline.jobs import ScanJobMessage, pop_job
from tessera.pipeline.runner import prepare_scan, run_tool_job
from tessera.store.kinds import QueueJobType
from tessera.store.session import SessionLocal, init_db

POLL_SECONDS = 5

logging.basicConfig(format="%(asctime)s %(levelname)s %(name)s %(message)s", level=logging.INFO)
logger = logging.getLogger("tessera.scanner")


def process_job(message: ScanJobMessage) -> None:
    """Carry out one queue message inside its own database session."""
    job_id = message.scan_job_id
    with SessionLocal() as db:
        if message.kind == QueueJobType.PREPARE_SCAN:
            scan = prepare_scan(db, message.scan_run_id)
            logger.info("prepared scan_run_id=%s status=%s", scan.id, scan.status)
        elif job_id is None:
            logger.warning("run_tool message has no scan_job_id: %s", message)
        else:
            scan = run_tool_job(db, job_id)
            logger.info(
                "scan_run_id=%s job_id=%s status=%s findings=%s",
                scan.id, job_id, scan.status, scan.finding_count,
            )


def _wait_for_message() -> ScanJobMessage | None:
    """Next message, or ``None`` after an idle poll or a queue outage."""
    try:
        return pop_job(timeout=POLL_SECONDS)
    except Exception as exc:  # noqa: BLE001
        logger.warning("queue unavailable: %s", exc)
        time.sleep(POLL_SECONDS)
        return None


def main() -> None:
    init_db()
    workers = max(1, settings.worker_concurrency)
    logger.info("scanner worker started with concurrency=%s", workers)

    # The semaphore keeps the loop from pulling more messages off the queue
    # than there are threads free to handle them.
    free_slots = threading.BoundedSemaphore(workers)

    def handle(message: ScanJobMessage) -> None:
        try:
            process_job(message)
        except Exception:  # noqa: BLE001
            logger.exception("job failed: %s", message)
        finally:
            free_slots.release()

    with ThreadPoolExecutor(max_workers=workers) as pool:
        while True:
            message = _wait_for_message()
            if message is not None:
                free_slots.acquire()
                pool.submit(handle, message)


if __name__ == "__main__":
    main()
