"""Work queues shared by the API and the workers.

Messages are small JSON documents pushed onto Redis lists: one list feeds the
code-scan workers, a second one feeds the DAST worker.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

import redis

from tessera.env import settings
from tessera.store.kinds import QueueJobType

SCAN_QUEUE_KEY = "tessera:jobs"


@dataclass(frozen=True)
class ScanJobMessage:
    kind: QueueJobType
    scan_run_id: int
    scan_job_id: int | None = None

    @classmethod
    def from_json(cls, raw: str) -> "ScanJobMessage":
        fields = json.loads(raw)
        job_id = fields.get("scan_job_id")
        return cls(
            QueueJobType(fields["kind"]),
            int(fields["scan_run_id"]),
            None if job_id is None else int(job_id),
        )

    def to_json(self) -> str:
        document = {
            "kind": self.kind.value,
            "scan_run_id": self.scan_run_id,
            "scan_job_id": self.scan_job_id,
        }
        return json.dumps(document, separators=(",", ":"))


def _connection() -> redis.Redis:
    return redis.Redis.from_url(settings.redis_url, decode_responses=True)


def _publish(queue: str, message: ScanJobMessage) -> bool:
    """Append a message to a queue; reports ``False`` when queueing is off."""
    if not settings.queue_enabled:
        return False
    _connection().rpush(queue, message.to_json())
    return True


def _take(queue: str, timeout: int) -> ScanJobMessage | None:
    """Wait up to ``timeout`` seconds for the next message on a queue."""
    entry = _connection().blpop(queue, timeout=timeout)
    if not entry:
        return None
    _queue_name, body = entry
    return ScanJobMessage.from_json(body)


def pop_job(timeout: int = 5) -> ScanJobMessage | None:
    return _take(SCAN_QUEUE_KEY, timeout)


def pop_dast_job(timeout: int = 5) -> ScanJobMessage | None:
    return _take(settings.dast_queue_key, timeout)


def enqueue_job(message: ScanJobMessage) -> bool:
    return _publish(SCAN_QUEUE_KEY, message)


def enqueue_prepare(scan_run_id: int) -> bool:
    return enqueue_job(ScanJobMessage(QueueJobType.PREPARE_SCAN, scan_run_id))


def enqueue_tool(scan_run_id: int, scan_job_id: int) -> bool:
    return enqueue_job(ScanJobMessage(QueueJobType.RUN_TOOL, scan_run_id, scan_job_id))


def enqueue_dast(scan_run_id: int, scan_job_id: int) -> bool:
    return _publish(
        settings.dast_queue_key,
        ScanJobMessage(QueueJobType.RUN_DAST, scan_run_id, scan_job_id),
    )
