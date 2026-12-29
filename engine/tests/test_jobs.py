"""Queue messages survive serialisation."""

from tessera.pipeline.jobs import ScanJobMessage
from tessera.store.kinds import QueueJobType


def test_tool_message_is_unchanged_after_a_json_round_trip():
    sent = ScanJobMessage(kind=QueueJobType.RUN_TOOL, scan_run_id=12, scan_job_id=34)

    assert ScanJobMessage.from_json(sent.to_json()) == sent


def test_prepare_message_serialises_its_absent_job_id_explicitly():
    wire = ScanJobMessage(kind=QueueJobType.PREPARE_SCAN, scan_run_id=12).to_json()

    assert "scan_job_id" in wire
    assert ScanJobMessage.from_json(wire).scan_job_id is None
