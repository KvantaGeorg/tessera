"""Small JSON-shaping helpers shared by the route modules."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from tessera.store.schema import Finding

# Finding columns copied into responses unchanged, in output order.
_FINDING_PASSTHROUGH = (
    "tool",
    "rule_id",
    "title",
    "description",
    "severity",
    "confidence",
    "status",
    "owasp_category",
    "cwe",
    "file_path",
    "line_start",
    "line_end",
    "evidence",
    "remediation",
)


def iso(moment: datetime | None) -> str | None:
    """ISO-8601 text for a timestamp, or ``None`` when it was never set."""
    return moment.isoformat() if moment else None


def finding_columns(finding: Finding) -> dict[str, Any]:
    """The descriptive part of a finding, from tool name to commit range."""
    body = {name: getattr(finding, name) for name in _FINDING_PASSTHROUGH}
    body["references"] = finding.references_json
    body["fingerprint"] = finding.fingerprint
    body["first_seen_commit"] = finding.first_seen_commit
    body["last_seen_commit"] = finding.last_seen_commit
    return body


def finding_timestamps(finding: Finding) -> dict[str, str | None]:
    return {
        "created_at": iso(finding.created_at),
        "updated_at": iso(finding.updated_at),
    }
