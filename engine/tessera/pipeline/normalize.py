"""Turns a ZAP JSON report into Tessera findings."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlparse

from tessera.pipeline.tools import ScannerFinding
from tessera.triage.severity import normalize_confidence

# First word of ZAP's "riskdesc" (e.g. "High (Medium)") -> Tessera severity.
_RISK_TO_SEVERITY = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
    "informational": "info",
}
_CONFIRMED_LABELS = frozenset({"confirmed", "user confirmed"})
# ZAP tags look like "OWASP_2021_A03"; Tessera writes the category as "A03:2021".
_OWASP_TAG_PATTERN = re.compile(r"OWASP_(?P<year>\d{4})_A(?P<rank>\d{2})", re.IGNORECASE)


def normalize_zap_report(data: dict[str, Any], base_url: str) -> list[ScannerFinding]:
    """One finding per alert instance, in report order."""
    findings: list[ScannerFinding] = []
    for site in (data or {}).get("site", []):
        origin = site.get("@name") or base_url
        for alert in site.get("alerts", []):
            findings.extend(_alert_findings(alert, origin))
    return findings


def _alert_findings(alert: dict[str, Any], origin: str) -> Iterator[ScannerFinding]:
    """Expand an alert into its instances; an alert without any still yields one."""
    cwe_number = alert.get("cweid")
    shared = {
        "tool": "zap",
        "rule_id": "zap-" + str(alert.get("pluginid") or "alert"),
        "title": str(alert.get("alert") or "ZAP finding"),
        "description": str(alert.get("desc") or ""),
        "severity": _severity_from_risk(alert.get("riskdesc")),
        "confidence": _confidence_level(alert.get("confidence")),
        "cwe": f"CWE-{cwe_number}" if cwe_number else None,
        "owasp_category": _owasp_category(alert.get("tags")),
        "remediation": str(alert.get("solution") or ""),
    }
    links = str(alert.get("reference") or "").split()

    for instance in alert.get("instances") or [{}]:
        url = instance.get("uri") or origin
        yield ScannerFinding(
            **shared,
            file_path=urlparse(url or "").path or "/",
            evidence=_request_summary(instance, url),
            references=list(links),
        )


def _request_summary(instance: dict[str, Any], url: str) -> str:
    """Describe the request that raised the alert, e.g. ``GET /x parameter=id``."""
    pieces = [str(instance.get("method") or "GET"), str(url)]
    for label, key in (("parameter", "param"), ("evidence", "evidence")):
        value = instance.get(key)
        if value:
            pieces.append(f"{label}={value}")
    return " ".join(pieces)


def _severity_from_risk(riskdesc: str | None) -> str:
    words = (riskdesc or "").strip().split(" ", 1)
    return _RISK_TO_SEVERITY.get(words[0].lower(), "medium")


def _confidence_level(label: str | None) -> str:
    cleaned = (label or "").strip().lower()
    if cleaned in _CONFIRMED_LABELS:
        return "high"
    return normalize_confidence(cleaned, default="medium")


def _owasp_category(tags: Any) -> str | None:
    for tag in tags or []:
        found = _OWASP_TAG_PATTERN.search(str(tag))
        if found:
            return f"A{found['rank']}:{found['year']}"
    return None
