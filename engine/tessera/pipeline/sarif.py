"""SARIF 2.1.0 export, for GitHub code scanning and other viewers."""

from __future__ import annotations

from typing import Any, Iterable

_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_SCORES = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def build_sarif(findings: Iterable[Any], *, commit_sha: str | None = None) -> dict[str, Any]:
    runs: dict[str, dict[str, Any]] = {}
    for finding in findings:
        run = runs.setdefault(
            finding.tool,
            {
                "tool": {"driver": {"name": f"Tessera / {finding.tool}", "rules": []}},
                "results": [],
                "_rules": set(),
            },
        )
        if commit_sha:
            run["versionControlProvenance"] = [{"revisionId": commit_sha}]
        severity = str(finding.severity or "medium").lower()
        if finding.rule_id not in run["_rules"]:
            run["_rules"].add(finding.rule_id)
            rule: dict[str, Any] = {
                "id": finding.rule_id,
                "shortDescription": {"text": finding.title},
                "properties": {"security-severity": _SCORES.get(severity, "5.5")},
            }
            if finding.description:
                rule["fullDescription"] = {"text": finding.description}
            if finding.remediation:
                rule["help"] = {"text": finding.remediation}
            if finding.cwe:
                rule["properties"]["tags"] = ["security", str(finding.cwe)]
            run["tool"]["driver"]["rules"].append(rule)
        result: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": _LEVELS.get(severity, "warning"),
            "message": {"text": finding.title},
            "partialFingerprints": {"tesseraFingerprint": finding.fingerprint},
        }
        if finding.file_path:
            location: dict[str, Any] = {"artifactLocation": {"uri": finding.file_path}}
            if finding.line_start:
                location["region"] = {
                    "startLine": finding.line_start,
                    "endLine": finding.line_end or finding.line_start,
                }
            result["locations"] = [{"physicalLocation": location}]
        run["results"].append(result)
    for run in runs.values():
        run.pop("_rules")
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": list(runs.values()),
    }
