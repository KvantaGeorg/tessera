"""Decide how urgently a finding needs attention.

Scanner severity is only the starting point. Evidence gathered afterwards (a
working sandbox attack, a traced path from user input, whether a vulnerable
package is even imported) moves the score up or down, and each adjustment
leaves a human-readable reason behind.
"""

from __future__ import annotations

from typing import Any

from tessera.store.schema import Finding, FindingInsight

_BASE_POINTS = {"critical": 40, "high": 30, "medium": 15, "low": 5, "info": 0}
_UNKNOWN_SEVERITY_POINTS = 5
# Lowest score for each level, checked from the top down.
_LEVEL_FLOORS = (("urgent", 70), ("high", 45), ("medium", 20))
_DISMISSED = {"false_positive", "accepted_risk", "resolved"}
_DISMISSED_CAP = 5


def insight_dict(insight: FindingInsight | None) -> dict[str, Any] | None:
    if insight is None:
        return None
    names = ("code_snippet", "remediation", "attack_path", "proof", "reachability", "verification")
    return {name: getattr(insight, f"{name}_json") for name in names}


def _level_for(score: int) -> str:
    return next((name for name, floor in _LEVEL_FLOORS if score >= floor), "low")


def priority_for(finding: Finding, insight: FindingInsight | None) -> dict[str, Any]:
    evidence = {
        name: getattr(insight, f"{name}_json") if insight else None
        for name in ("proof", "attack_path", "reachability", "verification")
    }
    points = _BASE_POINTS.get(finding.severity, _UNKNOWN_SEVERITY_POINTS)
    why = [f"{finding.severity.capitalize()} severity"]

    def adjust(delta: int, reason: str | None = None) -> None:
        nonlocal points
        points += delta
        if reason is not None:
            why.append(reason)

    if evidence["proof"]:
        adjust(45, "Proven by a live attack in the sandbox")

    trail = evidence["attack_path"]
    if trail:
        entries = [step for step in trail if step.get("kind") == "entry"]
        adjust(15, entries[0]["label"] if entries else "User input reaches this code")

    if finding.tool == "gitleaks":
        adjust(10, "Secret committed to the repository")

    usage = evidence["reachability"]
    if usage is not None:
        package = usage.get("package")
        if usage.get("imported"):
            adjust(5, f"{package} is imported by the code")
        else:
            adjust(-20, f"{package} is not imported anywhere")

    if finding.confidence == "low":
        adjust(-10)
    if finding.tool == "zap" and finding.severity in {"low", "info"}:
        adjust(-5)

    recheck = evidence["verification"]
    if recheck and recheck.get("status") == "fixed_verified":
        # A verified fix overrides everything said so far.
        points, why = 0, ["Fix verified: the attack no longer works"]
    if not recheck and finding.status in _DISMISSED:
        points = min(points, _DISMISSED_CAP)

    points = min(max(points, 0), 100)
    return {"score": points, "level": _level_for(points), "reasons": why}
