"""Fold raw scanner findings into issues, one per underlying problem.

Scanners overlap. A sandbox attack and several static rules can all point at
the same line; a missing response header is reported once per URL; a single
outdated package can carry a handful of CVEs. Showing each report separately
buries the real work, so related findings are collected under one issue and
the best-evidenced one represents it. Grouping only changes presentation:
every finding is still listed as a member of exactly one issue.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Callable

from tessera.store.schema import Finding, FindingInsight
from tessera.triage.cvss import for_finding
from tessera.triage.ranking import priority_for

# How far apart (in lines) two reports may be and still count as the same spot.
_NEARBY_LINES = 3
_STILL_OPEN = {"open", "reopened"}
_MAX_LISTED_LOCATIONS = 12
_SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")

# Bug class slug -> (display name, CWE numbers that all mean this class).
_BUG_CLASSES: dict[str, tuple[str, tuple[str, ...]]] = {
    "sqli": ("SQL injection", ("89",)),
    "cmdi": ("Command injection", ("78", "77")),
    "ssrf": ("Server-side request forgery", ("918",)),
    "xss": ("Cross-site scripting", ("79", "80")),
    "traversal": ("Path traversal", ("22", "23")),
    "open_redirect": ("Open redirect", ("601",)),
    "ssti": ("Server-side template injection", ("1336",)),
    "crlf": ("CRLF injection", ("93",)),
}
_CLASS_OF_CWE = {
    number: slug for slug, (_, numbers) in _BUG_CLASSES.items() for number in numbers
}

_CWE_DIGITS = re.compile(r"CWE-?(\d+)", re.IGNORECASE)
_UPGRADE_ADVICE = re.compile(r"Upgrade (\S+) from (\S+)")
_SENTENCE_BREAK = re.compile(r"(?<=[.!?])\s")


def _severity_weight(severity: str) -> int:
    return _SEVERITY_ORDER.index(severity) if severity in _SEVERITY_ORDER else 0


@dataclass
class Member:
    finding: Finding
    insight: FindingInsight | None
    priority: dict[str, Any]

    @property
    def is_proven(self) -> bool:
        return bool(self.insight and self.insight.proof_json)


@dataclass
class Issue:
    key: str
    category: str
    members: list[Member] = field(default_factory=list)
    title: str = ""
    extra_locations: list[str] = field(default_factory=list)

    @property
    def primary(self) -> Member:
        """The member that speaks for the issue: proven first, then by priority."""

        def strength(member: Member) -> tuple[bool, Any, int]:
            return (
                member.is_proven,
                member.priority["score"],
                _severity_weight(member.finding.severity),
            )

        return max(self.members, key=strength)


# --------------------------------------------------------------------------
# Building issues
# --------------------------------------------------------------------------


def build_issues(rows: list[tuple[Finding, FindingInsight | None]]) -> list[Issue]:
    members = [
        Member(finding, insight, priority_for(finding, insight)) for finding, insight in rows
    ]
    static_hits = [member for member in members if member.finding.tool == "semgrep"]
    claimed: set[int] = set()

    issues = _attack_issues(members, static_hits, claimed)
    issues += _static_issues(static_hits, claimed)
    # A runtime rule that fires on many URLs is one issue listing all of them.
    issues += _one_issue_per(
        members,
        claimed,
        tool="zap",
        bucket_of=lambda finding: finding.rule_id,
        open_issue=lambda rule, finding: Issue(_issue_key("zap", rule), _category_of(finding)),
    )
    # All CVEs of one package version are fixed by the same upgrade.
    issues += _one_issue_per(
        members,
        claimed,
        tool="trivy",
        bucket_of=lambda finding: _package_label(finding) or finding.rule_id,
        open_issue=lambda package, _finding: Issue(_issue_key("dep", package), "dependency"),
    )
    # Whatever is left (secrets, tools without a grouping rule) stands alone.
    for member in members:
        found = member.finding
        if found.id not in claimed:
            claimed.add(found.id)
            issues.append(Issue(_issue_key("one", found.id), _category_of(found), [member]))

    for issue in issues:
        issue.title = issue.title or _title_for(issue)
    return issues


def _attack_issues(
    members: list[Member], static_hits: list[Member], claimed: set[int]
) -> list[Issue]:
    """One issue per proven attack, pulling in static reports of the same bug."""
    issues: list[Issue] = []
    for attack in members:
        found = attack.finding
        if found.tool != "tessera-attack":
            continue
        claimed.add(found.id)
        issue = Issue(_issue_key("exploit", found.id), "exploit", [attack], title=found.title)
        issues.append(issue)

        bug_class = _bug_class(found)
        if not bug_class:
            continue
        attack_spot = _spot(attack)
        attacked_route = (attack.insight.proof_json or {}).get("endpoint") if attack.insight else None
        for hit in static_hits:
            if hit.finding.id in claimed or _bug_class(hit.finding) != bug_class:
                continue
            hits_attacked_route = bool(attacked_route) and _route_label(hit) == attacked_route
            if _same_spot(attack_spot, _spot(hit)) or hits_attacked_route:
                issue.members.append(hit)
                claimed.add(hit.finding.id)
    return issues


def _static_issues(static_hits: list[Member], claimed: set[int]) -> list[Issue]:
    """Merge leftover static reports of one kind that sit next to each other."""
    issues: list[Issue] = []
    for hit in static_hits:
        if hit.finding.id in claimed:
            continue
        kind, spot = _static_kind(hit.finding), _spot(hit)
        home = next(
            (
                issue
                for issue in issues
                if _static_kind(issue.members[0].finding) == kind
                and _same_spot(_spot(issue.members[0]), spot)
            ),
            None,
        )
        if home is None:
            home = Issue(_issue_key("code", kind, spot), "code")
            issues.append(home)
        home.members.append(hit)
        claimed.add(hit.finding.id)
    return issues


def _one_issue_per(
    members: list[Member],
    claimed: set[int],
    *,
    tool: str,
    bucket_of: Callable[[Finding], str],
    open_issue: Callable[[str, Finding], Issue],
) -> list[Issue]:
    """Bucket one tool's unclaimed findings; issues keep first-seen order."""
    buckets: dict[str, Issue] = {}
    for member in members:
        found = member.finding
        if found.tool != tool or found.id in claimed:
            continue
        name = bucket_of(found)
        if name not in buckets:
            buckets[name] = open_issue(name, found)
        buckets[name].members.append(member)
        claimed.add(found.id)
    return list(buckets.values())


def _title_for(issue: Issue) -> str:
    lead = issue.primary.finding
    if len(issue.members) > 1:
        if issue.category == "dependency":
            package = _package_label(lead) or "Dependency"
            return f"{package} has {len(issue.members)} known vulnerabilities"
        bug_class = _bug_class(lead)
        if issue.category == "code" and bug_class:
            return f"{_BUG_CLASSES[bug_class][0]} risk in {lead.file_path}"
    return human_title(lead)


def human_title(finding: Finding) -> str:
    """Give a finding a title a person can read.

    Semgrep titles are often bare dotted rule ids. For those, the first
    sentence of the description is used (shortened if long); failing that, the
    last segment of the rule id is turned into words.
    """
    title = (finding.title or "").strip()
    looks_like_rule_id = "." in title and " " not in title
    if finding.tool != "semgrep" or not looks_like_rule_id:
        return title or finding.rule_id

    opening = _SENTENCE_BREAK.split((finding.description or "").strip(), maxsplit=1)[0].strip()
    if not opening:
        tail = title.rsplit(".", 1)[-1]
        return tail.replace("-", " ").replace("_", " ").capitalize()
    if len(opening) > 110:
        return opening[:107].rstrip() + "…"
    return opening


# --------------------------------------------------------------------------
# Reading facts off findings
# --------------------------------------------------------------------------


def _issue_key(*parts: object) -> str:
    joined = "|".join(map(str, parts))
    return hashlib.sha1(joined.encode()).hexdigest()[:16]


def _category_of(finding: Finding) -> str:
    if finding.tool == "zap":
        return "runtime" if finding.severity in {"high", "critical"} else "hardening"
    by_tool = {"tessera-attack": "exploit", "gitleaks": "secret", "trivy": "dependency"}
    return by_tool.get(finding.tool, "code")


def _cwe_digits(finding: Finding) -> str | None:
    found = _CWE_DIGITS.search(finding.cwe or "")
    return found.group(1) if found else None


def _bug_class(finding: Finding) -> str | None:
    return _CLASS_OF_CWE.get(_cwe_digits(finding) or "")


def _static_kind(finding: Finding) -> str:
    """The most general label available for telling static reports apart."""
    return _bug_class(finding) or _cwe_digits(finding) or finding.rule_id


def _package_label(finding: Finding) -> str | None:
    """'name version' taken from Trivy's upgrade advice."""
    advice = _UPGRADE_ADVICE.match(finding.remediation or "")
    return f"{advice.group(1)} {advice.group(2)}" if advice else None


def _path_step(member: Member, kind: str) -> dict[str, Any] | None:
    trail = (member.insight.attack_path_json if member.insight else None) or []
    for step in trail:
        if step.get("kind") == kind:
            return step
    return None


def _route_label(member: Member) -> str | None:
    """The 'METHOD /path' a finding's attack path enters through, if any."""
    entry = _path_step(member, "entry")
    if not entry:
        return None
    return str(entry.get("label", "")).removeprefix("Reachable at ").strip() or None


def _spot(member: Member) -> tuple[str, int] | None:
    """(file, line) of the dangerous code, from the best source available."""
    sink = _path_step(member, "sink")
    if sink and sink.get("file") and sink.get("line"):
        return str(sink["file"]), int(sink["line"])
    snippet = member.insight.code_snippet_json if member.insight else None
    if snippet:
        return str(snippet.get("file")), int(snippet.get("highlight_start") or 0)
    found = member.finding
    if found.file_path and found.line_start:
        return found.file_path, found.line_start
    return None


def _same_spot(first: tuple[str, int] | None, second: tuple[str, int] | None) -> bool:
    if not first or not second:
        return False
    return first[0] == second[0] and abs(first[1] - second[1]) <= _NEARBY_LINES


# --------------------------------------------------------------------------
# Serialising
# --------------------------------------------------------------------------


def _member_dict(member: Member) -> dict[str, Any]:
    found = member.finding
    where = found.file_path or "runtime"
    if found.line_start:
        where = f"{where}:{found.line_start}"
    score, vector = for_finding(found, member.insight)
    return {
        "id": found.id,
        "tool": found.tool,
        "rule_id": found.rule_id,
        "title": human_title(found),
        "severity": found.severity,
        "cvss_score": score,
        "cvss_vector": vector,
        "location": where,
        "status": found.status,
    }


def issue_dict(issue: Issue) -> dict[str, Any]:
    lead = issue.primary
    members = issue.members
    entries = [_member_dict(member) for member in members]
    proven = any(member.is_proven for member in members)
    tools = sorted({member.finding.tool for member in members})

    priority = {
        "score": max(member.priority["score"] for member in members),
        "level": lead.priority["level"],
        "reasons": list(lead.priority["reasons"]),
    }
    if proven and not lead.is_proven:
        priority["score"] = max(priority["score"], 75)
        priority["level"] = "urgent"
    if len(members) > 1:
        priority["reasons"].append(f"Reported {len(members)} times by {', '.join(tools)}")

    # dict.fromkeys drops repeats while keeping first-seen order.
    locations = list(dict.fromkeys(entry["location"] for entry in entries))
    scored = [entry for entry in entries if entry["cvss_score"] is not None]
    worst = max(scored, key=lambda entry: entry["cvss_score"]) if scored else {}
    verification = (lead.insight.verification_json if lead.insight else None) or {}
    any_open = any(member.finding.status in _STILL_OPEN for member in members)

    return {
        "key": issue.key,
        "title": issue.title,
        "category": issue.category,
        "severity": max((member.finding.severity for member in members), key=_severity_weight),
        "cvss_score": worst.get("cvss_score"),
        "cvss_vector": worst.get("cvss_vector"),
        "priority": priority,
        "proven": proven,
        "fix_verified": verification.get("status") == "fixed_verified",
        "status": "open" if any_open else lead.finding.status,
        "primary_finding_id": lead.finding.id,
        "cwe": lead.finding.cwe,
        "locations": locations[:_MAX_LISTED_LOCATIONS],
        "location_count": len(locations),
        "tools": tools,
        "members": entries,
    }


def summarize(issues: list[dict[str, Any]]) -> dict[str, int]:
    """Headline counts for a list of serialised issues.

    Hardening advice is counted on its own and never as an actionable issue.
    """
    hardening = [issue for issue in issues if issue["category"] == "hardening"]
    actionable = [
        issue
        for issue in issues
        if issue["category"] != "hardening" and issue["status"] in _STILL_OPEN
    ]
    return {
        "issues": len(actionable),
        "proven": sum(bool(issue["proven"]) for issue in actionable),
        "urgent": sum(issue["priority"]["level"] == "urgent" for issue in actionable),
        "hardening": len(hardening),
        "raw_findings": sum(len(issue["members"]) for issue in issues),
    }
