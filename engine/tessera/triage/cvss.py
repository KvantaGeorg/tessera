"""CVSS 3.1 base scores worked out per finding.

A score here is never looked up from a fixed table of bug classes. Each of the
eight base metrics is chosen from what is known about the individual finding
(which tool reported it, its rule, CWE, confidence, location, sandbox proof,
attack path, dependency reachability and code snippet) and the score is then
computed from the resulting vector with the standard 3.1 formula.

The one exception is Trivy: it ships a CVSS 3.x vector for every CVE, and that
vector wins over anything inferred. The vector is always returned alongside the
score so a reader can check how the number came about.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from functools import cached_property
from types import SimpleNamespace
from typing import Any

CVSS_VERSION = "3.1"

_VECTOR_PREFIX = re.compile(r"^CVSS:3\.[01]/")
_BASE_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

# Numeric weights from the CVSS 3.1 specification.
_IMPACT_WEIGHT = {"H": 0.56, "L": 0.22, "N": 0.0}
_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": _IMPACT_WEIGHT,
    "I": _IMPACT_WEIGHT,
    "A": _IMPACT_WEIGHT,
}
_PRIVILEGE_WEIGHT = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.5},
}

# Impact triples are written as three letters: confidentiality, integrity,
# availability.
_NO_IMPACT = "NNN"
_IMPACT_BY_SEVERITY = {"critical": "HHN", "high": "HHN", "medium": "LLN", "low": "LNN"}
_IMPACT_BY_TECHNIQUE = (
    (("os command", "command injection"), "HHH"),
    (("path traversal",), "HNN"),
    (("server-side request forgery", "ssrf"), "HNN"),
    (("sql injection",), "HNN"),
    (("cross-site scripting", "xss"), "LLN"),
    (("server-side template injection",), "HHH"),
    (("open redirect",), "LNN"),
    (("crlf", "response splitting"), "LNN"),
)
_IMPACT_BY_CWE = (
    ({"78", "77", "1336", "94"}, "HHH"),
    ({"89", "22", "23", "918", "200"}, "HNN"),
    ({"79", "80", "352"}, "LLN"),
    ({"93", "113", "601", "693", "1021", "319", "614", "1004"}, "LNN"),
)

_ALWAYS_REMOTE_TOOLS = {"zap", "tessera-attack", "tessera-dast", "gitleaks"}
_HARD_TO_EXPLOIT = ("boolean", "blind", "time", "race", "conditional")
_NEEDS_A_VICTIM_CWES = {"79", "80", "352", "601"}
_NEEDS_A_VICTIM_WORDS = ("cross-site scripting", "xss", "csrf", "clickjacking", "open redirect")
_THROWAWAY_SECRET_WORDS = ("fake", "test", "example", "demo", "placeholder", "dummy", "sample")
_TRIVY_SOURCES = ("nvd", "redhat", "ghsa", "bitnami")

_CWE_ID = re.compile(r"CWE-?(\d+)", re.IGNORECASE)
_HTTP_LINE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD)\s+/", re.IGNORECASE)
_ADMIN_WORDS = re.compile(r"\badmin\b|admin_required|is_admin|role\s*==\s*['\"]admin", re.IGNORECASE)
_LOGIN_WORDS = re.compile(
    r"login_required|requires_auth|current_user|is_authenticated|authenticated|"
    r"authorization|bearer|session\[|session\.get|admin_required|"
    r"@login|api[_-]?key|access[_-]?token",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class CvssContext:
    tool: str
    rule_id: str
    title: str = ""
    description: str = ""
    severity: str = "medium"
    confidence: str = "medium"
    file_path: str | None = None
    cwe: str | None = None
    evidence: str | None = None
    proof: dict[str, Any] | None = None
    attack_path: list[dict[str, Any]] | None = None
    reachability: dict[str, Any] | None = None
    code_snippet: dict[str, Any] | None = None
    supplied_score: float | None = None
    supplied_vector: str | None = None


@dataclass(frozen=True)
class CvssResult:
    score: float | None
    vector: str | None
    source: str
    rationale: str


# --------------------------------------------------------------------------
# Entry points
# --------------------------------------------------------------------------


def is_cvss_vector(value: str | None) -> bool:
    return bool(value and _VECTOR_PREFIX.match(value))


def parse_trivy_cvss(value: Any) -> tuple[float | None, str | None]:
    """Return the first complete (score, vector) pair from Trivy's CVSS map.

    Trivy keys the map by data source; sources are tried in a fixed order of
    preference.
    """
    if isinstance(value, dict):
        for entry in map(value.get, _TRIVY_SOURCES):
            if not isinstance(entry, dict):
                continue
            v3_score, v3_vector = entry.get("V3Score"), entry.get("V3Vector")
            if v3_score is not None and v3_vector:
                return round(float(v3_score), 1), str(v3_vector)
    return None, None


def for_finding(finding: Any, insight: Any | None = None) -> tuple[float | None, str | None]:
    outcome = evaluate(context_for(finding, insight))
    return outcome.score, outcome.vector


def for_scanner_finding(finding: Any) -> tuple[float | None, str | None]:
    return for_finding(finding)


def for_values(**values: Any) -> dict[str, Any]:
    outcome = evaluate(context_for(SimpleNamespace(**values)))
    return {
        "score": outcome.score,
        "vector": outcome.vector,
        "version": CVSS_VERSION,
        "source": outcome.source,
        "rationale": outcome.rationale,
    }


def context_for(
    finding: Any,
    insight: Any | None = None,
) -> CvssContext:
    """Collect what the scorer needs from a ScannerFinding or a stored Finding.

    Evidence missing on the finding itself falls back to the matching
    ``*_json`` column of its insight row, when one is given.
    """

    def evidence_of(name: str, expected: type) -> Any:
        found = getattr(finding, name, None)
        if insight is not None:
            found = found or getattr(insight, f"{name}_json", None)
        return found if isinstance(found, expected) else None

    def text_of(name: str, fallback: str = "") -> str:
        return getattr(finding, name, fallback) or fallback

    return CvssContext(
        tool=getattr(finding, "tool", ""),
        rule_id=getattr(finding, "rule_id", ""),
        title=text_of("title"),
        description=text_of("description"),
        severity=text_of("severity", "medium"),
        confidence=text_of("confidence", "medium"),
        file_path=getattr(finding, "file_path", None),
        cwe=getattr(finding, "cwe", None),
        evidence=getattr(finding, "evidence", None),
        proof=evidence_of("proof", dict),
        attack_path=evidence_of("attack_path", list),
        reachability=evidence_of("reachability", dict),
        code_snippet=evidence_of("code_snippet", dict),
        supplied_score=getattr(finding, "cvss_score", None),
        supplied_vector=getattr(finding, "cvss_vector", None),
    )


def evaluate(context: CvssContext) -> CvssResult:
    """Score one finding, preferring a scanner-supplied vector over inference."""
    if (context.severity or "").lower() == "info":
        return CvssResult(None, None, "information", "Informational findings are not scored")

    from_scanner = _trivy_vector_result(context)
    if from_scanner is not None:
        return from_scanner

    signals = _Signals(context)
    conf, integ, avail = signals.impact()
    if conf + integ + avail == _NO_IMPACT:
        return CvssResult(None, None, "no-impact", "The finding has no modeled impact")

    remote = signals.is_remote()
    complexity = signals.attack_complexity()
    privileges = signals.privileges_required()
    interaction = signals.user_interaction()
    scope = signals.scope()
    vector = _format_vector(
        {
            "AV": "N" if remote else "L",
            "AC": complexity,
            "PR": privileges,
            "UI": interaction,
            "S": scope,
            "C": conf,
            "I": integ,
            "A": avail,
        }
    )
    explanation = ", ".join(
        (
            f"Derived from {context.tool} finding: remote={'yes' if remote else 'no'}",
            f"complexity={complexity}",
            f"privileges={privileges}",
            f"interaction={interaction}",
            f"scope={scope}",
            f"impact={conf}/{integ}/{avail}",
        )
    )
    return CvssResult(base_score(vector), vector, "contextual", explanation)


def base_score(vector: str) -> float:
    """Apply the CVSS 3.1 base formula to a full vector string."""
    letters = _split_vector(vector)
    if letters is None:
        raise ValueError(f"Incomplete CVSS vector: {vector}")
    scope = letters["S"]
    if scope not in _PRIVILEGE_WEIGHT:
        raise ValueError(f"Unsupported CVSS scope: {scope}")

    tables = {**_WEIGHTS, "PR": _PRIVILEGE_WEIGHT[scope]}
    weight: dict[str, float] = {}
    for metric in _BASE_METRICS:
        if metric == "S":
            continue
        try:
            weight[metric] = tables[metric][letters[metric]]
        except KeyError as exc:
            raise ValueError(f"Unsupported CVSS metric in {vector}: {exc}") from exc

    scope_changed = scope == "C"
    impact_base = 1 - (1 - weight["C"]) * (1 - weight["I"]) * (1 - weight["A"])
    if scope_changed:
        impact = 7.52 * (impact_base - 0.029) - 3.25 * (impact_base - 0.02) ** 15
    else:
        impact = 6.42 * impact_base
    if impact <= 0:
        return 0.0

    exploitability = 8.22 * weight["AV"] * weight["AC"] * weight["PR"] * weight["UI"]
    total = impact + exploitability
    if scope_changed:
        total *= 1.08
    return _ceil_one_decimal(min(total, 10))


# --------------------------------------------------------------------------
# Vector helpers
# --------------------------------------------------------------------------


def _ceil_one_decimal(number: float) -> float:
    """The specification's "Roundup": smallest one-decimal value >= number."""
    return math.ceil(round(number, 6) * 10) / 10


def _split_vector(vector: str | None) -> dict[str, str] | None:
    """Map metric name to its letter, or None unless all base metrics are present."""
    if not is_cvss_vector(vector):
        return None
    letters = dict(
        chunk.split(":", 1) for chunk in vector.split("/") if ":" in chunk
    )
    if all(metric in letters for metric in _BASE_METRICS):
        return letters
    return None


def _format_vector(letters: dict[str, str]) -> str:
    body = "/".join(f"{metric}:{letters[metric]}" for metric in _BASE_METRICS)
    return f"CVSS:3.1/{body}"


def _trivy_vector_result(context: CvssContext) -> CvssResult | None:
    """Use the per-CVE vector Trivy reported, if it is a complete 3.x vector.

    Only the vector is trusted. The score is recomputed from it so the two can
    never disagree.
    """
    if context.tool != "trivy" or not context.supplied_vector:
        return None
    letters = _split_vector(context.supplied_vector)
    if letters is None:
        return None
    normalized = _format_vector(letters)
    return CvssResult(
        base_score(normalized),
        normalized,
        "scanner",
        "CVSS vector supplied by Trivy for this CVE",
    )


# --------------------------------------------------------------------------
# Metric inference
# --------------------------------------------------------------------------


def _as_json(value: Any) -> str:
    if value is None:
        return ""
    try:
        return json.dumps(value, default=str)
    except (TypeError, ValueError):
        return str(value)


def _mentions(haystack: str, needles: tuple[str, ...]) -> bool:
    return any(needle in haystack for needle in needles)


class _Signals:
    """Facts read off one finding, each computed once and shared by the metrics."""

    def __init__(self, context: CvssContext) -> None:
        self.ctx = context

    @cached_property
    def haystack(self) -> str:
        """Everything textual about the finding, lower-cased, for keyword checks."""
        ctx = self.ctx
        snippet = ctx.code_snippet if isinstance(ctx.code_snippet, dict) else {}
        snippet_code = " ".join(
            str(row.get("text") or "")
            for row in snippet.get("lines") or []
            if isinstance(row, dict)
        )
        pieces = (
            ctx.rule_id or "",
            ctx.title or "",
            ctx.description or "",
            ctx.evidence or "",
            ctx.cwe or "",
            _as_json(ctx.proof),
            _as_json(ctx.attack_path),
            _as_json(ctx.reachability),
            snippet_code,
        )
        return " ".join(pieces).lower()

    @cached_property
    def cwes(self) -> set[str]:
        ctx = self.ctx
        return {
            number
            for field_text in (ctx.cwe, ctx.title, ctx.description)
            for number in _CWE_ID.findall(field_text or "")
        }

    @cached_property
    def technique(self) -> str:
        proof = self.ctx.proof
        return str(proof.get("technique") or "").lower() if isinstance(proof, dict) else ""

    @cached_property
    def proof_steps(self) -> list[dict[str, Any]]:
        proof = self.ctx.proof
        if not isinstance(proof, dict):
            return []
        return [item for item in proof.get("steps") or [] if isinstance(item, dict)]

    @cached_property
    def speaks_http(self) -> bool:
        return bool(_HTTP_LINE.search(self.haystack))

    @cached_property
    def route(self) -> str | None:
        """Where the finding is reachable over HTTP, as precisely as is known."""
        ctx = self.ctx
        if isinstance(ctx.proof, dict) and ctx.proof.get("endpoint"):
            return str(ctx.proof["endpoint"])
        for hop in ctx.attack_path or []:
            if not isinstance(hop, dict) or hop.get("kind") != "entry":
                continue
            entry_label = str(hop.get("label") or "")
            if entry_label:
                return entry_label.removeprefix("Reachable at ").strip()
        if ctx.file_path and ctx.file_path.startswith("/"):
            return ctx.file_path
        return "http" if self.speaks_http else None

    def is_remote(self) -> bool:
        ctx = self.ctx
        if ctx.proof or self.route or ctx.tool in _ALWAYS_REMOTE_TOOLS:
            return True
        if ctx.tool == "trivy":
            # A vulnerable dependency is only network-reachable if the code imports it.
            reach = ctx.reachability or {}
            return isinstance(reach, dict) and bool(reach.get("imported"))
        return self.speaks_http

    def attack_complexity(self) -> str:
        ctx = self.ctx
        unproven_static_hit = (
            ctx.proof is None and ctx.tool in {"semgrep", "zap"} and not self.route
        )
        hard = (
            _mentions(self.technique, _HARD_TO_EXPLOIT)
            or (ctx.confidence or "").lower() == "low"
            or unproven_static_hit
        )
        return "H" if hard else "L"

    def privileges_required(self) -> str:
        if _ADMIN_WORDS.search(self.haystack):
            return "H"
        return "L" if _LOGIN_WORDS.search(self.haystack) else "N"

    def user_interaction(self) -> str:
        needs_victim = bool(self.cwes & _NEEDS_A_VICTIM_CWES) or _mentions(
            self.haystack, _NEEDS_A_VICTIM_WORDS
        )
        return "R" if needs_victim else "N"

    def scope(self) -> str:
        looks_like_ssrf = "server-side request forgery" in self.technique or "ssrf" in self.haystack
        if looks_like_ssrf and self.ctx.proof and self._reached_canary():
            return "C"
        if "cross-site scripting" in self.technique or self.cwes & {"79", "80"}:
            return "C"
        return "U"

    def _reached_canary(self) -> bool:
        return any(
            "canary" in str(item.get("label", "")).lower() for item in self.proof_steps
        )

    def impact(self) -> str:
        """Pick the C/I/A triple from the most specific evidence available."""
        ctx = self.ctx
        if ctx.tool == "gitleaks" or _mentions(self.haystack, ("secret", "credential")):
            # A placeholder credential leaks little; a real one opens the door.
            return "LLN" if _mentions(self.haystack, _THROWAWAY_SECRET_WORDS) else "HHN"
        if ctx.tool == "trivy":
            reach = ctx.reachability if isinstance(ctx.reachability, dict) else {}
            if reach and reach.get("imported") is False:
                return "LNN"
            return self._severity_impact()
        return self._technique_impact() or self._cwe_impact() or self._severity_impact()

    def _technique_impact(self) -> str | None:
        technique = self.technique
        for phrases, triple in _IMPACT_BY_TECHNIQUE:
            if not _mentions(technique, phrases):
                continue
            if "sql injection" in phrases and "error-based" in technique:
                # Error-based injection was shown to leak messages, not data.
                return "LNN"
            return triple
        return None

    def _cwe_impact(self) -> str | None:
        return next(
            (triple for numbers, triple in _IMPACT_BY_CWE if self.cwes & numbers),
            None,
        )

    def _severity_impact(self) -> str:
        level = (self.ctx.severity or "medium").lower()
        return _IMPACT_BY_SEVERITY.get(level, _NO_IMPACT)
