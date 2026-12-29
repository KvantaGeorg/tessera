"""Decides which scanners a check runs.

A check is requested with a profile name ("full", "code", "dast", ...). This
module turns that name into a concrete plan: the code scanners to start, the
runtime (DAST) mode, and the attack classes the proof engine should try. It
also vets plans proposed by the planning agent, which may narrow a request
but never widen it.
"""

from __future__ import annotations

from dataclasses import dataclass, fields
from typing import Iterable

CODE_TOOLS = ("gitleaks", "semgrep", "trivy")

# Everything the proof engine knows how to confirm against the sandboxed app.
ATTACK_CLASSES = (
    "sqli",
    "cmdi",
    "xss",
    "traversal",
    "ssrf",
    "open_redirect",
    "ssti",
    "crlf",
)

# Single-class profiles, e.g. "targeted:sqli" probes for SQL injection only.
TARGETED_PROBES = {
    f"targeted:{attack}": (attack,)
    for attack in ("ssrf", "sqli", "cmdi", "xss", "traversal")
}

_CODE_ONLY_PROFILES = frozenset({"code", "code-only", "code_only"})
_COMBINED_PROFILES = frozenset({"full", "demo"})
DAST_ONLY_PROFILES = {"dast", "dast-only", "dast_only"}
ALLOWED_PROFILES = {
    *_COMBINED_PROFILES,
    *_CODE_ONLY_PROFILES,
    *DAST_ONLY_PROFILES,
    *TARGETED_PROBES,
}

# Runtime modes: "baseline" is the passive ZAP pass, "baseline+active" adds the
# proof-engine probes, and "full" is the ZAP spider with its active scan.
ALLOWED_DAST_PROFILES = {"baseline", "baseline+active", "full"}
_ACTIVE_DAST_PROFILES = frozenset({"baseline+active", "full", *TARGETED_PROBES})


class ScanPlanError(ValueError):
    """The requested or agent-proposed plan is not one Tessera will run."""


@dataclass(frozen=True)
class ScanExecutionPlan:
    profile: str
    code_tools: tuple[str, ...]
    dast_profile: str | None
    targeted_probes: tuple[str, ...]
    active: bool

    def as_dict(self) -> dict[str, object]:
        """JSON-friendly form: the same fields, with tuples turned into lists."""
        plain: dict[str, object] = {}
        for item in fields(self):
            value = getattr(self, item.name)
            plain[item.name] = list(value) if isinstance(value, tuple) else value
        return plain


def execution_plan_from_dict(raw: object) -> ScanExecutionPlan | None:
    """Rebuild a plan saved with ``as_dict``; ``None`` if the shape is wrong."""
    if not isinstance(raw, dict):
        return None

    profile = raw.get("profile")
    dast_profile = raw.get("dast_profile")
    if not isinstance(profile, str):
        return None
    if not (dast_profile is None or isinstance(dast_profile, str)):
        return None

    names: dict[str, tuple[str, ...]] = {}
    for key in ("code_tools", "targeted_probes"):
        entries = raw.get(key)
        if not _is_string_list(entries):
            return None
        names[key] = tuple(entries)

    return ScanExecutionPlan(
        profile=profile,
        dast_profile=dast_profile,
        active=bool(raw.get("active")),
        **names,
    )


def build_execution_plan(
    scan_profile: str | None,
    available_tools: Iterable[str] = CODE_TOOLS,
) -> ScanExecutionPlan:
    """The plan a profile gets when no agent is involved."""
    profile = _canonical(scan_profile, "full")
    code_tools = tuple(available_tools)

    if profile in TARGETED_PROBES:
        return _runtime_only_plan(profile, profile, TARGETED_PROBES[profile])

    if profile in DAST_ONLY_PROFILES:
        # Only the isolated demo runtime is tested; no source scanner starts.
        return _runtime_only_plan("dast", "full", ATTACK_CLASSES)

    if profile in _CODE_ONLY_PROFILES:
        return ScanExecutionPlan(profile, code_tools, None, (), False)

    if profile in _COMBINED_PROFILES:
        # "full" gets the ZAP active scan. "demo" stays on the quicker passive
        # baseline so a walkthrough finishes fast. Both try every attack class.
        runtime = "baseline+active" if profile == "demo" else "full"
        return ScanExecutionPlan(profile, code_tools, runtime, ATTACK_CLASSES, True)

    raise ScanPlanError(f"Unsupported scan profile: {profile}")


def normalize_agent_plan(
    payload: dict[str, object],
    requested_profile: str | None,
    available_tools: Iterable[str] = CODE_TOOLS,
) -> ScanExecutionPlan:
    """Check an agent's proposal against the request and make it executable.

    Raises ``ScanPlanError`` whenever the proposal steps outside what the
    requester asked for or names something Tessera does not offer.
    """
    requested = _canonical(requested_profile, "full")
    if requested not in ALLOWED_PROFILES:
        raise ScanPlanError(f"Unsupported requested profile: {requested}")
    if requested in DAST_ONLY_PROFILES:
        requested = "dast"

    chosen = _canonical(payload.get("profile"), requested)
    if chosen in DAST_ONLY_PROFILES:
        chosen = "dast"
    elif chosen in _CODE_ONLY_PROFILES:
        chosen = "code"
    if chosen not in ALLOWED_PROFILES:
        raise ScanPlanError(f"Agent selected unsupported profile: {chosen}")
    _ensure_within_request(requested, chosen)

    code_tools = _selected_code_tools(payload, tuple(available_tools))

    if chosen in TARGETED_PROBES:
        expected = TARGETED_PROBES[chosen]
        proposed = payload.get("targeted_probes", list(expected))
        if not isinstance(proposed, list) or set(proposed) != set(expected):
            raise ScanPlanError("Agent changed the requested targeted probe")
        return _runtime_only_plan(chosen, chosen, expected)

    if chosen == "code":
        if not code_tools:
            raise ScanPlanError("Agent code profile selected no code tools")
        return ScanExecutionPlan(chosen, code_tools, None, (), False)

    if chosen == "dast":
        if code_tools:
            raise ScanPlanError("DAST-only profile cannot select code tools")
        runtime = _selected_dast_profile(payload, "full")
        attacks = _selected_attack_classes(payload, list(ATTACK_CLASSES))
    else:
        if not code_tools:
            raise ScanPlanError("Agent full profile selected no code tools")
        runtime = _selected_dast_profile(
            payload, "full" if requested == "full" else "baseline+active"
        )
        attacks = _selected_attack_classes(payload, [])
        if requested == "demo" and runtime == "full":
            raise ScanPlanError("Agent cannot widen a demo check into a full active scan")

    if runtime == "baseline":
        attacks = ()
    elif not attacks:
        # An active mode without an explicit list means every approved class.
        attacks = ATTACK_CLASSES

    return ScanExecutionPlan(
        profile=chosen,
        code_tools=code_tools,
        dast_profile=runtime,
        targeted_probes=attacks,
        active=runtime in _ACTIVE_DAST_PROFILES,
    )


def _canonical(value: object, fallback: str) -> str:
    """Profile names are compared trimmed and lower-cased."""
    return str(value or fallback).strip().lower()


def _is_string_list(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(entry, str) for entry in value)


def _runtime_only_plan(
    profile: str,
    dast_profile: str,
    attacks: tuple[str, ...],
) -> ScanExecutionPlan:
    return ScanExecutionPlan(
        profile=profile,
        code_tools=(),
        dast_profile=dast_profile,
        targeted_probes=attacks,
        active=True,
    )


def _ensure_within_request(requested: str, chosen: str) -> None:
    """Reject a profile that does more, or something else, than was asked."""
    if requested in TARGETED_PROBES:
        if chosen != requested:
            raise ScanPlanError(
                f"Agent cannot change targeted profile {requested} to {chosen}"
            )
    elif requested in _CODE_ONLY_PROFILES:
        if chosen != "code":
            raise ScanPlanError(
                f"Agent cannot add runtime scanning to code profile: {chosen}"
            )
    elif requested == "dast":
        if chosen != "dast":
            raise ScanPlanError(
                f"Agent cannot add code scanning to DAST profile: {chosen}"
            )
    elif chosen not in {*_COMBINED_PROFILES, "code"}:
        raise ScanPlanError(
            f"Agent selected profile outside the requested scan: {chosen}"
        )


def _known_subset(
    proposed: list[str],
    known: tuple[str, ...],
    complaint: str,
) -> tuple[str, ...]:
    """Return ``proposed`` without repeats, refusing any entry not in ``known``."""
    if not set(proposed).issubset(known):
        raise ScanPlanError(complaint)
    return tuple(dict.fromkeys(proposed))


def _selected_code_tools(
    payload: dict[str, object],
    available: tuple[str, ...],
) -> tuple[str, ...]:
    proposed = payload.get("code_tools", [])
    if not _is_string_list(proposed):
        raise ScanPlanError("Agent code_tools must be a list of strings")
    return _known_subset(proposed, available, "Agent selected an unavailable code tool")


def _selected_dast_profile(payload: dict[str, object], default: str) -> str:
    proposed = payload.get("dast_profile", default)
    if proposed not in ALLOWED_DAST_PROFILES:
        raise ScanPlanError(f"Unsupported DAST profile: {proposed}")
    return str(proposed)


def _selected_attack_classes(
    payload: dict[str, object],
    default: list[str],
) -> tuple[str, ...]:
    proposed = payload.get("targeted_probes", default)
    if not _is_string_list(proposed):
        raise ScanPlanError("Agent targeted_probes must be a list of strings")
    return _known_subset(
        proposed, ATTACK_CLASSES, "Agent selected an unsupported attack class"
    )
