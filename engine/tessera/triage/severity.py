"""Translate each scanner's severity and confidence words into ours."""

from __future__ import annotations

from typing import Any

# Our level -> the upper-cased words scanners use for it.
_SEVERITY_WORDS = {
    "critical": ("CRITICAL",),
    "high": ("HIGH", "ERROR"),
    "medium": ("MEDIUM", "WARNING"),
    "low": ("LOW", "INFO"),
    "info": ("UNKNOWN",),
}
_CONFIDENCE_WORDS = {
    "high": ("HIGH", "CERTAIN"),
    "medium": ("MEDIUM", "MODERATE"),
    "low": ("LOW", "TENTATIVE"),
}


def _by_word(levels: dict[str, tuple[str, ...]]) -> dict[str, str]:
    return {word: level for level, words in levels.items() for word in words}


_SEVERITY_OF = _by_word(_SEVERITY_WORDS)
_CONFIDENCE_OF = _by_word(_CONFIDENCE_WORDS)


def _translate(value: Any, lookup: dict[str, str], default: str) -> str:
    """Look a scanner's word up case-insensitively; anything unrecognised gets the default."""
    if value is None:
        return default
    return lookup.get(str(value).strip().upper(), default)


def normalize_confidence(value: Any, default: str = "medium") -> str:
    return _translate(value, _CONFIDENCE_OF, default)


def normalize_severity(value: Any, default: str = "medium") -> str:
    return _translate(value, _SEVERITY_OF, default)
