"""Build a bounded code context for remediation analysis prompts."""

from __future__ import annotations

from typing import Any


def code_context(insight: Any | None, max_chars: int = 4000) -> str | None:
    """Render the stored source snippet as numbered lines for the agent."""
    snippet = getattr(insight, "code_snippet_json", None)
    if not isinstance(snippet, dict):
        return None
    lines = snippet.get("lines")
    if not isinstance(lines, list) or not lines:
        return None
    file = snippet.get("file")
    start = snippet.get("highlight_start") or snippet.get("start")
    end = snippet.get("highlight_end") or start
    if not isinstance(file, str) or not file:
        return None
    rendered: list[str] = [f"{file}:{start}-{end}"]
    for line in lines:
        if not isinstance(line, dict):
            continue
        number = line.get("number")
        text = line.get("text")
        if not isinstance(number, int) or not isinstance(text, str):
            continue
        rendered.append(f"{number:>4} | {text}")
    value = "\n".join(rendered)
    return value[:max_chars]
