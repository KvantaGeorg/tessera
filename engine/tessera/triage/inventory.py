"""Cheap, regex-level inventory of a checkout.

Lists what the repository is made of before any scanner runs: file types,
declared dependencies, HTTP routes and calls that are dangerous when fed
untrusted input.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Iterator

_SOURCE_EXTENSIONS = (".py", ".js", ".ts", ".tsx", ".jsx")
_NPM_SECTIONS = ("dependencies", "devDependencies")

_ROUTE = re.compile(
    r"@(?:app|router|bp|blueprint|api)\.(get|post|put|patch|delete|route|api_route)\((['\"])([^'\"]+)\2",
    re.IGNORECASE,
)

# Sink type -> what such a call looks like. Reported in this order.
_SINKS = {
    "command_execution": re.compile(
        r"shell\s*=\s*True|os\.system\(|subprocess\.(?:run|call|check_output)\("
    ),
    "sql_query": re.compile(r"\.execute\(\s*f['\"]|SELECT .*\{.*\}", re.IGNORECASE),
    "dynamic_code": re.compile(r"\beval\(|\bexec\("),
    "url_fetch": re.compile(r"requests\.(?:get|post|put|delete)\(|httpx\.(?:get|post)\("),
    "template_render": re.compile(r"render_template_string\("),
}


def _source_texts(root: Path, files: dict[str, str]) -> Iterator[tuple[str, str]]:
    """Yield (relative path, contents) for every source file in the listing."""
    for name in files:
        if name.endswith(_SOURCE_EXTENSIONS):
            yield name, (root / name).read_text(errors="ignore")


def extract_sinks(root: Path, files: dict[str, str]) -> list[dict[str, str]]:
    return [
        {"path": name, "type": kind}
        for name, text in _source_texts(root, files)
        for kind, shape in _SINKS.items()
        if shape.search(text)
    ]


def extract_routes(root: Path, files: dict[str, str]) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    for name, text in _source_texts(root, files):
        for verb, _quote, url in _ROUTE.findall(text):
            verb = verb.upper()
            # A bare ``.route(...)`` accepts whatever its ``methods`` say.
            found.append({"path": name, "method": "ANY" if verb == "ROUTE" else verb, "route": url})
    return found


def extract_dependencies(root: Path) -> list[dict[str, str]]:
    return [*_pip_requirements(root / "requirements.txt"), *_npm_packages(root / "package.json")]


def _pip_requirements(manifest: Path) -> Iterator[dict[str, str]]:
    if not manifest.exists():
        return
    for raw in manifest.read_text(errors="ignore").splitlines():
        requirement = raw.strip()
        # Comments and pip options (``-r``, ``--index-url``) are not packages.
        if not requirement or requirement[0] in "#-":
            continue
        package, _, pinned = requirement.partition("==")
        yield {
            "ecosystem": "pypi",
            "name": package.strip(),
            "version": pinned.strip() or "unspecified",
            "source": manifest.name,
        }


def _npm_packages(manifest: Path) -> Iterator[dict[str, str]]:
    if not manifest.exists():
        return
    try:
        document = json.loads(manifest.read_text(errors="ignore"))
    except json.JSONDecodeError:
        document = {}
    for section in _NPM_SECTIONS:
        for package, wanted in (document.get(section) or {}).items():
            yield {
                "ecosystem": "npm",
                "name": package,
                "version": str(wanted),
                "source": f"{manifest.name}:{section}",
            }


def language_summary(files: dict[str, str]) -> dict[str, int]:
    """File count per lower-cased extension, sorted by extension."""
    tally = Counter(Path(name).suffix.lower() or "no_extension" for name in files)
    return dict(sorted(tally.items()))
