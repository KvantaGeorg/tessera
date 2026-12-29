"""Back findings with something a reviewer can look at.

Three kinds of evidence are attached here: the source lines a finding points
at (with secrets masked), the input-to-sink path for static findings, and
whether a vulnerable dependency is actually imported by the project.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterator

from tessera.pipeline.tools import ScannerFinding
from tessera.triage.paths import python_attack_path

CONTEXT_LINES = 4
MAX_LINE_LENGTH = 240
MAX_FILE_BYTES = 2_000_000

_MASK = "•" * 8
_IN_QUOTES = re.compile(r"""(["'])([^"']{6,})\1""")
_AFTER_EQUALS = re.compile(r"""(=\s*)([^\s"'#,;]{12,})""")

_SOURCE_GLOBS = ("*.py", "*.js", "*.ts", "*.mjs", "*.cjs", "*.jsx", "*.tsx")
_VENDORED_DIRS = {"node_modules", ".venv", "venv", ".git", "dist", "build"}
_MAX_IMPORTING_FILES = 10
_TRIVY_UPGRADE = re.compile(r"Upgrade (\S+) from")


def attach_code_evidence(root: Path, findings: list[ScannerFinding]) -> list[ScannerFinding]:
    """Fill in missing snippets, attack paths and reachability, in place.

    Evidence a scanner already supplied is left alone. A file that cannot be
    read costs that one finding its remaining evidence, nothing more.
    """
    usage_by_package: dict[str, dict[str, Any]] = {}
    for finding in findings:
        try:
            _add_evidence(root, finding, usage_by_package)
        except OSError:
            pass
    return findings


def _add_evidence(
    root: Path, finding: ScannerFinding, usage_by_package: dict[str, dict[str, Any]]
) -> None:
    tool, line = finding.tool, finding.line_start
    if line and finding.code_snippet is None:
        finding.code_snippet = read_snippet(
            root, finding.file_path, line, finding.line_end, redact=tool == "gitleaks"
        )
    if tool == "semgrep" and line and finding.file_path and finding.attack_path is None:
        finding.attack_path = python_attack_path(root, finding.file_path, line)
    if tool == "trivy" and finding.reachability is None:
        advice = _TRIVY_UPGRADE.match(finding.remediation or "")
        if advice:
            package = advice.group(1)
            if package not in usage_by_package:
                usage_by_package[package] = dependency_usage(root, package)
            finding.reachability = usage_by_package[package]


def read_snippet(
    root: Path,
    file_path: str | None,
    line_start: int | None,
    line_end: int | None = None,
    redact: bool = False,
    context: int = CONTEXT_LINES,
) -> dict[str, Any] | None:
    if not file_path or not line_start or line_start < 1:
        return None
    source = _file_inside(root, file_path)
    if source is None:
        return None
    text = source.read_text(errors="ignore").splitlines()
    total = len(text)
    if line_start > total:
        return None

    marked_to = min(max(line_end or line_start, line_start), total)
    shown_from = max(1, line_start - context)
    shown_to = min(total, marked_to + context)

    def row(number: int) -> dict[str, Any]:
        marked = line_start <= number <= marked_to
        shown = text[number - 1][:MAX_LINE_LENGTH]
        if marked and redact:
            shown = redact_secret_line(shown)
        return {"number": number, "text": shown, "highlight": marked}

    return {
        "file": source.relative_to(root.resolve()).as_posix(),
        "start": shown_from,
        "highlight_start": line_start,
        "highlight_end": marked_to,
        "lines": [row(number) for number in range(shown_from, shown_to + 1)],
    }


def redact_secret_line(line: str) -> str:
    """Replace anything that could be a secret value with a fixed-width mask.

    Covers quoted strings and long unquoted values after ``=``. The mask does
    not reveal the length of what it hides.
    """
    without_quoted = _IN_QUOTES.sub(rf"\g<1>{_MASK}\g<1>", line)
    return _AFTER_EQUALS.sub(rf"\g<1>{_MASK}", without_quoted)


def _file_inside(root: Path, file_path: str) -> Path | None:
    """Resolve ``file_path`` to a readable file under ``root`` of acceptable size."""
    location = Path(file_path)
    if not location.is_absolute():
        location = root / file_path
    try:
        real = location.resolve()
        real.relative_to(root.resolve())
    except (OSError, ValueError):
        return None
    if real.is_file() and real.stat().st_size <= MAX_FILE_BYTES:
        return real
    return None


def dependency_usage(root: Path, package: str) -> dict[str, Any]:
    """Say whether any source file imports ``package``, and list up to ten that do."""
    importing: list[str] = []
    imports_package = _import_matcher(package)
    if imports_package is not None:
        for path in _project_sources(root):
            try:
                code = path.read_text(errors="ignore")
            except OSError:
                continue
            if imports_package.search(code):
                importing.append(path.relative_to(root).as_posix())
            if len(importing) >= _MAX_IMPORTING_FILES:
                break
    return {"package": package, "imported": bool(importing), "files": importing}


def _import_matcher(package: str) -> re.Pattern[str] | None:
    """A pattern matching a Python or JavaScript import of the package.

    The distribution name is rarely the import name, so common spellings are
    tried: extras dropped, dashes as underscores or removed, and a leading
    ``python-`` stripped.
    """
    dist = package.split("[", 1)[0].strip().lower()
    spellings = {dist, dist.replace("-", "_"), dist.replace("-", ""), dist.removeprefix("python-")}
    spellings.discard("")
    if not spellings:
        return None
    module = "|".join(re.escape(spelling) for spelling in sorted(spellings))
    python_import = rf"^\s*(?:import|from)\s+(?:{module})(?:\.|\s|$)"
    js_import = rf"""(?:require\(|from\s+)['"](?:{module})(?:/[^'"]*)?['"]"""
    return re.compile(f"{python_import}|{js_import}", re.MULTILINE)


def _project_sources(root: Path) -> Iterator[Path]:
    for pattern in _SOURCE_GLOBS:
        for path in root.rglob(pattern):
            if _VENDORED_DIRS.isdisjoint(path.parts):
                yield path
