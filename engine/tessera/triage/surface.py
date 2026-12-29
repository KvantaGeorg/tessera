"""Map a repository's HTTP surface by reading its source.

Finds route handlers in Python (Flask/FastAPI-style decorators) and JavaScript
(Express-style calls), and lists the request parameters each one reads, so the
dynamic checks know where to aim.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from tessera.pipeline.index import iter_repository_files
from tessera.triage.paths import handler_route, request_param_name

_JS_SUFFIXES = (".js", ".ts", ".mjs", ".cjs")
# How many lines after an Express route line are taken as its handler body.
_JS_HANDLER_SPAN = 40
_JS_ROUTE = re.compile(r"""\b(?:app|router)\.(get|post|put|patch|delete)\(\s*(['"`])([^'"`]+)\2""")
_JS_REQUEST_READ = re.compile(r"\breq\.(query|body)\.(\w+)|\breq\.(query|body)\[['\"](\w+)['\"]\]")

_URL_PLACEHOLDER = re.compile(r"<(?:\w+:)?(\w+)>|\{(\w+)\}|:(\w+)")

# FastAPI handler arguments that are injected by the framework, not sent by the client.
_INJECTED_ARG_NAMES = {"self", "request", "req", "db"}
_INJECTED_ARG_TYPES = {"Request", "Response", "Session", "BackgroundTasks", "WebSocket"}


@dataclass
class Endpoint:
    method: str
    route: str
    file: str
    line: int
    params: list[str] = field(default_factory=list)
    language: str = "python"

    @property
    def has_path_params(self) -> bool:
        return _URL_PLACEHOLDER.search(self.route) is not None


def discover_endpoints(root: Path, limit: int = 200) -> list[Endpoint]:
    found: list[Endpoint] = []
    for path in iter_repository_files(root):
        name = path.relative_to(root).as_posix()
        if name.endswith(".py"):
            found += _flask_like_endpoints(root, name)
        elif name.endswith(_JS_SUFFIXES):
            found += _express_like_endpoints(root, name)
        if len(found) >= limit:
            break
    return found[:limit]


def _distinct(names: Iterator[str | None]) -> list[str]:
    """Non-empty names, first occurrence only, in the order seen."""
    return list(dict.fromkeys(name for name in names if name))


def _flask_like_endpoints(root: Path, name: str) -> list[Endpoint]:
    try:
        code = (root / name).read_text(errors="ignore")
        module = ast.parse(code)
    except (SyntaxError, OSError):
        return []
    uses_fastapi = "fastapi" in code.lower()

    def params_of(handler: ast.FunctionDef | ast.AsyncFunctionDef, url: str) -> Iterator[str | None]:
        for node in ast.walk(handler):
            if isinstance(node, (ast.Call, ast.Subscript)):
                yield request_param_name(node)
        if not uses_fastapi:
            return
        # In FastAPI every remaining plain argument is a query parameter.
        for argument in handler.args.args:
            declared_type = ast.unparse(argument.annotation) if argument.annotation else ""
            injected = argument.arg in _INJECTED_ARG_NAMES or declared_type in _INJECTED_ARG_TYPES
            if not injected and f"{{{argument.arg}}}" not in url:
                yield argument.arg

    found: list[Endpoint] = []
    for node in ast.walk(module):
        exposed = (
            handler_route(node)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            else None
        )
        if exposed is not None:
            verb, url, decorated_at = exposed
            found.append(Endpoint(verb, url, name, decorated_at, _distinct(params_of(node, url))))
    return found


def _express_like_endpoints(root: Path, name: str) -> list[Endpoint]:
    try:
        rows = (root / name).read_text(errors="ignore").splitlines()
    except OSError:
        return []
    found: list[Endpoint] = []
    for position, row in enumerate(rows):
        declared = _JS_ROUTE.search(row)
        if declared is None:
            continue
        handler_body = "\n".join(rows[position : position + _JS_HANDLER_SPAN])
        reads = _distinct(
            read.group(2) or read.group(4) for read in _JS_REQUEST_READ.finditer(handler_body)
        )
        found.append(
            Endpoint(
                method=declared.group(1).upper(),
                route=declared.group(3),
                file=name,
                line=position + 1,
                params=reads,
                language="javascript",
            )
        )
    return found
