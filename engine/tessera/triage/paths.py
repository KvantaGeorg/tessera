"""Reconstruct how request input reaches a dangerous call in a Python handler.

Given a file and the line of a suspicious call, this module answers three
questions using nothing but the standard ``ast`` module: which function holds
that line, which route decorator makes the function reachable, and which
chain of assignments carries a request value down to the call.

Only the one function is examined. Values passed through other functions are
not followed, which is the same horizon Semgrep's open-source taint mode has.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

_MAX_CODE_CHARS = 240

_REQUEST_READ = re.compile(
    r"\brequest\.(args|form|values|cookies|headers|json|get_json|GET|POST|query_params|data|files)\b"
)
_ROUTE_DECORATOR = re.compile(
    r"^(?:app|router|bp|blueprint|api)\.(get|post|put|patch|delete|route|api_route)$"
)
# Decorators that take the HTTP verb from a ``methods=[...]`` argument.
_GENERIC_ROUTE_VERBS = {"ROUTE", "API_ROUTE"}

# What the dangerous call usually looks like in source, per attack class.
_DANGEROUS_CALL = {
    attack_class: re.compile(pattern)
    for attack_class, pattern in {
        "sqli": r"\.execute(many|script)?\(|\.raw\(|\btext\(",
        "cmdi": r"subprocess\.\w+\(|os\.system\(|os\.popen\(",
        "ssrf": r"requests\.\w+\(|httpx\.\w+\(|urlopen\(",
        "xss": r"render_template_string\(|Markup\(",
        "traversal": r"\bopen\(|send_file\(|send_from_directory\(",
        "open_redirect": r"redirect\(|\bLocation\b",
        "ssti": r"render_template_string\(|Template\(|\.render\(",
        "crlf": r"Response\(|set_header\(|\.header\(",
    }.items()
}

_Function = ast.FunctionDef | ast.AsyncFunctionDef


@dataclass
class _Source:
    """A parsed Python file together with its text lines."""

    name: str
    tree: ast.Module
    lines: list[str]

    @classmethod
    def load(cls, root: Path, name: str) -> "_Source | None":
        """Parse ``name`` under ``root``; None if it is not usable Python inside root."""
        if not name.endswith(".py"):
            return None
        target = (root / name).resolve()
        if not target.is_relative_to(root.resolve()) or not target.is_file():
            return None
        body = target.read_text(errors="ignore")
        try:
            return cls(name, ast.parse(body), body.splitlines())
        except SyntaxError:
            return None

    def functions(self) -> Iterator[_Function]:
        for node in ast.walk(self.tree):
            if isinstance(node, _Function):
                yield node

    def function_around(self, line: int) -> _Function | None:
        """The innermost function whose body spans ``line``."""
        spanning = [func for func in self.functions() if func.lineno <= line <= _last_line(func)]
        return max(spanning, key=lambda func: func.lineno, default=None)

    def text_at(self, line: int) -> str:
        return self.lines[line - 1] if 1 <= line <= len(self.lines) else ""

    def step(self, kind: str, label: str, line: int) -> dict[str, Any]:
        return {
            "kind": kind,
            "label": label,
            "file": self.name,
            "line": line,
            "code": self.text_at(line).strip()[:_MAX_CODE_CHARS],
        }


def _last_line(func: _Function) -> int:
    return getattr(func, "end_lineno", func.lineno)


def python_attack_path(
    root: Path,
    file_path: str,
    sink_line: int,
) -> list[dict[str, Any]] | None:
    """Describe the route -> input -> sink chain ending at ``sink_line``.

    Returns None when the file cannot be analysed, the line is outside any
    function, or no request input can be seen feeding the sink.
    """
    source = _Source.load(root, file_path)
    handler = source.function_around(sink_line) if source else None
    if handler is None:
        return None

    carriers: set[str] = set()
    middle: list[dict[str, Any]] = []
    for line, assigned, expression in _bindings(handler):
        if line > sink_line:
            break
        used_carriers = sorted(_identifiers(expression) & carriers)
        if _REQUEST_READ.search(ast.unparse(expression)):
            param = request_param_name(expression)
            label = (
                f"User input read from parameter '{param}'"
                if param
                else "User input read from the request"
            )
            middle.append(source.step("source", label, line))
        elif used_carriers:
            label = f"Input flows through {', '.join(used_carriers)} into {', '.join(assigned)}"
            middle.append(source.step("flow", label, line))
        else:
            continue
        carriers.update(assigned)

    # Flow steps only exist after a source step, so an empty list means no
    # request read was seen; the sink line itself may still read the request.
    if not middle and not _REQUEST_READ.search(source.text_at(sink_line)):
        return None
    if middle and middle[-1]["line"] == sink_line:
        # The sink step below already covers this line.
        del middle[-1]

    trail: list[dict[str, Any]] = []
    exposed = handler_route(handler)
    if exposed:
        verb, url, decorated_at = exposed
        trail.append(source.step("entry", f"Reachable at {verb} {url}", decorated_at))
    trail += middle
    trail.append(source.step("sink", "Reaches a dangerous call", sink_line))
    return trail


def find_handler_sink(
    root: Path,
    file_path: str,
    handler_line: int,
    attack_class: str,
) -> int | None:
    """Line of the first call typical of ``attack_class`` in the handler at ``handler_line``.

    ``handler_line`` may point at the handler's decorators as well as its body.
    """
    source = _Source.load(root, file_path)
    looks_dangerous = _DANGEROUS_CALL.get(attack_class)
    if source is None or looks_dangerous is None:
        return None
    for func in source.functions():
        top = min([func.lineno, *(decorator.lineno for decorator in func.decorator_list)])
        bottom = _last_line(func)
        if top <= handler_line <= bottom:
            for line in range(func.lineno, bottom + 1):
                if looks_dangerous.search(source.lines[line - 1]):
                    return line
    return None


def handler_route(func: _Function) -> tuple[str, str, int] | None:
    """(HTTP verb, URL pattern, decorator line) for a routed function, else None."""
    for decorator in func.decorator_list:
        if not isinstance(decorator, ast.Call) or not decorator.args:
            continue
        recognised = _ROUTE_DECORATOR.match(ast.unparse(decorator.func))
        url = decorator.args[0]
        if not recognised or not (isinstance(url, ast.Constant) and isinstance(url.value, str)):
            continue
        verb = recognised.group(1).upper()
        if verb in _GENERIC_ROUTE_VERBS:
            verb = _declared_verb(decorator) or "GET"
        return verb, url.value, decorator.lineno
    return None


def _declared_verb(decorator: ast.Call) -> str | None:
    """First literal in the decorator's ``methods=[...]`` argument, upper-cased."""
    declared = None
    for keyword in decorator.keywords:
        if keyword.arg != "methods" or not isinstance(keyword.value, (ast.List, ast.Tuple)):
            continue
        literals = [item.value for item in keyword.value.elts if isinstance(item, ast.Constant)]
        if literals:
            declared = str(literals[0]).upper()
    return declared


def request_param_name(expression: ast.AST) -> str | None:
    """Name of the request parameter an expression reads, when it is a literal.

    Recognises both call style (``request.args.get("q")``) and index style
    (``request.form["q"]``).
    """
    for node in ast.walk(expression):
        if isinstance(node, ast.Call):
            reads_request = _REQUEST_READ.search(ast.unparse(node.func))
            literal = node.args[0] if node.args else None
        elif isinstance(node, ast.Subscript):
            reads_request = _REQUEST_READ.search(ast.unparse(node.value))
            literal = node.slice
        else:
            continue
        if reads_request and isinstance(literal, ast.Constant):
            return str(literal.value)
    return None


def _identifiers(node: ast.AST) -> set[str]:
    return {child.id for child in ast.walk(node) if isinstance(child, ast.Name)}


def _bindings(func: _Function) -> list[tuple[int, list[str], ast.AST]]:
    """Every assignment in ``func`` as (line, names bound, value), top to bottom."""
    found: list[tuple[int, list[str], ast.AST]] = []
    for node in ast.walk(func):
        if isinstance(node, ast.Assign):
            bound = [
                child.id
                for target in node.targets
                for child in ast.walk(target)
                if isinstance(child, ast.Name)
            ]
        elif (
            isinstance(node, (ast.AnnAssign, ast.AugAssign))
            and isinstance(node.target, ast.Name)
            and node.value is not None
        ):
            bound = [node.target.id]
        else:
            continue
        found.append((node.lineno, bound, node.value))
    found.sort(key=lambda binding: binding[0])
    return found
