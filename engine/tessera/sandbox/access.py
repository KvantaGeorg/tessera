"""Authenticated access-control checks: log in as two test users and try to read
one user's objects as the other.

The check is proof-first, like the rest of the attack engine. A finding is created
only when user B (or an anonymous client) receives the same object that user A
owns and that does not appear in B's own listings.

Credentials come from the `auth` block of `tessera.runtime.json`. They must be
throwaway accounts that exist only in the sandboxed copy of the app.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from http.cookiejar import CookieJar
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import HTTPCookieProcessor, Request, build_opener

from tessera.sandbox.attacks import (
    AttackReport,
    Attempt,
    HttpResult,
    _excerpt,
    _similar,
    rule_id_for,
)
from tessera.triage.surface import Endpoint, discover_endpoints
from tessera.triage.evidence import read_snippet
from tessera.pipeline.tools import ScannerFinding

RUNTIME_CONFIG = "tessera.runtime.json"
ATTACK_CLASS = "idor"
MAX_IDS = 5
MAX_REQUESTS = 300
_PATH_PARAM = re.compile(r"<(?:\w+:)?(\w+)>|\{(\w+)\}|:(\w+)")
_ID_PARAM = re.compile(r"(^|_)id$|Id$|^id", re.IGNORECASE)
# Only the listed object's own id. Foreign keys such as "user_id" point at other resources.
_ID_VALUE = re.compile(r'"(?:id|uuid|_id)"\s*:\s*"?([A-Za-z0-9-]{1,64})"?')


class AuthConfigError(ValueError):
    pass


@dataclass
class AuthConfig:
    method: str
    path: str
    body_format: str  # "form" or "json"
    token_field: str | None
    token_header: str
    token_prefix: str
    users: list[dict[str, str]] = field(default_factory=list)


def load_auth_config(root: Path) -> AuthConfig | None:
    """Read the optional `auth` block. Returns None when the repo does not define one."""
    path = root / RUNTIME_CONFIG
    if not path.is_file():
        return None
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    auth = config.get("auth") if isinstance(config, dict) else None
    if auth is None:
        return None
    if not isinstance(auth, dict):
        raise AuthConfigError("auth must be an object")
    login = auth.get("login") or {}
    users = auth.get("users") or []
    if not isinstance(login, dict) or not isinstance(login.get("path"), str):
        raise AuthConfigError("auth.login.path is required")
    if not isinstance(users, list) or len(users) < 2:
        raise AuthConfigError("auth.users needs two test users")
    cleaned: list[dict[str, str]] = []
    for user in users[:2]:
        if not isinstance(user, dict) or not user:
            raise AuthConfigError("each auth user must be an object of login fields")
        cleaned.append({str(key): str(value) for key, value in user.items()})
    body_format = str(login.get("format") or "form").lower()
    if body_format not in {"form", "json"}:
        raise AuthConfigError("auth.login.format must be form or json")
    return AuthConfig(
        method=str(login.get("method") or "POST").upper(),
        path=login["path"],
        body_format=body_format,
        token_field=login.get("token_field") or None,
        token_header=str(login.get("token_header") or "Authorization"),
        token_prefix=str(login.get("token_prefix") if "token_prefix" in login else "Bearer "),
        users=cleaned,
    )


class Client:
    """One HTTP identity: its own cookie jar and optional token header."""

    def __init__(self, base_url: str, label: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.label = label
        self.headers: dict[str, str] = {"User-Agent": "Tessera-attack/1.0"}
        self.opener = build_opener(HTTPCookieProcessor(CookieJar()))
        self.requests = 0

    def request(
        self,
        method: str,
        path: str,
        params: dict[str, str] | None = None,
        *,
        json_body: bool = False,
        timeout: float = 8.0,
    ) -> HttpResult:
        self.requests += 1
        url = f"{self.base_url}{path}"
        headers = dict(self.headers)
        data = None
        if method in {"POST", "PUT", "PATCH"}:
            if json_body:
                data = json.dumps(params or {}).encode()
                headers["Content-Type"] = "application/json"
            else:
                data = urlencode(params or {}).encode()
                headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif params:
            url = f"{url}?{urlencode(params)}"
        request = Request(url, data=data, method=method, headers=headers)
        started = time.monotonic()
        try:
            with self.opener.open(request, timeout=timeout) as response:
                body = response.read(200_000).decode("utf-8", errors="replace")
                return HttpResult(
                    response.status,
                    body,
                    response.headers.get("Content-Type", ""),
                    time.monotonic() - started,
                    {key.lower(): value for key, value in response.headers.items()},
                )
        except HTTPError as exc:
            body = exc.read(200_000).decode("utf-8", errors="replace") if exc.fp else ""
            return HttpResult(exc.code, body, "", time.monotonic() - started, {})
        except Exception:  # noqa: BLE001
            return HttpResult(0, "", "", time.monotonic() - started, {})

    def get(self, path: str, params: dict[str, str] | None = None) -> HttpResult:
        return self.request("GET", path, params)


def login(base_url: str, config: AuthConfig, user: dict[str, str], label: str) -> Client | None:
    """Sign in with one test user. Returns None when the app rejects the login."""
    client = Client(base_url, label)
    result = client.request(
        config.method, config.path, user, json_body=config.body_format == "json"
    )
    if not result.status or result.status >= 400:
        return None
    if config.token_field:
        try:
            token: Any = json.loads(result.body)
            for part in config.token_field.split("."):
                token = token[part]
        except (ValueError, KeyError, TypeError):
            return None
        if not token:
            return None
        client.headers[config.token_header] = f"{config.token_prefix}{token}"
    elif not list(_jar(client)):
        return None
    return client


def _jar(client: Client) -> CookieJar:
    for handler in client.opener.handlers:
        if isinstance(handler, HTTPCookieProcessor):
            return handler.cookiejar
    return CookieJar()


def _path_params(route: str) -> list[str]:
    return [next(group for group in match.groups() if group) for match in _PATH_PARAM.finditer(route)]


def _fill(route: str, value: str) -> str:
    return _PATH_PARAM.sub(quote(value, safe=""), route)


def _ids_in(body: str) -> list[str]:
    seen: list[str] = []
    for value in _ID_VALUE.findall(body):
        if value not in seen:
            seen.append(value)
    return seen


def _ok(result: HttpResult) -> bool:
    return 200 <= result.status < 300 and bool(result.body.strip())


def _targets(endpoints: list[Endpoint]) -> tuple[list[Endpoint], list[tuple[Endpoint, str, bool]]]:
    """Split GET routes into listings and object routes addressed by one id."""
    listings: list[Endpoint] = []
    objects: list[tuple[Endpoint, str, bool]] = []
    for endpoint in endpoints:
        if endpoint.method != "GET":
            continue
        in_path = _path_params(endpoint.route)
        if len(in_path) == 1:
            objects.append((endpoint, in_path[0], True))
        elif not in_path:
            id_params = [param for param in endpoint.params if _ID_PARAM.search(param)]
            if len(id_params) == 1 and len(endpoint.params) == 1:
                objects.append((endpoint, id_params[0], False))
            elif not endpoint.params:
                listings.append(endpoint)
    return listings, objects


def _resource(route: str) -> str:
    """First path segment without a plural "s": /orders/<id> and /order both give "order"."""
    segment = route.strip("/").split("/")[0].lower()
    return segment[:-1] if segment.endswith("s") else segment


def _private_ids(listing: Endpoint, owner: Client, other: Client) -> list[str]:
    """Ids the owner can list and the other user cannot: objects that belong to the owner."""
    mine = owner.get(listing.route)
    if not _ok(mine):
        return []
    theirs = other.get(listing.route)
    other_ids = set(_ids_in(theirs.body)) if _ok(theirs) else set()
    return [value for value in _ids_in(mine.body) if value not in other_ids][:MAX_IDS]


def run_access_checks(
    root: Path,
    base_url: str,
    config: AuthConfig | None = None,
    endpoints: list[Endpoint] | None = None,
) -> AttackReport:
    """Try to read each user's private objects as the other user and as an anonymous client."""
    config = config if config is not None else load_auth_config(root)
    report = AttackReport()
    if config is None:
        return report
    discovered = endpoints if endpoints is not None else discover_endpoints(root)
    listings, objects = _targets(discovered)
    report.endpoints = len(objects)
    if not objects or not listings:
        return report

    alice = login(base_url, config, config.users[0], "user A")
    bob = login(base_url, config, config.users[1], "user B")
    if alice is None or bob is None:
        return report
    anonymous = Client(base_url, "anonymous")
    clients = (alice, bob, anonymous)
    reported: set[tuple[str, str]] = set()

    # An id is only tried on object routes of the same resource as the listing it came
    # from, so an order id is never replayed against an unrelated public lookup.
    pairs = [
        (listing, [item for item in objects if _resource(item[0].route) == _resource(listing.route)])
        for listing in listings
    ]
    for owner, intruder, listing, related in (
        (owner, intruder, listing, related)
        for owner, intruder in ((alice, bob), (bob, alice))
        for listing, related in pairs
        if related
    ):
        for object_id in _private_ids(listing, owner, intruder):
            for endpoint, param, in_path in related:
                key = (endpoint.route, param)
                if key in reported or sum(c.requests for c in clients) >= MAX_REQUESTS:
                    continue
                path = _fill(endpoint.route, object_id) if in_path else endpoint.route
                params = None if in_path else {param: object_id}
                shown = f"GET {path}" + (f"?{urlencode(params)}" if params else "")
                expected = owner.get(path, params)
                if not _ok(expected) or object_id not in expected.body:
                    continue
                as_intruder = intruder.get(path, params)
                as_anonymous = anonymous.get(path, params)
                leaked_to_user = _ok(as_intruder) and _similar(as_intruder.body, expected.body)
                leaked_to_anyone = _ok(as_anonymous) and _similar(as_anonymous.body, expected.body)
                report.attempts.append(
                    Attempt(ATTACK_CLASS, endpoint.route, param, leaked_to_user or leaked_to_anyone)
                )
                if not (leaked_to_user or leaked_to_anyone):
                    continue
                reported.add(key)
                steps = [
                    {"label": f"Owner ({owner.label})", "request": shown, "status": expected.status,
                     "response": _excerpt(expected.body, object_id)},
                    {"label": f"Other signed-in user ({intruder.label})", "request": shown,
                     "status": as_intruder.status, "response": _excerpt(as_intruder.body, object_id)},
                    {"label": "No session", "request": shown, "status": as_anonymous.status,
                     "response": _excerpt(as_anonymous.body, object_id)},
                ]
                if leaked_to_anyone:
                    title = f"Private object readable without signing in on GET {endpoint.route}"
                    conclusion = (
                        f"Object {object_id} appears only in {owner.label}'s listings, yet a client "
                        "with no session received the same response as its owner."
                    )
                    severity, cwe = "critical", "CWE-306"
                else:
                    title = f"Broken access control (IDOR) confirmed on GET {endpoint.route}"
                    conclusion = (
                        f"Object {object_id} appears only in {owner.label}'s listings, yet "
                        f"{intruder.label} received the same response as its owner."
                    )
                    severity, cwe = "high", "CWE-639"
                proof = {
                    "type": ATTACK_CLASS,
                    "conclusion": conclusion,
                    "steps": steps,
                    "endpoint": f"GET {endpoint.route}",
                    "parameter": param,
                }
                report.findings.append(
                    ScannerFinding(
                        tool="tessera-attack",
                        rule_id=rule_id_for(ATTACK_CLASS, param),
                        title=title,
                        description=conclusion,
                        severity=severity,
                        confidence="high",
                        file_path=endpoint.route,
                        evidence=shown,
                        cwe=cwe,
                        owasp_category="A01:2021",
                        remediation=(
                            "Load the object through the signed-in user: check that its owner "
                            "matches the session before returning it, and return 404 otherwise."
                        ),
                        code_snippet=read_snippet(root, endpoint.file, endpoint.line, endpoint.line + 8),
                        proof=proof,
                    )
                )
    report.requests = sum(client.requests for client in clients)
    return report
