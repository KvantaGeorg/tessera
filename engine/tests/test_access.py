"""Signed-in access-control checks against a real local HTTP server."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

import pytest

from tessera.sandbox.access import AuthConfigError, load_auth_config, run_access_checks

SOURCE = '''
from flask import Flask
app = Flask(__name__)

@app.post("/login")
def login(): ...

@app.get("/orders")
def orders(): ...

@app.get("/orders/<int:order_id>")
def order_detail(order_id): ...

@app.get("/invoices/<int:order_id>")
def invoice_detail(order_id): ...

@app.get("/user")
def user():
    return request.args.get("id")
'''
USERS = {"alice": ("alice-sandbox", 1), "bob": ("bob-sandbox", 2)}
ORDERS = {101: 1, 102: 1, 201: 2}
AUTH = {
    "login": {"method": "POST", "path": "/login", "format": "form"},
    "users": [
        {"username": "alice", "password": "alice-sandbox"},
        {"username": "bob", "password": "bob-sandbox"},
    ],
}


def _handler(vulnerable: bool, public: bool = False):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # noqa: D401
            pass

        def _user(self):
            cookie = self.headers.get("Cookie", "")
            return int(cookie.split("uid=")[1].split(";")[0]) if "uid=" in cookie else None

        def _send(self, status, payload, cookie=None):
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if cookie:
                self.send_header("Set-Cookie", cookie)
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
            password, uid = USERS.get(form.get("username", [""])[0], (None, None))
            if password is None or form.get("password", [""])[0] != password:
                return self._send(401, {"error": "bad login"})
            self._send(200, {"ok": True}, cookie=f"uid={uid}; Path=/")

        def do_GET(self):
            uid = self._user()
            parts = self.path.strip("/").split("/")
            if parts == ["orders"]:
                if uid is None:
                    return self._send(401, {"error": "sign in"})
                return self._send(200, [{"id": i, "user_id": owner} for i, owner in ORDERS.items() if owner == uid])
            if self.path.startswith("/user?id="):
                # Public lookup of an unrelated resource: must never be reported.
                return self._send(200, {"id": self.path.split("=")[1], "public": True})
            if len(parts) == 2 and parts[0] in {"orders", "invoices"} and parts[1].isdigit():
                order_id = int(parts[1])
                owner = ORDERS.get(order_id)
                open_route = parts[0] == "orders" and vulnerable
                if owner is None or (uid is None and not (open_route and public)):
                    return self._send(404, {"error": "not found"})
                if not open_route and owner != uid:
                    return self._send(404, {"error": "not found"})
                return self._send(200, {"id": order_id, "owner": owner, "kind": parts[0]})
            self._send(404, {"error": "not found"})

    return Handler


@pytest.fixture
def serve():
    servers = []

    def start(vulnerable: bool, public: bool = False) -> str:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(vulnerable, public))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}"

    yield start
    for server in servers:
        server.shutdown()


def _repo(tmp_path: Path, auth=AUTH) -> Path:
    (tmp_path / "app.py").write_text(SOURCE)
    config = {"mode": "dockerfile"}
    if auth is not None:
        config["auth"] = auth
    (tmp_path / "tessera.runtime.json").write_text(json.dumps(config))
    return tmp_path


def test_idor_is_proven_on_the_route_without_an_owner_check(tmp_path, serve):
    report = run_access_checks(_repo(tmp_path), serve(vulnerable=True))
    assert [f.file_path for f in report.findings] == ["/orders/<int:order_id>"]
    finding = report.findings[0]
    assert finding.rule_id == "tessera-attack-idor:order_id"
    assert finding.severity == "high" and finding.cwe == "CWE-639"
    steps = finding.proof["steps"]
    assert steps[0]["status"] == 200 and steps[1]["status"] == 200 and steps[2]["status"] == 404
    assert {a.route for a in report.attempts} == {"/orders/<int:order_id>"}


def test_object_readable_without_a_session_is_critical(tmp_path, serve):
    report = run_access_checks(_repo(tmp_path), serve(vulnerable=True, public=True))
    assert len(report.findings) == 1
    assert report.findings[0].severity == "critical"
    assert report.findings[0].cwe == "CWE-306"


def test_safe_app_produces_no_findings(tmp_path, serve):
    report = run_access_checks(_repo(tmp_path), serve(vulnerable=False))
    assert report.findings == []
    assert report.attempts and not any(a.success for a in report.attempts)


def test_no_auth_block_means_no_checks(tmp_path, serve):
    report = run_access_checks(_repo(tmp_path, auth=None), serve(vulnerable=True))
    assert report.findings == [] and report.requests == 0


def test_wrong_password_stops_quietly(tmp_path, serve):
    auth = {**AUTH, "users": [{"username": "alice", "password": "nope"}, AUTH["users"][1]]}
    report = run_access_checks(_repo(tmp_path, auth=auth), serve(vulnerable=True))
    assert report.findings == []


def test_auth_block_needs_two_users(tmp_path):
    with pytest.raises(AuthConfigError):
        load_auth_config(_repo(tmp_path, auth={**AUTH, "users": AUTH["users"][:1]}))
