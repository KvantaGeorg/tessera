"""Evidence attached to findings: snippets, attack paths, proofs, re-checks and ranking."""

from pathlib import Path

import pytest
from sqlalchemy import select

from factories import add_repository, add_run, reported, write_tree
from tessera.sandbox.attacks import Attempt, HttpResult, run_attacks
from tessera.sandbox.recheck import apply_attack_results
from tessera.store.schema import Finding, FindingInsight
from tessera.triage.evidence import attach_code_evidence, read_snippet
from tessera.triage.paths import python_attack_path
from tessera.triage.ranking import priority_for
from tessera.triage.records import get_insight, store_findings
from tessera.triage.surface import discover_endpoints

TARGET = "http://target:5000"

# A small Flask service with a hard-coded key, an injectable SQL lookup, an
# injectable shell command and one handler that validates its input.
SERVICE = '''\
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)

API_KEY = "sk_live_not_a_real_key_4242424242"


@app.get("/user")
def show_user():
    user_id = request.args.get("id", "1")
    query = f"SELECT name FROM users WHERE id = {user_id}"
    found = sqlite3.connect("users.db").execute(query).fetchone()
    return str(found)


@app.get("/ping")
def ping_host():
    host = request.args.get("host", "127.0.0.1")
    return subprocess.check_output(f"echo {host}", shell=True, text=True)


@app.get("/safe")
def paged():
    page = int(request.args.get("page", "1"))
    return str(page)
'''


def line_of(fragment: str) -> int:
    """1-based number of the only line of SERVICE that contains ``fragment``."""
    (number,) = [
        index
        for index, text in enumerate(SERVICE.splitlines(), start=1)
        if fragment in text
    ]
    return number


@pytest.fixture
def service(tmp_path: Path) -> Path:
    """SERVICE on disk next to a manifest that pins flask and requests."""
    manifest = "flask==3.0.0\nrequests==2.19.0\n"
    return write_tree(tmp_path, {"app.py": SERVICE, "requirements.txt": manifest})


@pytest.fixture
def project(db):
    return add_repository(db, "o/r", account_type="User")


# --- static evidence -------------------------------------------------------


def test_snippet_marks_the_requested_line_and_hides_the_secret(service):
    snippet = read_snippet(service, "app.py", line_of("API_KEY"), redact=True)

    assert snippet is not None
    (marked,) = [line for line in snippet["lines"] if line["highlight"]]
    assert "API_KEY" in marked["text"]
    assert "sk_live" not in marked["text"]


def test_snippet_refuses_paths_that_leave_the_checkout(service):
    assert read_snippet(service, "../outside.py", 1) is None


def test_path_runs_from_route_through_parameter_to_the_query(service):
    steps = python_attack_path(service, "app.py", line_of(".execute(query)"))

    assert steps is not None
    assert [step["kind"] for step in steps] == ["entry", "source", "flow", "sink"]
    entry, source = steps[0], steps[1]
    assert entry["label"] == "Reachable at GET /user"
    assert "'id'" in source["label"]


def test_no_path_is_reported_when_nothing_comes_from_a_request(tmp_path):
    write_tree(tmp_path, {"app.py": "def f():\n    q = 'x'\n    db.execute(q)\n"})

    assert python_attack_path(tmp_path, "app.py", 3) is None


def test_vulnerable_dependency_is_reachable_only_if_imported(service):
    def advisory(cve: str, package: str, version: str):
        return reported(
            "trivy",
            cve,
            confidence="high",
            file_path="requirements.txt",
            remediation=f"Upgrade {package} from {version} to a fixed version.",
        )

    never_imported = advisory("CVE-1", "requests", "2.19.0")
    imported = advisory("CVE-2", "flask", "3.0.0")

    attach_code_evidence(service, [never_imported, imported])

    assert never_imported.reachability["imported"] is False
    assert imported.reachability["imported"] is True


def test_discovery_lists_each_route_with_its_query_parameters(service):
    parameters = {
        (endpoint.method, endpoint.route): endpoint.params
        for endpoint in discover_endpoints(service)
    }

    assert parameters[("GET", "/user")] == ["id"]
    assert parameters[("GET", "/ping")] == ["host"]


# --- live proofs -----------------------------------------------------------


def page(status: int, body: str) -> HttpResult:
    return HttpResult(status, body, "text/html")


def vulnerable_service(method: str, url: str, params: dict[str, str]) -> HttpResult:
    """Behaves like SERVICE would: /user and /ping are injectable, /safe is not."""
    if url.endswith("/ping"):
        host = params.get("host", "")
        if ";echo " not in host:
            return page(200, host)
        before, injected = host.split(";echo ", 1)
        return page(200, before.split(";")[0] + "\n" + injected.replace("$((40+2))", "42"))
    if url.endswith("/user"):
        user_id = params.get("id", "")
        broken = "'" in user_id or user_id.endswith("AND 1=2")
        return page(404, "User not found") if broken else page(200, "User: alice")
    return HttpResult(200, params.get("page", ""), "text/plain")


def shell_complains_about_quotes(method: str, url: str, params: dict[str, str]) -> HttpResult:
    if "'" in params.get("host", ""):
        return page(500, "Command failed: /bin/sh: 1: Syntax error: Unterminated quoted string")
    return page(200, "Checking host")


def sqlite_complains_about_quotes(method: str, url: str, params: dict[str, str]) -> HttpResult:
    if url.endswith("/user") and "'" in params.get("id", ""):
        return page(500, 'Database error: unrecognized token: "\'"')
    return page(200, "ok " + params.get("id", "") + params.get("host", ""))


def test_both_injections_are_proven_and_the_safe_route_is_left_alone(service):
    outcome = run_attacks(service, TARGET, classes=("sqli", "cmdi"), send=vulnerable_service)

    proven = {(finding.rule_id, finding.file_path) for finding in outcome.findings}
    assert ("tessera-attack-sqli:id", "/user") in proven
    assert ("tessera-attack-cmdi:host", "/ping") in proven
    assert "/safe" not in {finding.file_path for finding in outcome.findings}


def test_sql_injection_proof_comes_with_steps_path_and_code(service):
    outcome = run_attacks(service, TARGET, classes=("sqli", "cmdi"), send=vulnerable_service)

    injection = next(
        finding for finding in outcome.findings if finding.rule_id == "tessera-attack-sqli:id"
    )
    assert injection.proof["technique"] == "Boolean-based SQL injection"
    assert len(injection.proof["steps"]) == 3
    assert injection.attack_path and injection.attack_path[-1]["kind"] == "sink"
    assert injection.code_snippet
    assert any(line["highlight"] for line in injection.code_snippet["lines"])


def test_shell_syntax_error_does_not_count_as_sql_injection(service):
    outcome = run_attacks(service, TARGET, classes=("sqli",), send=shell_complains_about_quotes)

    assert [finding for finding in outcome.findings if finding.file_path == "/ping"] == []


def test_database_error_is_classified_as_error_based_injection(service):
    outcome = run_attacks(service, TARGET, classes=("sqli",), send=sqlite_complains_about_quotes)

    on_user = [finding for finding in outcome.findings if finding.file_path == "/user"]
    assert on_user
    assert on_user[0].proof["technique"] == "Error-based SQL injection"


# --- re-checks and ranking -------------------------------------------------


def test_failed_replay_resolves_the_finding_and_a_working_one_reopens_it(db, project):
    exploit = reported(
        "tessera-attack",
        "tessera-attack-sqli:id",
        severity="critical",
        confidence="high",
        file_path="/user",
        proof={"steps": []},
    )
    store_findings(db, add_run(db, project, "a"), [exploit])

    # Next commit: the same request no longer works, so the fix is verified.
    after_fix = add_run(db, project, "b")
    summary = apply_attack_results(db, after_fix, [Attempt("sqli", "/user", "id", False)])
    stored = db.scalar(select(Finding).where(Finding.rule_id == "tessera-attack-sqli:id"))
    insight = db.scalar(select(FindingInsight).where(FindingInsight.finding_id == stored.id))
    assert summary["verified_fixes"] == 1
    assert stored.status == "resolved"
    assert insight.verification_json["status"] == "fixed_verified"
    assert priority_for(stored, insight)["score"] == 0

    # A later commit brings the hole back: the finding is open again.
    regression = add_run(db, project, "c")
    store_findings(db, regression, [exploit])
    summary = apply_attack_results(db, regression, [Attempt("sqli", "/user", "id", True)])
    db.refresh(stored)
    assert summary["reopened"] == 1
    assert stored.status == "reopened"
    assert get_insight(db, stored.id).verification_json is None


def test_proven_medium_outranks_unproven_high(db, project):
    exploited = reported(
        "tessera-attack",
        "tessera-attack-xss:q",
        severity="medium",
        confidence="high",
        file_path="/search",
        proof={"steps": []},
    )
    suspected = reported("semgrep", severity="high", file_path="app.py", line_start=3)
    store_findings(db, add_run(db, project, "d"), [exploited, suspected])

    def score(tool: str) -> int:
        row = db.scalar(select(Finding).where(Finding.tool == tool))
        return priority_for(row, get_insight(db, row.id))["score"]

    assert score("tessera-attack") > score("semgrep")
