"""Raw findings are folded into the issues a person actually reads."""

from factories import add_repository, add_run, reported
from tessera.triage.grouping import summarize
from tessera.triage.records import store_findings

CLICKJACKING = "Missing Anti-clickjacking Header"


def static_hit(rule: str, line: int, cwe: str, message: str):
    return reported("semgrep", rule, description=message, file_path="app.py", line_start=line, cwe=cwe)


def missing_header(path: str):
    return reported(
        "zap",
        "zap-10020",
        title=CLICKJACKING,
        severity="medium",
        file_path=path,
        cwe="CWE-1021",
    )


def outdated_requests(cve: str):
    return reported(
        "trivy",
        cve,
        severity="medium",
        confidence="high",
        file_path="requirements.txt",
        remediation="Upgrade requests from 2.19.0 to a fixed version.",
    )


def proven_command_injection():
    """An exploit on GET /ping whose attack path ends on app.py line 14."""
    return reported(
        "tessera-attack",
        "tessera-attack-cmdi:host",
        title="Command injection confirmed on GET /ping",
        severity="critical",
        confidence="high",
        file_path="/ping",
        cwe="CWE-78",
        proof={"endpoint": "GET /ping", "steps": []},
        attack_path=[
            {"kind": "entry", "label": "Reachable at GET /ping", "file": "app.py", "line": 10},
            {"kind": "sink", "label": "sink", "file": "app.py", "line": 14},
        ],
    )


def test_related_findings_collapse_into_one_issue_each(client, db):
    raw = [
        proven_command_injection(),
        # Two static hits on the same sink: they belong to the exploit above.
        static_hit(
            "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true",
            14,
            "CWE-78: OS Command Injection",
            "Found 'subprocess' function with 'shell=True'. This is dangerous.",
        ),
        static_hit(
            "python.flask.security.injection.subprocess-injection.subprocess-injection",
            13,
            "CWE-78",
            "Detected user input entering a subprocess call.",
        ),
        # Unrelated code problem, stays on its own.
        static_hit(
            "python.flask.security.audit.debug-enabled.debug-enabled",
            40,
            "CWE-489",
            "Detected Flask app with debug=True. Do not deploy.",
        ),
        *(missing_header(path) for path in ("/", "/ping", "/search")),
        *(outdated_requests(cve) for cve in ("CVE-1", "CVE-2")),
    ]
    run = add_run(db, add_repository(db, "o/r", account_type="User"))
    store_findings(db, run, raw)

    reply = client.get(f"/api/scans/{run.id}/issues")

    assert reply.status_code == 200
    issues, totals = reply.json()["issues"], reply.json()["summary"]
    assert totals["raw_findings"] == 9
    # Counted: the exploit, the debug flag and the dependency. Hardening is left out.
    assert totals["issues"] == 3
    assert summarize(issues)["proven"] == 1

    first = issues[0]
    assert first["proven"] is True
    assert first["category"] == "exploit"
    assert len(first["members"]) == 3

    titled = {issue["title"]: issue for issue in issues}
    assert "Detected Flask app with debug=True." in titled
    headers = titled[CLICKJACKING]
    assert len(headers["members"]) == 3
    assert headers["category"] == "hardening"
    assert titled["requests 2.19.0 has 2 known vulnerabilities"]["category"] == "dependency"
