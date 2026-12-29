"""Tests for the expanded proof engine: redirects, templates and header splitting."""

from pathlib import Path

from tessera.sandbox.attacks import HttpResult, run_attacks


APP = '''
from flask import Flask, make_response, redirect, render_template_string, request

app = Flask(__name__)


@app.get("/go")
def go():
    return redirect(request.args.get("next", "/"))


@app.get("/hello")
def hello():
    return render_template_string(request.args.get("name", "hi"))


@app.get("/set")
def set_header():
    response = make_response("ok")
    response.headers["X-Echo"] = request.args.get("value", "")
    return response
'''


def _write_app(root: Path) -> Path:
    (root / "app.py").write_text(APP)
    return root


def _sender(method: str, url: str, params: dict[str, str]) -> HttpResult:
    product = str(7919 * 104729)
    if url.endswith("/go"):
        value = params.get("next", "")
        if value.startswith(("http", "//")):
            return HttpResult(302, "", "text/html", headers={"location": value})
        return HttpResult(200, "home", "text/html")
    if url.endswith("/hello"):
        value = params.get("name", "")
        if "7919*104729" in value:
            return HttpResult(200, f"<p>{product}</p>", "text/html")
        return HttpResult(200, "<p>hi</p>", "text/html")
    if url.endswith("/set"):
        value = params.get("value", "")
        headers = {}
        if "\r\n" in value:
            headers["x-tessera-probe"] = value.split("X-Tessera-Probe: ", 1)[-1]
        return HttpResult(200, "ok", "text/html", headers=headers)
    return HttpResult(200, "safe", "text/plain")


def test_open_redirect_template_injection_and_crlf_are_proven(tmp_path: Path) -> None:
    root = _write_app(tmp_path)

    report = run_attacks(
        root,
        "http://target:5000",
        classes=("open_redirect", "ssti", "crlf"),
        send=_sender,
    )

    proven = {finding.rule_id for finding in report.findings}
    assert "tessera-attack-open_redirect:next" in proven
    assert "tessera-attack-ssti:name" in proven
    assert "tessera-attack-crlf:value" in proven

    ssti = next(f for f in report.findings if f.rule_id == "tessera-attack-ssti:name")
    assert ssti.proof is not None
    assert "7919" in ssti.proof["steps"][0]["request"]
    assert "104729" in ssti.proof["steps"][0]["request"]
    assert ssti.severity == "critical"
    assert ssti.cwe == "CWE-1336"

    redirect = next(
        f for f in report.findings if f.rule_id == "tessera-attack-open_redirect:next"
    )
    assert redirect.proof is not None
    assert "Location" in redirect.proof["steps"][0]["response"]
    assert redirect.cwe == "CWE-601"

    crlf = next(f for f in report.findings if f.rule_id == "tessera-attack-crlf:value")
    assert crlf.proof is not None
    assert crlf.cwe == "CWE-93"


def test_new_probes_stay_silent_on_a_safe_app(tmp_path: Path) -> None:
    root = _write_app(tmp_path)

    def safe_sender(method: str, url: str, params: dict[str, str]) -> HttpResult:
        return HttpResult(200, "nothing here", "text/plain")

    report = run_attacks(
        root,
        "http://target:5000",
        classes=("open_redirect", "ssti", "crlf"),
        send=safe_sender,
    )

    assert report.findings == []
