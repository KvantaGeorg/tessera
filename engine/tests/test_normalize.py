"""Turning a ZAP JSON report into findings."""

from tessera.pipeline.normalize import normalize_zap_report

SITE = "http://target:5000"


def zap_report(*alerts: dict) -> dict:
    return {"site": [{"@name": SITE, "alerts": list(alerts)}]}


def zap_alert(plugin: str, name: str, risk: str, *, hits: list[dict], **extra) -> dict:
    return {"pluginid": plugin, "alert": name, "riskdesc": risk, "instances": hits, **extra}


def test_alert_fields_are_mapped_onto_the_finding():
    missing_csp = zap_alert(
        "10038",
        "Content Security Policy (CSP) Header Not Set",
        "Medium (High)",
        confidence="High",
        cweid="693",
        tags=["OWASP_2021_A05"],
        desc="No Content-Security-Policy header was sent with the response.",
        solution="Send a Content-Security-Policy header from the web server.",
        hits=[{"uri": f"{SITE}/", "method": "GET", "param": "", "evidence": ""}],
    )

    findings = normalize_zap_report(zap_report(missing_csp), SITE)

    assert len(findings) == 1
    (finding,) = findings
    mapped = {
        name: getattr(finding, name)
        for name in ("tool", "rule_id", "severity", "confidence", "file_path", "cwe", "owasp_category")
    }
    assert mapped == {
        "tool": "zap",
        "rule_id": "zap-10038",
        "severity": "medium",
        "confidence": "high",
        "file_path": "/",
        "cwe": "CWE-693",
        "owasp_category": "A05:2021",
    }
    assert finding.evidence is not None
    assert f"GET {SITE}/" in finding.evidence
