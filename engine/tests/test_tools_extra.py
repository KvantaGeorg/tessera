import json
from pathlib import Path
from types import SimpleNamespace

from tessera.pipeline.sarif import build_sarif
from tessera.pipeline.tools import (
    _osv_findings,
    _trivy_misconfig_findings,
    _trufflehog_findings,
    semgrep_configs,
)


def test_semgrep_configs_default_and_override(monkeypatch):
    assert "p/secrets" in semgrep_configs()
    monkeypatch.setenv("TESSERA_SEMGREP_CONFIGS", "p/ci, p/python")
    assert semgrep_configs() == ["p/ci", "p/python"]


def test_trivy_misconfigurations_become_config_findings():
    data = {
        "Results": [
            {
                "Target": "Dockerfile",
                "Misconfigurations": [
                    {
                        "ID": "DS002",
                        "Title": "Image user should not be root",
                        "Severity": "HIGH",
                        "Status": "FAIL",
                        "Resolution": "Add a USER statement",
                        "CauseMetadata": {"StartLine": 3, "EndLine": 3},
                    },
                    {"ID": "DS026", "Title": "No HEALTHCHECK", "Severity": "LOW", "Status": "PASS"},
                ],
            }
        ]
    }
    findings = _trivy_misconfig_findings(data)
    assert len(findings) == 1
    assert findings[0].tool == "trivy-config"
    assert findings[0].rule_id == "DS002"
    assert findings[0].severity == "high"
    assert findings[0].line_start == 3


def test_osv_skips_what_trivy_already_reported():
    data = {
        "results": [
            {
                "source": {"path": "requirements.txt"},
                "packages": [
                    {
                        "package": {"name": "flask", "version": "0.5", "ecosystem": "PyPI"},
                        "vulnerabilities": [
                            {"id": "GHSA-aaaa", "aliases": ["CVE-2020-1"], "summary": "Known"},
                            {
                                "id": "GHSA-bbbb",
                                "aliases": ["CVE-2021-2"],
                                "summary": "New one",
                                "database_specific": {"severity": "MODERATE"},
                            },
                        ],
                    }
                ],
            }
        ]
    }
    findings = _osv_findings(data, {"CVE-2020-1"})
    assert [f.rule_id for f in findings] == ["CVE-2021-2"]
    assert findings[0].tool == "trivy"
    assert findings[0].severity == "medium"


def test_trufflehog_keeps_only_verified(tmp_path: Path):
    lines = [
        json.dumps({"DetectorName": "Github", "Verified": True, "Redacted": "ghp_****",
                    "SourceMetadata": {"Data": {"Filesystem": {"file": str(tmp_path / "a.env"), "line": 4}}}}),
        json.dumps({"DetectorName": "AWS", "Verified": False}),
        "not json",
    ]
    findings = _trufflehog_findings("\n".join(lines), tmp_path)
    assert len(findings) == 1
    assert findings[0].tool == "gitleaks"
    assert findings[0].file_path == "a.env"
    assert findings[0].severity == "critical"
    assert findings[0].evidence == "ghp_****"


def test_sarif_groups_by_tool_and_maps_levels():
    def finding(**kw):
        base = dict(tool="semgrep", rule_id="r1", title="T", description="D", severity="high",
                    remediation=None, cwe="CWE-89", file_path="app.py", line_start=5, line_end=None,
                    fingerprint="abc")
        base.update(kw)
        return SimpleNamespace(**base)

    sarif = build_sarif(
        [finding(), finding(fingerprint="def"), finding(tool="trivy", rule_id="CVE-1", severity="low", file_path=None)],
        commit_sha="deadbeef",
    )
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 2
    semgrep = sarif["runs"][0]
    assert len(semgrep["tool"]["driver"]["rules"]) == 1
    assert len(semgrep["results"]) == 2
    assert semgrep["results"][0]["level"] == "error"
    assert semgrep["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 5
    assert sarif["runs"][1]["results"][0]["level"] == "note"
    assert "locations" not in sarif["runs"][1]["results"][0]
