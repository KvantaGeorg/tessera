import time
from pathlib import Path

import pytest

from tessera.env import settings
from tessera.pipeline import local as local_runner
from tessera.pipeline.tools import ScannerFinding, ScannerResult, ScannerSpec


@pytest.fixture
def local_mode(monkeypatch):
    monkeypatch.setattr(settings, "local_mode", True)
    monkeypatch.setattr(settings, "auto_analysis_enabled", False)


def _wait_for_scan(client, scan_id: int) -> dict:
    for _ in range(100):
        scan = client.get(f"/api/scans/{scan_id}").json()
        if scan["status"] in {"passed", "failed", "error"}:
            return scan
        time.sleep(0.05)
    raise AssertionError(f"scan {scan_id} did not finish: {scan}")


def test_local_endpoints_are_hidden_without_local_mode(client, tmp_path):
    assert client.get("/api/local/status").status_code == 404
    assert client.get("/api/local/browse").status_code == 404
    assert client.post("/api/local/folders", json={"path": str(tmp_path)}).status_code == 404


def test_browse_lists_only_visible_folders(client, local_mode, tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / ".git").mkdir()
    (tmp_path / "notes.txt").write_text("x")

    body = client.get("/api/local/browse", params={"path": str(tmp_path)}).json()

    assert body["path"] == str(tmp_path.resolve())
    assert [item["name"] for item in body["directories"]] == ["app"]
    assert body["parent"] == str(tmp_path.resolve().parent)


def test_folder_must_be_an_existing_absolute_path(client, local_mode, tmp_path):
    missing = client.post("/api/local/folders", json={"path": str(tmp_path / "nope")})
    relative = client.post("/api/local/folders", json={"path": "some/folder"})

    assert missing.status_code == 400
    assert relative.status_code == 400


def test_folder_scan_runs_in_process_and_reuses_the_folder(
    client, local_mode, monkeypatch, tmp_path
):
    project = tmp_path / "shop"
    project.mkdir()
    (project / "app.py").write_text("password = 'hunter2'\n")

    def fake_scanner(target) -> ScannerResult:
        return ScannerResult(
            tool="gitleaks",
            findings=[
                ScannerFinding(
                    tool="gitleaks",
                    rule_id="generic-secret",
                    title="Hardcoded secret",
                    description="A secret is committed in the source.",
                    severity="high",
                    confidence="high",
                    file_path="app.py",
                    line_start=1,
                )
            ],
        )

    specs = (ScannerSpec(tool="gitleaks", runner=fake_scanner),)
    monkeypatch.setattr(local_runner, "installed_specs", lambda: specs)

    first = client.post("/api/local/folders", json={"path": str(project)}).json()
    scan = _wait_for_scan(client, first["scan_id"])

    assert first["full_name"] == "local/shop"
    assert scan["status"] == "failed"  # a high finding blocks the check
    assert scan["finding_count"] == 1

    # The same folder is not registered twice, and an unchanged folder is
    # still scanned in full on the next run.
    second = client.post("/api/local/folders", json={"path": str(project)}).json()
    rescan = _wait_for_scan(client, second["scan_id"])

    assert second["repository_id"] == first["repository_id"]
    assert rescan["finding_count"] == 1
    assert len(client.get("/api/repos").json()) == 1


def test_scan_reports_when_no_scanner_is_installed(client, local_mode, monkeypatch, tmp_path):
    monkeypatch.setattr(local_runner, "installed_specs", lambda: ())

    created = client.post("/api/local/folders", json={"path": str(tmp_path)}).json()
    scan = _wait_for_scan(client, created["scan_id"])

    assert scan["status"] == "error"
    assert "No scanner is installed" in scan["error_message"]


def test_local_model_must_be_on_this_machine(client, local_mode):
    remote = client.put(
        "/api/local/model", json={"base_url": "http://example.com/v1", "model": "m"}
    )
    with_credentials = client.put(
        "/api/local/model", json={"base_url": "http://user:pw@127.0.0.1:1234/v1", "model": "m"}
    )

    assert remote.status_code == 400
    assert with_credentials.status_code == 400
    assert client.get("/api/local/model").json()["source"] == "off"


def test_saved_local_model_is_used_for_analysis_and_can_be_turned_off(
    client, local_mode, monkeypatch
):
    from tessera.store.session import SessionLocal
    from tessera.review.endpoint import resolve_agent_endpoint

    saved = client.put(
        "/api/local/model",
        json={"base_url": "http://127.0.0.1:11434", "model": "qwen2.5-coder:14b"},
    ).json()

    assert saved == {
        "enabled": False,  # the fixture turns automatic analysis off
        "source": "saved",
        "model": "qwen2.5-coder:14b",
        "base_url": "http://127.0.0.1:11434/v1",
    }
    with SessionLocal() as db:
        endpoint = resolve_agent_endpoint(db)
        assert endpoint is not None
        assert (endpoint.provider, endpoint.response_format) == ("local", "none")

    # Outside local mode a saved local model is ignored.
    monkeypatch.setattr(settings, "local_mode", False)
    with SessionLocal() as db:
        assert resolve_agent_endpoint(db) is None
    monkeypatch.setattr(settings, "local_mode", True)

    cleared = client.put("/api/local/model", json={"base_url": "", "model": ""}).json()
    assert cleared["source"] == "off"


def test_models_are_listed_from_the_local_server(client, local_mode, monkeypatch):
    import httpx

    seen: list[str] = []

    def fake_get(url, timeout):
        seen.append(url)
        return httpx.Response(200, json={"data": [{"id": "b-model"}, {"id": "a-model"}]})

    monkeypatch.setattr(httpx, "get", fake_get)

    listed = client.get("/api/local/models", params={"base_url": "http://localhost:1234/v1/"})
    refused = client.get("/api/local/models", params={"base_url": "http://10.0.0.5:1234/v1"})

    assert listed.json() == {"models": ["a-model", "b-model"]}
    assert seen == ["http://localhost:1234/v1/models"]
    assert refused.status_code == 400


def test_findings_in_build_and_dependency_folders_are_dropped():
    from types import SimpleNamespace

    from tessera.pipeline.runner import drop_generated_findings

    paths = ["web/.next/prerender-manifest.json", "node_modules/x/key.js", "src/pay.py", None]
    kept = drop_generated_findings([SimpleNamespace(file_path=path) for path in paths])

    assert [finding.file_path for finding in kept] == ["src/pay.py", None]
