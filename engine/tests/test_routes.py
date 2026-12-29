"""Read and write endpoints for projects, checks and findings."""

from types import SimpleNamespace

import pytest

from factories import add_finding, add_job, add_repository, add_run
from tessera.env import settings
from tessera.store.kinds import ScanStatus

PROJECT = "acme/app"


@pytest.fixture
def stored(db):
    """One project with a failed check, its semgrep job and a single finding."""
    repo = add_repository(
        db, PROJECT, language_hint="Python", local_path="/workspace/sample-app"
    )
    run = add_run(
        db,
        repo,
        status=ScanStatus.FAILED,
        trigger_type="push",
        metrics_json={"findings": 1, "runtime_url": "http://target:5000"},
    )
    add_job(db, run, "semgrep")
    finding = add_finding(
        db,
        run,
        description="Unsanitized query",
        evidence="cursor.execute(query)",
        remediation="Use a parameterized query.",
    )
    return SimpleNamespace(repo_id=repo.id, run_id=run.id, finding_id=finding.id)


def fetch(client, path: str):
    """GET ``path`` and return the decoded body, insisting on a 200."""
    reply = client.get(path)
    assert reply.status_code == 200
    return reply.json()


def test_project_and_check_listings_show_the_stored_rows(client, stored):
    assert fetch(client, "/api/repos")[0]["full_name"] == PROJECT
    assert fetch(client, "/api/scans")[0]["id"] == stored.run_id


def test_check_detail_includes_jobs_runtime_and_findings(client, stored):
    detail = fetch(client, f"/api/scans/{stored.run_id}")
    assert detail["jobs"][0]["tool"] == "semgrep"
    assert detail["runtime"]["app_url"] == "http://target:5000"

    listed = fetch(client, f"/api/scans/{stored.run_id}/findings")
    assert listed[0]["id"] == stored.finding_id


def test_finding_detail_carries_project_sightings_and_fix_prompt(client, stored):
    finding = fetch(client, f"/api/findings/{stored.finding_id}")

    assert finding["repository"]["full_name"] == PROJECT
    assert finding["occurrences"][0]["scan_run_id"] == stored.run_id
    assert "Fix this security finding" in finding["fix_prompt"]
    assert PROJECT in finding["fix_prompt"]


def test_finding_can_be_marked_resolved(client, stored):
    reply = client.post(
        f"/api/findings/{stored.finding_id}/status", json={"status": "resolved"}
    )

    assert reply.status_code == 200
    assert reply.json()["status"] == "resolved"


def test_check_for_a_missing_project_is_a_404(client):
    reply = client.post("/api/scans", json={"repository_id": 99999, "scan_profile": "full"})

    assert reply.status_code == 404


def test_check_of_a_local_folder_is_recorded_without_a_queue(client, stored):
    reply = client.post(
        "/api/scans",
        json={"repository_id": stored.repo_id, "scan_profile": "targeted:ssrf"},
    )

    assert reply.status_code == 200
    created = reply.json()
    assert created["commit_sha"] == "demo-local"
    assert created["scan_profile"] == "targeted:ssrf"
    assert (created["status"], created["queued"]) == ("queued", False)


@pytest.mark.parametrize("listing", ["/api/repos", "/api/scans"])
def test_projects_outside_the_tracked_list_are_hidden(client, stored, monkeypatch, listing):
    monkeypatch.setattr(settings, "tracked_repositories", ["acme/other"])

    assert client.get(listing).json() == []
