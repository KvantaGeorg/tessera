"""GitHub webhook deliveries: signature checks, pushes, pull requests, installs."""

import hashlib
import hmac
import json

import pytest
from sqlalchemy import select

from factories import add_repository, sha
from tessera.env import settings
from tessera.store.kinds import ScanStatus
from tessera.store.schema import Repository, ScanRun

HOOK_URL = "/webhooks/github"
SHARED_SECRET = "test-secret"  # set in conftest
PROJECT = "example-org/tessera-security"
ACCOUNT = {"login": "example-org", "type": "User"}
INSTALLATION_ID, GITHUB_REPO_ID = 12345, 98765


def sign(raw: bytes, secret: str) -> str:
    """The value GitHub would put in X-Hub-Signature-256 for ``raw``."""
    return "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()


def repository_document(slug: str = PROJECT, github_id: int = GITHUB_REPO_ID) -> dict:
    owner, name = slug.split("/")
    return {
        "id": github_id,
        "name": name,
        "full_name": slug,
        "owner": {"login": owner},
        "private": True,
        "default_branch": "main",
        "language": "Python",
    }


def push_event(branch: str = "main", commit: str = "a", ref: str | None = None) -> dict:
    return {
        "ref": ref or f"refs/heads/{branch}",
        "after": sha(commit),
        "repository": repository_document(),
        "installation": {"id": INSTALLATION_ID, "account": ACCOUNT},
    }


def pull_request_event(number: int, commit: str, branch: str, head_repo: str = PROJECT) -> dict:
    """An "opened" pull request against main of PROJECT."""
    event = push_event()
    event.update(
        action="opened",
        number=number,
        pull_request={
            "number": number,
            "head": {"sha": sha(commit), "ref": branch, "repo": {"full_name": head_repo}},
            "base": {"ref": "main", "repo": {"full_name": PROJECT}},
        },
    )
    return event


def installation_event(installation_id: int) -> dict:
    return {"action": "created", "installation": {"id": installation_id, "account": ACCOUNT}}


@pytest.fixture
def deliver(client):
    """Post an event the way GitHub does; ``signature`` overrides the computed one."""

    def post(event: str, document: dict, *, secret: str = SHARED_SECRET, signature: str | None = None):
        raw = json.dumps(document).encode("utf-8")
        return client.post(
            HOOK_URL,
            content=raw,
            headers={
                "Content-Type": "application/json",
                "X-GitHub-Event": event,
                "X-Hub-Signature-256": signature or sign(raw, secret),
            },
        )

    return post


@pytest.fixture
def manual_project(db):
    """PROJECT already known and switched to manual approval."""
    return add_repository(
        db,
        PROJECT,
        account_type="User",
        installation_id=INSTALLATION_ID,
        github_repo_id=GITHUB_REPO_ID,
        scan_mode="manual",
    )


@pytest.fixture
def only_demo_app_tracked(monkeypatch):
    monkeypatch.setattr(settings, "tracked_repositories", ["example-org/tessera-demo-app"])


@pytest.fixture
def installation_lists(monkeypatch):
    """Make the GitHub client report the given repositories for any installation."""

    def install(*documents: dict) -> None:
        monkeypatch.setattr(
            "tessera.github.client.GitHubAppClient.list_installation_repositories",
            lambda self, installation_id: list(documents),
        )

    return install


# --- authentication of the delivery ----------------------------------------


@pytest.mark.parametrize(
    "bad_credentials",
    [
        pytest.param({"signature": "sha256=bad"}, id="garbage-signature"),
        pytest.param({"secret": "development-only-change-me"}, id="old-default-secret"),
    ],
)
def test_delivery_with_wrong_signature_gets_401(deliver, bad_credentials):
    assert deliver("push", push_event(), **bad_credentials).status_code == 401


def test_delivery_is_refused_with_503_when_no_secret_is_configured(deliver, monkeypatch):
    from tessera.routes import github_hooks

    monkeypatch.setattr(github_hooks.settings, "github_webhook_secret", "")

    assert deliver("push", push_event()).status_code == 503


def test_ping_is_acknowledged(deliver):
    reply = deliver("ping", {"zen": "Keep it logically awesome."})

    assert reply.status_code == 200
    assert reply.json()["event"] == "ping"


# --- push ------------------------------------------------------------------


def test_push_to_default_branch_registers_project_and_queues_a_check(deliver, db):
    reply = deliver("push", push_event())

    assert reply.status_code == 200
    answer = reply.json()
    assert answer["queued"] is False
    assert answer["scan_run_id"] > 0

    project = db.scalar(select(Repository))
    assert project is not None
    assert project.full_name == PROJECT
    run = db.scalar(select(ScanRun))
    assert run is not None
    assert (run.branch, run.commit_sha) == ("main", sha("a"))
    assert run.status == ScanStatus.QUEUED.value


def test_push_to_feature_branch_is_checked_without_a_base_branch(deliver, db):
    reply = deliver("push", push_event(branch="feature/login", commit="d"))

    assert reply.status_code == 200
    answer = reply.json()
    assert answer["reused"] is False
    assert answer["branch"] == "feature/login"

    run = db.get(ScanRun, answer["scan_run_id"])
    assert run is not None
    assert run.base_branch is None
    assert run.branch == "feature/login"


def test_pushed_tag_starts_nothing(deliver, db):
    reply = deliver("push", push_event(ref="refs/tags/v1.0.0"))

    assert reply.status_code == 200
    assert reply.json()["status"] == "ignored"
    assert db.scalar(select(ScanRun)) is None


def test_push_outside_the_tracked_list_leaves_no_rows(deliver, db, only_demo_app_tracked):
    reply = deliver("push", push_event())

    assert reply.status_code == 200
    assert reply.json() == {"status": "ignored", "reason": "repository is not tracked"}
    assert db.scalar(select(ScanRun)) is None
    assert db.scalar(select(Repository)) is None


# --- manual approval -------------------------------------------------------


def test_manual_project_holds_the_check_until_it_is_approved(deliver, client, db, manual_project):
    reply = deliver("push", push_event())

    assert reply.status_code == 200
    answer = reply.json()
    assert answer["queued"] is False
    assert answer["approval_required"] is True

    held = db.scalar(select(ScanRun))
    assert held is not None
    assert held.status == ScanStatus.AWAITING_APPROVAL.value

    decision = client.post(f"/api/scans/{held.id}/approve")
    assert decision.status_code == 200
    assert decision.json()["status"] == ScanStatus.QUEUED.value


def test_denied_check_is_closed_and_cannot_be_approved_later(deliver, client, db, manual_project):
    reply = deliver("push", push_event())
    assert reply.status_code == 200
    run_id = reply.json()["scan_run_id"]
    why = "Do not scan this commit yet."

    decision = client.post(f"/api/scans/{run_id}/deny", json={"reason": why})

    assert decision.status_code == 200
    closed = decision.json()
    assert closed["finished_at"] is not None
    assert closed["status"] == ScanStatus.DENIED.value
    assert closed["metrics"]["approval"]["reason"] == why
    assert closed["metrics"]["approval"]["decision"] == "denied"

    stored = db.get(ScanRun, run_id)
    assert stored is not None
    assert stored.jobs == []
    assert stored.status == ScanStatus.DENIED.value

    assert client.post(f"/api/scans/{run_id}/approve").status_code == 409


def test_project_can_be_switched_to_manual_mode_over_the_api(deliver, client, db):
    deliver("push", push_event())
    project = db.scalar(select(Repository))
    assert project is not None

    reply = client.patch(f"/api/repos/{project.id}", json={"scan_mode": "manual"})

    assert reply.status_code == 200
    assert reply.json()["scan_mode"] == "manual"


# --- pull requests ---------------------------------------------------------


def test_opened_pull_request_from_the_same_project_queues_a_check(deliver, db):
    reply = deliver("pull_request", pull_request_event(12, "b", "feature/login"))

    assert reply.status_code == 200
    answer = reply.json()
    assert answer["event"] == "pull_request"
    assert answer["queued"] is False
    assert (answer["branch"], answer["base_branch"]) == ("feature/login", "main")

    run = db.scalar(select(ScanRun))
    assert run is not None
    assert run.source_repository is None
    assert run.trigger_type == "pull_request"
    assert run.pull_request_number == 12
    assert run.commit_sha == sha("b")
    assert (run.branch, run.base_branch) == ("feature/login", "main")


def test_pull_request_from_a_fork_records_where_the_code_lives(deliver, db):
    fork = "someone-else/tessera-security"
    reply = deliver("pull_request", pull_request_event(13, "c", "patch-1", head_repo=fork))

    assert reply.status_code == 200
    answer = reply.json()
    assert answer["branch"] == "patch-1"
    assert answer["status"] == "accepted"

    run = db.get(ScanRun, answer["scan_run_id"])
    assert run is not None
    assert run.pull_request_number == 13
    assert run.source_repository == fork


def test_pull_request_adopts_the_check_already_made_for_its_head_commit(deliver, db):
    first = deliver("push", push_event(branch="feature/login", commit="e"))
    assert first.status_code == 200

    reply = deliver("pull_request", pull_request_event(14, "e", "feature/login"))

    assert reply.status_code == 200
    answer = reply.json()
    assert answer["reused"] is True
    assert answer["pull_request_number"] == 14
    assert answer["scan_run_id"] == first.json()["scan_run_id"]

    runs = db.scalars(select(ScanRun)).all()
    assert len(runs) == 1
    assert runs[0].base_branch == "main"
    assert runs[0].trigger_type == "pull_request"


# --- installation ----------------------------------------------------------


def test_new_installation_imports_its_repositories(deliver, db, installation_lists):
    installation_lists(repository_document("example-org/demo-app", 55555))

    reply = deliver("installation", installation_event(777))

    assert reply.status_code == 200
    assert reply.json()["repositories_synced"] == 1
    imported = db.scalar(select(Repository))
    assert imported is not None
    assert imported.full_name == "example-org/demo-app"


def test_new_installation_imports_nothing_outside_the_tracked_list(
    deliver, db, installation_lists, only_demo_app_tracked
):
    installation_lists(repository_document("example-org/demo-app", 55556))

    reply = deliver("installation", installation_event(778))

    assert reply.status_code == 200
    assert reply.json()["repositories_synced"] == 0
    assert db.scalar(select(Repository)) is None
