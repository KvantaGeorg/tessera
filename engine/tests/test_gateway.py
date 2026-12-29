"""The agent gateway bridge: review runs, plan runs and their audit trail."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from factories import add_finding, add_repository, add_run
from tessera.env import settings
from tessera.review import gateway
from tessera.store.kinds import ScanStatus
from tessera.store.schema import GatewayRun

KNOWN_FINGERPRINT = "fp-gateway"


def verdicts(fingerprints, summary="One confirmed injection.") -> str:
    """The JSON an agent returns when it confirms every given fingerprint."""
    entries = [
        {"fingerprint": value, "triage": "confirmed", "confidence": "high",
         "remediation": "Use parameterized queries."}
        for value in fingerprints
    ]
    return json.dumps({"summary": summary, "findings": entries})


def finished(run_id: str, output: str, **extra) -> dict:
    return {"status": "completed", "run_id": run_id, "output": output, **extra}


class ScriptedGateway:
    """Gateway double that replays a fixed list of poll responses."""

    toolset_names = ("security",)

    def __init__(self, *polls: dict) -> None:
        self._polls = list(polls)
        self.submitted: SimpleNamespace | None = None

    def toolsets(self):
        return {"data": [{"name": name, "enabled": True} for name in self.toolset_names]}

    def create_run(self, payload, *, session_key, idempotency_key):
        self.submitted = SimpleNamespace(
            payload=payload, session_key=session_key, idempotency_key=idempotency_key
        )
        return {"run_id": "run_1", "status": "started"}

    def get_run(self, run_id):
        if self._polls:
            return self._polls.pop(0)
        return {"status": "running", "run_id": run_id}


class EchoGateway:
    """Gateway double that confirms whatever findings each request carries."""

    def __init__(self) -> None:
        self.request_sizes: list[int] = []
        self._answers: dict[str, str] = {}

    def toolsets(self):
        return {"data": [{"name": "security"}]}

    def create_run(self, payload, *, session_key, idempotency_key):
        document = json.loads(payload["input"].split("Raw findings:\n", 1)[1])
        sent = [item["fingerprint"] for item in document["findings"]]
        self.request_sizes.append(len(sent))
        run_id = f"run_{len(self.request_sizes)}"
        self._answers[run_id] = verdicts(sent, summary=f"batch {run_id}")
        return {"run_id": run_id, "status": "started"}

    def get_run(self, run_id):
        return finished(run_id, self._answers[run_id], model="security")


@pytest.fixture
def gateway_key(monkeypatch):
    """Configure a gateway key and a short timeout, as a deployed engine has."""
    monkeypatch.setattr(settings, "gateway_api_key", "test-gateway-key")
    monkeypatch.setattr(settings, "gateway_timeout_seconds", 5)


@pytest.fixture
def failed_run(db):
    """A failed check of acme/app holding one SQL finding the agent can review."""
    run = add_run(
        db, add_repository(db, "acme/app"), "c", status=ScanStatus.FAILED, trigger_type="push"
    )
    add_finding(
        db, run, rule_id="rule", title="Unsanitized SQL", line_start=10,
        fingerprint=KNOWN_FINGERPRINT,
    )
    return run


def only_audit(db) -> GatewayRun:
    row = db.scalar(select(GatewayRun))
    assert row is not None
    return row


def test_review_run_is_keyed_to_the_repository_and_audited(
    db, failed_run, gateway_key, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "gateway_session_prefix", "tessera:repo")
    agent = ScriptedGateway(
        {"status": "running", "run_id": "run_1"},
        finished("run_1", verdicts([KNOWN_FINGERPRINT]), model="hermes-agent"),
    )

    outcome = gateway.run_agent_analysis(db, failed_run, client=agent, poll_interval=0)

    review = outcome.result
    assert review.summary == "One confirmed injection."
    assert review.provider == "gateway"
    assert review.findings[0].fingerprint == KNOWN_FINGERPRINT

    audit = only_audit(db)
    assert (audit.run_id, audit.status) == ("run_1", "completed")
    assert audit.session_key == "tessera:repo:1"
    assert audit.session_id.startswith("tessera-repo-1-analysis-")

    assert agent.submitted is not None
    assert agent.submitted.session_key == "tessera:repo:1"
    assert agent.submitted.payload["session_id"] == audit.session_id
    assert agent.submitted.idempotency_key.startswith("tessera-scan-")


def test_unparseable_reply_fails_the_audit_row(db, failed_run, gateway_key) -> None:
    agent = ScriptedGateway(finished("run_1", "not json"))

    with pytest.raises(Exception):
        gateway.run_agent_analysis(db, failed_run, client=agent, poll_interval=0)

    audit = only_audit(db)
    assert audit.status == "failed"
    assert "not valid JSON" in (audit.error or "")


def test_absent_security_toolset_aborts_the_review(db, failed_run, gateway_key) -> None:
    class WebOnlyGateway(ScriptedGateway):
        toolset_names = ("web",)

    with pytest.raises(gateway.GatewayError, match="security plugin"):
        gateway.run_agent_analysis(db, failed_run, client=WebOnlyGateway(), poll_interval=0)

    audit = only_audit(db)
    assert audit.status == "failed"
    assert "security plugin" in (audit.error or "")


def test_review_without_a_gateway_key_is_refused(db, failed_run) -> None:
    with pytest.raises(gateway.GatewayError):
        gateway.run_agent_analysis(db, failed_run)


def test_plan_run_stores_the_validated_plan(db, failed_run, gateway_key) -> None:
    proposal = {
        "profile": "code",
        "code_tools": ["gitleaks", "semgrep"],
        "dast_profile": None,
        "targeted_probes": [],
        "reasoning": "Documentation-only change.",
        "confidence": "high",
    }
    agent = ScriptedGateway(finished("run_plan", json.dumps(proposal)))

    plan, audit = gateway.run_agent_scan_plan(
        db,
        failed_run,
        changed_files=["README.md"],
        total_files=4,
        available_tools=["gitleaks", "semgrep", "trivy"],
        client=agent,
        poll_interval=0,
    )

    assert plan["profile"] == "code"
    assert audit.status == "completed"
    assert audit.session_id == f"tessera-repo-1-plan-{failed_run.id}"
    assert audit.meta_json["kind"] == "scan_plan"
    assert audit.meta_json["plan"]["profile"] == "code"


def test_review_selection_prefers_severe_and_proven_findings(monkeypatch) -> None:
    monkeypatch.setattr(gateway, "ANALYSIS_MAX_FINDINGS", 10)
    ladder = ["info", "low", "medium", "high", "critical"]
    candidates = [
        SimpleNamespace(id=number, severity=level, tool="zap")
        for number, level in enumerate(ladder * 4)
    ]
    candidates.append(SimpleNamespace(id=99, severity="high", tool="tessera-attack"))

    kept = gateway._select_analysis_findings(candidates)

    assert len(kept) == 10
    assert kept[0].severity == "critical"
    assert any(item.tool == "tessera-attack" for item in kept)
    assert [item.severity for item in kept[:9]] == ["critical"] * 4 + ["high"] * 5


def test_many_findings_are_reviewed_in_several_requests(
    db, failed_run, gateway_key, monkeypatch
) -> None:
    monkeypatch.setattr(gateway, "ANALYSIS_BATCH_SIZE", 5)
    monkeypatch.setattr(gateway, "ANALYSIS_MAX_FINDINGS", 12)
    # Eleven more findings on top of the seeded one: twelve in total.
    for number in range(11):
        add_finding(
            db, failed_run, tool="zap", rule_id=f"rule-{number}", title=f"Finding {number}",
            severity="medium", confidence="medium", fingerprint=f"fp-{number}",
            owasp_category=None, cwe=None, file_path=None, line_start=None,
        )
    agent = EchoGateway()

    outcome = gateway.run_agent_analysis(db, failed_run, client=agent, poll_interval=0)

    assert agent.request_sizes == [5, 5, 2]
    assert len(outcome.result.findings) == 12
    assert len(outcome.audits) == 3
    assert len({audit.run_id for audit in outcome.audits}) == 3


def test_audit_rows_are_listed_by_the_api(client, db, failed_run) -> None:
    db.add(
        GatewayRun(
            scan_run_id=failed_run.id,
            repository_id=failed_run.repository_id,
            run_id="run_api",
            status="completed",
            model="hermes-agent",
            session_id="tessera-repo-1",
            session_key="tessera:repo:1",
            output=verdicts([KNOWN_FINGERPRINT]),
        )
    )
    db.commit()

    listing = client.get("/api/agent-runs")

    assert listing.status_code == 200
    newest = listing.json()[0]
    assert newest["run_id"] == "run_api"
    assert newest["repository"]["full_name"] == "acme/app"
    assert newest["scan"]["id"] == failed_run.id
