"""The direct model review: request shape, validation and the HTTP endpoint."""

import json

import pytest

from factories import add_finding, add_repository, add_run
from tessera.env import settings
from tessera.review import analyst
from tessera.review.selection import set_active_agent
from tessera.store.kinds import ScanStatus
from tessera.store.schema import ScanRun

FINGERPRINT = "fp-1"


def verdict(fingerprint: str = FINGERPRINT, **extra) -> dict:
    """One per-finding entry of a model reply; ``extra`` overrides or adds keys."""
    entry = {
        "fingerprint": fingerprint,
        "triage": "confirmed",
        "confidence": "high",
        "remediation": "Use parameterized queries.",
    }
    return {**entry, **extra}


def reply(summary: str, *entries: dict) -> dict:
    return {"summary": summary, "findings": list(entries)}


class ChatCompletion:
    """Minimal stand-in for the HTTP response of a chat-completions call."""

    status_code = 200

    def __init__(self, document: dict) -> None:
        self._text = json.dumps(document)

    def json(self) -> dict:
        return {"choices": [{"message": {"content": self._text}}]}


@pytest.fixture
def model_replies(monkeypatch):
    """Route the analyst's HTTP call to a canned reply and record each request.

    Returns a function that sets the reply; the list of recorded requests is
    available as its ``requests`` attribute.
    """
    monkeypatch.setattr(settings, "agent_api_key", "test-agent-key")
    state: dict = {}
    requests: list[dict] = []

    def post(url: str, **options):
        requests.append({"url": url, **options})
        return ChatCompletion(state["document"])

    def answer_with(document: dict) -> None:
        state["document"] = document

    answer_with.requests = requests
    monkeypatch.setattr(analyst.httpx, "post", post)
    return answer_with


@pytest.fixture
def reviewed_run(db):
    """A failed check with a single stored SQL injection finding."""
    run = add_run(db, add_repository(db, "acme/app"), "a", status=ScanStatus.FAILED)
    add_finding(
        db,
        run,
        rule_id="python.lang.security.audit",
        title="Unsanitized SQL",
        line_start=10,
        evidence="cursor.execute('SELECT * FROM users WHERE id=' + user_id)",
        fingerprint=FINGERPRINT,
    )
    return run


def test_request_goes_to_the_selected_provider_and_model(
    db, reviewed_run, model_replies, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "agent_base_url", "https://agent.example/v1")
    model_replies(reply("One injection finding needs review.", verdict()))
    set_active_agent(db, "ollama", "llama3.3:70b")

    review = analyst.analyze_scan(db, reviewed_run.id)

    assert (review.provider, review.model) == ("ollama", "llama3.3:70b")
    assert review.findings[0].triage == "confirmed"
    sent = model_replies.requests[0]
    assert sent["url"] == "https://agent.example/v1/chat/completions"
    assert sent["json"]["model"] == "llama3.3:70b"


def test_endpoint_saves_the_review_on_the_run(client, db, reviewed_run, model_replies) -> None:
    model_replies(reply("One injection finding needs review.", verdict()))

    answer = client.post(f"/api/scans/{reviewed_run.id}/analyze")

    assert answer.status_code == 200
    assert answer.json()["model"] == "qwen2.5-coder:14b"
    db.expire_all()
    saved = db.get(ScanRun, reviewed_run.id)
    assert saved.metrics_json["analysis"]["summary"].startswith("One injection")


def test_reply_about_an_unknown_finding_is_rejected(db, reviewed_run, model_replies) -> None:
    model_replies(
        reply("Invalid output.", verdict("not-a-real-fingerprint", remediation="Something."))
    )

    with pytest.raises(analyst.AnalysisValidationError):
        analyst.analyze_scan(db, reviewed_run.id)


def test_json_followed_by_a_literal_backslash_n_still_parses() -> None:
    raw = '{"summary": "ok", "findings": []}' + "\\n"

    assert analyst.parse_json_object(raw) == {"summary": "ok", "findings": []}


def test_validation_preserves_the_fix_walkthrough(db, reviewed_run) -> None:
    (stored,) = reviewed_run.findings
    walkthrough = {
        "what_is_wrong": "Request data is concatenated into SQL.",
        "why_it_matters": "An attacker can read another user.",
        "steps": ["Bind the id parameter."],
        "vulnerable_code": {
            "file": "app.py",
            "line_start": 10,
            "line_end": 10,
            "snippet": "cursor.execute(sql + user_id)",
        },
        "fixed_code": "cursor.execute(sql, (user_id,))",
        "verification": "Replay the payload and expect one user.",
    }
    document = reply(
        "One confirmed injection.",
        verdict(stored.fingerprint, remediation="Use a bound query.", walkthrough=walkthrough),
    )

    review = analyst.validate_analysis(document, [stored])

    kept = review.findings[0].walkthrough
    assert kept is not None
    assert kept["steps"] == ["Bind the id parameter."]
    assert kept["vulnerable_code"]["file"] == "app.py"
    assert kept["fixed_code"] == "cursor.execute(sql, (user_id,))"
