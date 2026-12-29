"""Remediation text: built-in advice, applying a model review, skipping it."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from factories import add_finding, add_repository, add_run
from tessera.env import settings
from tessera.review import fixes
from tessera.review.analyst import AnalysisFinding, AnalysisResult
from tessera.store.kinds import FindingStatus, ScanStatus
from tessera.store.schema import Finding, FindingInsight, ScanRun

FINGERPRINT = "fp-1"


def review_of(summary: str, **verdict) -> AnalysisResult:
    """A validated review holding one high-confidence verdict on the seeded finding."""
    verdict.setdefault("triage", "confirmed")
    judged = AnalysisFinding(fingerprint=FINGERPRINT, confidence="high", **verdict)
    return AnalysisResult(
        summary=summary, findings=[judged], provider="ollama", model="qwen2.5-coder:14b"
    )


@pytest.fixture
def seed(db):
    """Return a function that stores a failed check plus one SQL finding."""

    def build(advice: str | None = None) -> tuple[ScanRun, Finding]:
        run = add_run(
            db, add_repository(db, "acme/app"), "b", status=ScanStatus.FAILED,
            trigger_type="push",
        )
        row = add_finding(
            db,
            run,
            rule_id="python.lang.security.audit",
            title="Unsanitized SQL",
            confidence="medium",
            line_start=10,
            remediation=advice,
            fingerprint=FINGERPRINT,
        )
        return run, row

    return build


@pytest.fixture
def model_returns(monkeypatch):
    """Enable the agent and make the model call return a prepared review."""
    monkeypatch.setattr(settings, "agent_api_key", "test-key")

    def install(review: AnalysisResult) -> None:
        monkeypatch.setattr(fixes, "analyze_scan", lambda session, run_id: review)

    return install


@pytest.mark.parametrize(
    ("existing", "expected_changes"),
    [(None, 1), ("Use a prepared statement.", 0)],
    ids=["fills-missing-text", "keeps-existing-text"],
)
def test_builtin_advice_only_fills_gaps(db, seed, existing, expected_changes) -> None:
    run, row = seed(existing)

    changed = fixes.apply_deterministic_remediation(db, run.id)
    db.refresh(row)

    assert changed == expected_changes
    if existing is None:
        assert "parameterized" in row.remediation.lower()
    else:
        assert row.remediation == existing


def test_confirmed_verdict_updates_advice_and_confidence(db, seed, model_returns) -> None:
    model_returns(review_of("One confirmed SQL injection.", remediation="Use bound parameters."))
    run, row = seed()

    report = fixes.run_analysis(db, run.id)
    db.refresh(row)

    assert report["status"] == "complete"
    assert report["applied"] == 1
    assert row.remediation == "Use bound parameters."
    assert row.confidence == "high"


def test_false_positive_verdict_closes_the_finding(db, seed, model_returns) -> None:
    model_returns(
        review_of(
            "The scanner flagged a safe query.",
            triage="false_positive",
            remediation="No change required.",
        )
    )
    run, row = seed()

    fixes.run_analysis(db, run.id)
    db.refresh(row)

    assert row.status == FindingStatus.FALSE_POSITIVE.value


def test_walkthrough_is_saved_with_the_finding_insight(db, seed) -> None:
    walkthrough = {
        "what_is_wrong": "The route concatenates the id parameter into SQL.",
        "why_it_matters": "An attacker can change the query and read other users.",
        "steps": [
            "Bind the id as a query parameter.",
            "Replace the concatenated statement with the parameterized version.",
        ],
        "vulnerable_code": {
            "file": "app.py",
            "line_start": 10,
            "line_end": 10,
            "snippet": "cursor.execute('SELECT * FROM users WHERE id=' + user_id)",
        },
        "fixed_code": "cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))",
        "diff": None,
        "verification": "Request a different id and confirm only that user is returned.",
    }
    review = review_of(
        "One confirmed SQL injection.", remediation="Use a bound query.", walkthrough=walkthrough
    )
    run, row = seed()

    applied = fixes.apply_analysis_result(db, run.id, review)

    insight = db.scalar(select(FindingInsight).where(FindingInsight.finding_id == row.id))
    assert applied == 1
    assert insight is not None
    assert insight.remediation_json == walkthrough


def test_review_after_a_check_is_skipped_without_a_key(db, seed, monkeypatch) -> None:
    monkeypatch.setattr(settings, "agent_api_key", "")
    run, _ = seed()

    report = fixes.run_post_scan_analysis(db, run.id)

    assert report["status"] == "skipped"
    assert "AGENT_API_KEY" in report["reason"]
    db.expire_all()
    assert db.get(ScanRun, run.id).metrics_json["analysis"]["status"] == "skipped"
    assert db.scalar(select(Finding)) is not None
