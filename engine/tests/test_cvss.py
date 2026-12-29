"""CVSS vectors and scores derived for findings."""

import pytest

from factories import reported
from tessera.triage import cvss


def exploit(kind: str, parameter: str, title: str, severity: str, **proof) -> dict:
    """Score a finding raised by the built-in attack of ``kind``."""
    return cvss.for_values(
        tool="tessera-attack",
        rule_id=f"tessera-attack-{kind}:{parameter}",
        title=title,
        severity=severity,
        **({"proof": proof} if proof else {}),
    )


def leaked_stripe_key(description: str) -> dict:
    return cvss.for_values(
        tool="gitleaks",
        rule_id="stripe-access-token",
        title="Stripe key",
        description=description,
        severity="high",
        file_path="config.py",
    )


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ],
)
def test_base_score_matches_the_published_value(vector, expected):
    assert cvss.base_score(vector) == expected


def test_proof_changes_the_score_of_an_otherwise_identical_finding():
    title = "SQL injection confirmed"
    unproven = exploit("sqli", "id", title, "critical")
    proven = exploit(
        "sqli",
        "id",
        title,
        "critical",
        technique="Boolean-based SQL injection",
        endpoint="GET /user",
        steps=[
            {"label": "Normal request", "response": "1 record"},
            {"label": "Always-true payload", "response": "alice"},
            {"label": "Always-false payload", "response": "0 records"},
        ],
    )

    assert proven["score"] is not None and unproven["score"] is not None
    assert proven["score"] != unproven["score"]
    assert proven["vector"] != unproven["vector"]
    assert "AV:N" in proven["vector"]


def test_reflected_xss_and_command_injection_get_their_own_metrics():
    scripting = exploit(
        "xss",
        "q",
        "Reflected XSS confirmed",
        "medium",
        technique="Reflected cross-site scripting",
        endpoint="GET /search",
        steps=[{"label": "HTML payload", "response": "<tessera data-x=1>"}],
    )
    shell = exploit(
        "cmdi",
        "host",
        "Command injection confirmed",
        "critical",
        technique="OS command injection",
        endpoint="GET /ping",
        steps=[{"label": "Shell payload", "response": "Tessera42"}],
    )

    # XSS needs a victim and crosses into the browser; a shell takes the host down.
    assert "UI:R" in scripting["vector"]
    assert "S:C" in scripting["vector"]
    assert "A:H" in shell["vector"]
    assert shell["score"] > scripting["score"]


def test_placeholder_secret_scores_below_a_production_one():
    placeholder = leaked_stripe_key("A fake demo placeholder key")
    production = leaked_stripe_key("A production credential used by the billing service")

    assert production["score"] > placeholder["score"]


def test_vector_reported_by_trivy_is_passed_through():
    supplied = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N"

    rating = cvss.for_values(
        tool="trivy",
        rule_id="CVE-2024-0001",
        title="Dependency issue",
        severity="high",
        cvss_score=4.3,
        cvss_vector=supplied,
    )

    assert rating["score"] == 4.3
    assert rating["vector"] == supplied
    assert rating["source"] == "scanner"


def test_info_severity_has_neither_score_nor_vector():
    rating = cvss.for_values(tool="semgrep", rule_id="informational", severity="info")

    assert rating["score"] is None
    assert rating["vector"] is None


def test_scanner_finding_gets_a_network_vector():
    finding = reported(
        "tessera-attack",
        "tessera-attack-sqli:id",
        title="SQL injection confirmed",
        description="Boolean SQL injection",
        severity="critical",
        confidence="high",
        proof={
            "technique": "Boolean-based SQL injection",
            "endpoint": "GET /user",
            "steps": [{"label": "Always-true payload", "response": "alice"}],
        },
    )

    score, vector = cvss.for_scanner_finding(finding)

    assert score is not None
    assert vector.startswith("CVSS:3.1/")
    assert "AV:N" in vector


def test_trivy_v3_rating_wins_over_other_sources():
    ratings = {
        "ghsa": {"V40Score": 7.1},
        "nvd": {"V3Score": 8.8, "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"},
    }

    score, vector = cvss.parse_trivy_cvss(ratings)

    assert score == 8.8
    assert vector.startswith("CVSS:3.1/")


def test_trivy_entry_without_ratings_yields_nothing():
    assert cvss.parse_trivy_cvss({}) == (None, None)
