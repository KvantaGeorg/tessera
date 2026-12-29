"""Scanner-specific severity and confidence words mapped to Tessera's scale."""

import pytest

from tessera.triage.severity import normalize_confidence, normalize_severity


@pytest.mark.parametrize(
    ("reported", "level"),
    [("ERROR", "high"), ("CRITICAL", "critical"), ("warning", "medium"), ("UNKNOWN", "info")],
)
def test_severity_word_maps_to_level(reported, level):
    assert normalize_severity(reported) == level


@pytest.mark.parametrize(
    ("reported", "level"),
    [("CERTAIN", "high"), ("moderate", "medium"), ("TENTATIVE", "low")],
)
def test_confidence_word_maps_to_level(reported, level):
    assert normalize_confidence(reported) == level


@pytest.mark.parametrize("normalize", [normalize_severity, normalize_confidence])
def test_missing_value_falls_back_to_the_given_default(normalize):
    assert normalize(None, default="medium") == "medium"
