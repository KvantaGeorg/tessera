"""The ZAP command line and the two built-in HTTP probes."""

import pytest

from tessera.sandbox import probe

TARGET = "http://target:5000"
ORDINARY_USER_PAGE = "User: id=2, username=bob, role=user"


@pytest.fixture
def target_answers(monkeypatch):
    """Replace the probe's HTTP GET with a function of the requested URL."""

    def install(answer):
        monkeypatch.setattr(probe, "_http_get", lambda url, timeout=10: answer(url))

    return install


def test_full_check_runs_the_active_zap_script_with_a_time_limit():
    arguments = probe._zap_command(TARGET, full_scan=True)

    assert arguments[0] == "zap-full-scan.py"
    assert {"-m", "-z"} <= set(arguments)
    assert any("scanner.maxScanDurationInMins" in argument for argument in arguments)


def test_demo_check_stays_on_the_passive_baseline_script():
    arguments = probe._zap_command(TARGET, full_scan=False)

    assert arguments[0] == "zap-baseline.py"
    assert "-z" not in arguments


def test_fetching_an_internal_page_through_the_app_is_reported_as_ssrf(target_answers):
    target_answers(lambda url: "Tessera Demo App" if "/fetch" in url else None)

    findings = probe.probe_ssrf(TARGET)

    assert len(findings) == 1
    assert (findings[0].rule_id, findings[0].severity) == ("ssrf-user-controlled-url", "high")


def test_always_true_condition_returning_another_user_is_reported_as_sqli(target_answers):
    def answer(url: str) -> str:
        injected = "OR%201=1" in url.upper()
        return "User: id=1, username=alice, role=user" if injected else ORDINARY_USER_PAGE

    target_answers(answer)

    findings = probe.probe_sqli(TARGET)

    assert len(findings) == 1
    assert (findings[0].rule_id, findings[0].severity) == ("sqli-boolean-bypass", "critical")


@pytest.mark.parametrize("run_probe", [probe.probe_sqli, probe.probe_ssrf])
def test_identical_answers_to_every_request_prove_nothing(target_answers, run_probe):
    target_answers(lambda url: ORDINARY_USER_PAGE)

    assert run_probe(TARGET) == []
