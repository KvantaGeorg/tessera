"""Which tools and probes a check runs, and how far the agent may reshape that."""

import pytest

from tessera.pipeline import planner
from tessera.pipeline.planner import ATTACK_CLASSES, ScanPlanError

EVERY_CODE_TOOL = ("gitleaks", "semgrep", "trivy")
EVERY_PROBE = list(ATTACK_CLASSES)


def proposal(profile, tools, dast=..., probes=()):
    """An agent's plan document; leave ``dast`` out to omit the field entirely."""
    document = {"profile": profile, "code_tools": list(tools), "targeted_probes": list(probes)}
    if dast is not ...:
        document["dast_profile"] = dast
    return document


# --- plans derived from the requested profile alone ------------------------


class TestProfilePlans:
    @pytest.mark.parametrize(
        "requested, expected_dast",
        [("full", "full"), ("demo", "baseline+active")],
    )
    def test_broad_profiles_combine_code_tools_with_every_attack(self, requested, expected_dast):
        built = planner.build_execution_plan(requested)

        assert built.active is True
        assert built.targeted_probes == ATTACK_CLASSES
        assert built.dast_profile == expected_dast
        assert built.code_tools == EVERY_CODE_TOOL

    @pytest.mark.parametrize("attack", ["ssrf", "sqli", "cmdi", "xss", "traversal"])
    def test_targeted_profile_runs_one_probe_and_no_code_tools(self, attack):
        requested = f"targeted:{attack}"
        built = planner.build_execution_plan(requested)

        assert built.targeted_probes == (attack,)
        assert built.dast_profile == requested
        assert built.code_tools == ()
        assert built.active is True

    def test_code_profile_never_starts_the_app(self):
        built = planner.build_execution_plan("code")

        assert built.dast_profile is None
        assert built.targeted_probes == ()
        assert built.code_tools == EVERY_CODE_TOOL

    @pytest.mark.parametrize("spelling", ["dast", "dast-only", "dast_only"])
    def test_dast_profile_spellings_skip_code_tools(self, spelling):
        built = planner.build_execution_plan(spelling)

        assert built.profile == "dast"
        assert built.dast_profile == "full"
        assert built.active is True
        assert built.code_tools == ()
        assert built.targeted_probes == ATTACK_CLASSES

    def test_profile_outside_the_known_set_raises(self):
        with pytest.raises(ScanPlanError):
            planner.build_execution_plan("unknown")

    def test_plan_survives_a_trip_through_its_dict_form(self):
        built = planner.build_execution_plan("full")

        assert planner.execution_plan_from_dict(built.as_dict()) == built


# --- plans proposed by the agent -------------------------------------------


class TestAgentProposals:
    def test_full_active_proposal_is_kept_as_is(self):
        agreed = planner.normalize_agent_plan(
            proposal("full", EVERY_CODE_TOOL, "full", EVERY_PROBE), "full"
        )

        assert agreed.active is True
        assert agreed.dast_profile == "full"
        assert agreed.targeted_probes == ATTACK_CLASSES

    def test_missing_dast_field_on_a_full_check_means_active(self):
        agreed = planner.normalize_agent_plan(
            proposal("full", ["semgrep"], probes=EVERY_PROBE), "full"
        )

        assert agreed.dast_profile == "full"
        assert agreed.active is True

    def test_dast_only_check_can_shrink_to_one_probe(self):
        agreed = planner.normalize_agent_plan(
            proposal("dast", [], "baseline+active", ["ssrf"]), "dast"
        )

        assert agreed.targeted_probes == ("ssrf",)
        assert agreed.code_tools == ()
        assert agreed.profile == "dast"

    def test_full_check_can_shrink_to_code_only(self):
        agreed = planner.normalize_agent_plan(
            proposal("code", ["semgrep", "trivy"], None), "full"
        )

        assert agreed.profile == "code"
        assert agreed.active is False
        assert agreed.dast_profile is None
        assert agreed.code_tools == ("semgrep", "trivy")

    def test_baseline_dast_drops_any_requested_probes(self):
        agreed = planner.normalize_agent_plan(
            proposal("full", ["gitleaks", "semgrep"], "baseline", ["sqli"]), "full"
        )

        assert agreed.targeted_probes == ()
        assert agreed.active is False
        assert agreed.dast_profile == "baseline"

    @pytest.mark.parametrize(
        "document, requested",
        [
            pytest.param(
                proposal("full", ["semgrep"], "full", ["ldap"]),
                "full",
                id="probe-that-does-not-exist",
            ),
            pytest.param(
                proposal("demo", ["gitleaks"], "full", EVERY_PROBE),
                "demo",
                id="demo-widened-to-full-dast",
            ),
            pytest.param(
                proposal("dast", ["semgrep"], "baseline+active", ["ssrf"]),
                "dast",
                id="code-tool-added-to-dast-only",
            ),
            pytest.param(
                proposal("targeted:sqli", [], "targeted:sqli", ["sqli"]),
                "targeted:ssrf",
                id="different-targeted-probe",
            ),
            pytest.param(
                proposal("code", ["nuclei"], None),
                "full",
                id="tool-that-does-not-exist",
            ),
        ],
    )
    def test_proposal_outside_the_request_is_refused(self, document, requested):
        with pytest.raises(ScanPlanError):
            planner.normalize_agent_plan(document, requested)
