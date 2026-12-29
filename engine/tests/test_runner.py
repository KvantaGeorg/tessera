"""Preparing a check, running its tool jobs and storing what they report."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from sqlalchemy import select

from factories import add_repository, add_run, reported, sha, write_tree
from tessera.pipeline.planner import ATTACK_CLASSES
from tessera.pipeline.runner import prepare_scan, run_tool_job
from tessera.pipeline.tools import ScannerResult, ScannerSpec
from tessera.store.kinds import JobStatus, ScanStatus
from tessera.store.schema import Finding, FindingOccurrence, ScanJob, ScanRun
from tessera.store.session import SessionLocal
from tessera.triage.cvss import for_scanner_finding
from tessera.triage.records import make_fingerprint, store_findings


def quiet(tool: str, *found) -> ScannerSpec:
    """A scanner stand-in that reports exactly ``found`` and never fails."""
    return ScannerSpec(
        tool=tool,
        runner=lambda target: ScannerResult(tool=tool, findings=list(found)),
    )


def planned_jobs(db, run: ScanRun) -> list[ScanJob]:
    return list(db.scalars(select(ScanJob).where(ScanJob.scan_run_id == run.id)))


@pytest.fixture
def checkout(tmp_path):
    """A one-file working copy on disk."""
    return write_tree(tmp_path, {"app.py": "print('hello')\n"})


@pytest.fixture
def project(db, checkout):
    """A repository row whose local path is the ``checkout``."""
    return add_repository(db, "example-org/demo", account_type="User", local_path=checkout)


# --- storing findings ------------------------------------------------------


def test_fingerprint_does_not_change_between_calls():
    finding = reported(file_path="app.py", line_start=10)

    assert make_fingerprint(finding) == make_fingerprint(finding)


def test_scanner_supplied_cvss_is_stored_unchanged(db, project):
    advisory = reported(
        "trivy",
        "CVE-2018-18074",
        confidence="high",
        file_path="requirements.txt",
        cvss_score=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    )

    store_findings(db, add_run(db, project, "9"), [advisory])

    stored = db.scalar(select(Finding))
    assert stored is not None
    assert stored.cvss_score == 7.5
    assert stored.cvss_vector.startswith("CVSS:3.1/")


def test_same_finding_in_two_commits_is_one_row_with_two_sightings(db, project):
    repeated = reported(file_path="app.py", line_start=1)
    older, newer = add_run(db, project, "a"), add_run(db, project, "b")

    for run in (older, newer):
        store_findings(db, run, [repeated])

    (stored,) = db.scalars(select(Finding)).all()
    assert (stored.first_seen_commit, stored.last_seen_commit) == (sha("a"), sha("b"))
    assert stored.scan_run_id == newer.id

    sightings = db.scalars(select(FindingOccurrence)).all()
    assert len(sightings) == 2
    assert {sighting.commit_sha for sighting in sightings} == {sha("a"), sha("b")}


def test_running_every_job_stores_the_finding_and_fails_the_check(db, project, checkout):
    write_tree(checkout, {"requirements.txt": "requests==2.19.0\n"})
    weakness = reported(
        rule_id="python.lang.security.rule",
        title="Unsafe call",
        file_path="app.py",
        line_start=1,
        evidence="print('hello')",
        remediation="Remove the call.",
    )
    scanners = (quiet("gitleaks"), quiet("semgrep", weakness), quiet("trivy"))
    run = add_run(db, project, "b")

    prepare_scan(db, run.id, scanner_specs=scanners, include_dast=False)
    jobs = planned_jobs(db, run)
    assert len(jobs) == 3
    for job in jobs:
        run_tool_job(db, job.id, scanner_specs=scanners)
    db.refresh(run)

    assert run.status == ScanStatus.FAILED.value
    assert run.finding_count == 1
    assert run.metrics_json["findings"] == 1
    assert run.metrics_json["total_files"] >= 2

    (stored,) = db.scalars(select(Finding)).all()
    assert stored.severity == "high"
    assert (stored.cvss_score, stored.cvss_vector) == for_scanner_finding(weakness)
    assert stored.first_seen_commit == stored.last_seen_commit == sha("b")


# --- planning --------------------------------------------------------------

CODE_JOB = ("fake", "code_scan")
DAST_JOB = ("zap", "dast")


@pytest.mark.parametrize(
    ("profile", "expected_jobs"),
    [
        ("full", [CODE_JOB, DAST_JOB]),
        ("code", [CODE_JOB]),
        ("targeted:ssrf", [DAST_JOB]),
        ("dast", [DAST_JOB]),
    ],
)
def test_profile_decides_which_jobs_are_created(db, project, profile, expected_jobs):
    run = add_run(db, project, "d", profile=profile)

    prepare_scan(db, run.id, scanner_specs=(quiet("fake"),))

    created = [(job.tool, job.job_type) for job in planned_jobs(db, run)]
    assert sorted(created) == expected_jobs


@pytest.mark.parametrize(
    ("profile", "expected_plan"),
    [
        ("code", {"dast_profile": None}),
        ("dast", {"dast_profile": "full", "code_tools": []}),
    ],
)
def test_narrow_profiles_record_what_they_leave_out(db, project, profile, expected_plan):
    run = add_run(db, project, "c", profile=profile)

    prepare_scan(db, run.id, scanner_specs=(quiet("fake"),))

    recorded = run.metrics_json["execution_plan"]
    assert {field: recorded[field] for field in expected_plan} == expected_plan


def test_full_profile_records_every_attack_and_full_coverage(db, project):
    run = add_run(db, project, "d", profile="full")

    prepare_scan(db, run.id, scanner_specs=(quiet("fake"),))

    plan = run.metrics_json["execution_plan"]
    assert plan["dast_profile"] == "full"
    assert plan["targeted_probes"] == list(ATTACK_CLASSES)
    coverage = {name: run.metrics_json[name] for name in ("scanned_files", "skipped_files")}
    assert coverage == {"scanned_files": 1, "skipped_files": 0}
    assert run.metrics_json["full_scan"] is True


def test_second_check_only_covers_files_added_since_the_first(db, project, checkout):
    scanners = (quiet("fake"),)
    baseline = add_run(db, project, "1")
    prepare_scan(db, baseline.id, scanner_specs=scanners, include_dast=False)

    write_tree(checkout, {"routes.py": "print('changed')\n"})
    follow_up = add_run(db, project, "2")
    prepare_scan(db, follow_up.id, scanner_specs=scanners, include_dast=False)
    db.refresh(follow_up)

    metrics = follow_up.metrics_json
    assert metrics["full_scan"] is False
    assert metrics["total_files"] == 2
    assert metrics["scanned_files"] == 1
    assert metrics["skipped_files"] == 1
    assert metrics["plan"]["scan_files"] == ["routes.py"]


# --- execution -------------------------------------------------------------


def test_two_tool_jobs_can_be_inside_their_scanners_at_once(db, project):
    """Each scanner waits for the other one; run one after the other they time out."""
    meeting_point = Barrier(2, timeout=5)

    def waits_for_peer(tool: str) -> ScannerSpec:
        def runner(target):
            meeting_point.wait()
            return ScannerResult(tool=tool)

        return ScannerSpec(tool=tool, runner=runner)

    scanners = (waits_for_peer("a"), waits_for_peer("b"))
    run = add_run(db, project, "c")
    prepare_scan(db, run.id, scanner_specs=scanners, include_dast=False)
    job_ids = [job.id for job in planned_jobs(db, run)]
    assert len(job_ids) == 2

    def work(job_id: int) -> None:
        with SessionLocal() as own_session:
            run_tool_job(own_session, job_id, scanner_specs=scanners)

    with ThreadPoolExecutor(max_workers=2) as pool:
        for pending in [pool.submit(work, job_id) for job_id in job_ids]:
            pending.result(timeout=10)

    with SessionLocal() as fresh:
        finished = planned_jobs(fresh, run)
        assert all(job.status == JobStatus.COMPLETE.value for job in finished)
        assert fresh.get(ScanRun, run.id).status == ScanStatus.PASSED.value
