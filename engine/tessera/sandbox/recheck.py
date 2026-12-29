"""Re-test earlier attack findings against the code of the current scan.

Every scan replays the attacks that were proven before. A replay that no longer
works means the fix holds, so the finding is resolved with a verification
record. A replay that works again on a resolved finding reopens it.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from tessera.sandbox.attacks import Attempt, attack_key, parse_rule_id
from tessera.store.kinds import FindingStatus
from tessera.store.schema import Finding, FindingInsight, ScanRun, utcnow

_ATTACK_TOOL = "tessera-attack"
_STILL_OPEN = frozenset({FindingStatus.OPEN.value, FindingStatus.REOPENED.value})


def apply_attack_results(db: Session, scan_run: ScanRun, attempts: list[Attempt]) -> dict[str, int]:
    """Update the repository's attack findings from this scan's replays.

    Returns counts under "verified_fixes" and "reopened". Findings whose attack
    was not replayed in this scan are left untouched.
    """
    replays = {attempt.key: attempt for attempt in attempts}
    earlier = select(Finding).where(
        Finding.repository_id == scan_run.repository_id,
        Finding.tool == _ATTACK_TOOL,
    )
    counts = {"verified_fixes": 0, "reopened": 0}
    for finding in db.scalars(earlier).all():
        target = parse_rule_id(finding.rule_id)
        if target is None or not finding.file_path:
            continue
        kind, parameter = target
        replay = replays.get(attack_key(kind, finding.file_path, parameter))
        if replay is None:
            continue

        if replay.success:
            if finding.status == FindingStatus.RESOLVED.value:
                finding.status = FindingStatus.REOPENED.value
                counts["reopened"] += 1
        elif finding.status in _STILL_OPEN:
            finding.status = FindingStatus.RESOLVED.value
            _record_verified_fix(db, finding, scan_run, kind, parameter)
            counts["verified_fixes"] += 1
    db.commit()
    return counts


def _record_verified_fix(
    db: Session, finding: Finding, scan_run: ScanRun, kind: str, parameter: str
) -> None:
    """Attach the evidence that the fix was confirmed by a failed replay."""
    insight = db.scalar(select(FindingInsight).where(FindingInsight.finding_id == finding.id))
    if insight is None:
        insight = FindingInsight(finding_id=finding.id)
        db.add(insight)
    insight.verification_json = {
        "status": "fixed_verified",
        "scan_run_id": scan_run.id,
        "commit_sha": scan_run.commit_sha,
        "verified_at": utcnow().isoformat(),
        "replayed": f"{kind} attack on parameter '{parameter}' at {finding.file_path}",
    }
