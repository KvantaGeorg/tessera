"""Code scanners: how each one is started and how its report is read.

Three scanners take part in a code check. Gitleaks looks for secrets (with
TruffleHog optionally confirming which are live), Semgrep for unsafe code
patterns, and Trivy for vulnerable dependencies and misconfigured
infrastructure files (with OSV-Scanner adding advisories Trivy missed).
Every scanner writes a JSON report into the scan's artifact directory and
this module converts the report into ``ScannerFinding`` objects.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from tessera.triage.cvss import parse_trivy_cvss
from tessera.triage.severity import normalize_confidence, normalize_severity

# --------------------------------------------------------------------------
# Data passed between the pipeline and the scanners
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class ScanTarget:
    root: Path
    artifacts_dir: Path
    scan_files: list[str] | None
    full_scan: bool


@dataclass
class ScannerFinding:
    tool: str
    rule_id: str
    title: str
    description: str
    severity: str
    confidence: str
    file_path: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    evidence: str | None = None
    cwe: str | None = None
    owasp_category: str | None = None
    remediation: str | None = None
    references: list[str] = field(default_factory=list)
    cvss_score: float | None = None
    cvss_vector: str | None = None
    # Extra evidence; saved with the finding's insight record when present.
    code_snippet: dict[str, Any] | None = None
    attack_path: list[dict[str, Any]] | None = None
    proof: dict[str, Any] | None = None
    reachability: dict[str, Any] | None = None


@dataclass
class ScannerResult:
    tool: str
    findings: list[ScannerFinding] = field(default_factory=list)
    error: str | None = None
    artifact_path: str | None = None


@dataclass(frozen=True)
class ScannerSpec:
    tool: str
    runner: Callable[[ScanTarget], ScannerResult]
    job_type: str = "code_scan"


@dataclass
class ToolReport:
    """Parsed JSON report of one tool run, or the reason there is none."""

    data: Any | None
    artifact_path: str
    error: str | None = None


# --------------------------------------------------------------------------
# Small helpers shared by the report readers
# --------------------------------------------------------------------------


def coerce_text(value: Any) -> str:
    """Flatten a metadata value that may be a string, a list or missing."""
    if isinstance(value, list):
        return ", ".join(map(str, value))
    return "" if value is None else str(value)


def _within(base: Path | None, reported: str | None) -> str | None:
    """Rewrite a path a tool reported so that it is relative to ``base``.

    The value is returned untouched when it is empty or lies outside ``base``.
    """
    if not reported or base is None:
        return reported
    try:
        return Path(reported).resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return reported


def _truthy_strings(values: Any) -> list[str]:
    return [str(value) for value in values or [] if value]


def _env_switch(name: str, default: str) -> bool:
    return os.getenv(name, default).lower() == "true"


# --------------------------------------------------------------------------
# Starting a tool and collecting its report
# --------------------------------------------------------------------------


def _execute(
    command: list[str],
    cwd: Path,
    timeout: int = 600,
    extra_env: dict[str, str] | None = None,
) -> tuple[subprocess.CompletedProcess[str] | None, str | None]:
    """Run a command; return the finished process, or ``None`` and an error."""
    program = command[0]
    try:
        finished = subprocess.run(
            command,
            cwd=str(cwd),
            env={**os.environ, **(extra_env or {})},
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return None, f"Tool timed out: {program}"
    except FileNotFoundError:
        return None, f"Tool is not installed: {program}"
    return finished, None


def _exit_reason(tool: str, finished: subprocess.CompletedProcess[str]) -> str:
    """Explain a bad exit code, quoting the tool's last stderr line if any.

    "exited with code 1" on its own tells the user nothing.
    """
    reason = f"{tool} exited with code {finished.returncode}"
    stderr_lines = [text.strip() for text in (finished.stderr or "").splitlines()]
    stderr_lines = [text for text in stderr_lines if text]
    if stderr_lines:
        reason += f": {stderr_lines[-1][:300]}"
    return reason


def _collect_report(
    target: ScanTarget,
    tool: str,
    command: list[str],
    report_name: str,
    timeout: int = 600,
    extra_env: dict[str, str] | None = None,
    ok_exit_codes: tuple[int, ...] = (0,),
) -> ToolReport:
    """Run a tool that writes ``report_name`` into the artifact directory."""
    target.artifacts_dir.mkdir(parents=True, exist_ok=True)
    location = target.artifacts_dir / report_name

    def failure(reason: str) -> ToolReport:
        return ToolReport(data=None, artifact_path=str(location), error=reason)

    finished, problem = _execute(command, cwd=target.root, timeout=timeout, extra_env=extra_env)
    if problem:
        return failure(problem)
    if finished is not None and finished.returncode not in ok_exit_codes:
        return failure(_exit_reason(tool, finished))
    if not location.exists():
        return failure(f"{tool} produced no report")
    try:
        parsed = json.loads(location.read_text(errors="ignore"))
    except (OSError, json.JSONDecodeError) as exc:
        return failure(f"{tool} report is invalid: {exc}")
    return ToolReport(data=parsed, artifact_path=str(location))


def _unavailable(tool: str, report: ToolReport) -> ScannerResult:
    return ScannerResult(tool=tool, error=report.error, artifact_path=report.artifact_path)


# --------------------------------------------------------------------------
# Secrets: Gitleaks, plus optional live verification by TruffleHog
# --------------------------------------------------------------------------

_SECRET_DESCRIPTION = "Gitleaks detected a value matching a secret detection rule."
_SECRET_REMEDIATION = (
    "Remove the secret from source control, rotate it immediately, "
    "and load the value from a secrets manager or environment variable."
)
_LIVE_SECRET_DESCRIPTION = (
    "TruffleHog authenticated with this credential against the issuing "
    "service, so it is active right now."
)
_LIVE_SECRET_REMEDIATION = (
    "Revoke and rotate this credential now, then remove it from source "
    "control and load it from a secrets manager or environment variable."
)


def _gitleaks_findings(data: Any, source: Path) -> list[ScannerFinding]:
    return [
        ScannerFinding(
            tool="gitleaks",
            rule_id=str(leak.get("RuleID") or "gitleaks-secret"),
            title=str(leak.get("Description") or "Potential secret detected"),
            description=_SECRET_DESCRIPTION,
            severity=normalize_severity("HIGH", default="high"),
            confidence=normalize_confidence("HIGH", default="high"),
            file_path=_within(source, leak.get("File")),
            line_start=leak.get("StartLine"),
            line_end=leak.get("EndLine"),
            evidence=leak.get("Match") or leak.get("Secret"),
            remediation=_SECRET_REMEDIATION,
        )
        for leak in data or []
    ]


def _trufflehog_records(output: str) -> list[dict[str, Any]]:
    """Parse TruffleHog's JSON-lines output, skipping log lines and noise."""
    records = []
    for text in output.splitlines():
        text = text.strip()
        if not text.startswith("{"):
            continue
        try:
            records.append(json.loads(text))
        except json.JSONDecodeError:
            continue
    return records


def _trufflehog_findings(output: str, source: Path) -> list[ScannerFinding]:
    """Credentials TruffleHog proved to be live, filed under the secret check."""
    findings: list[ScannerFinding] = []
    for record in _trufflehog_records(output):
        if not record.get("Verified"):
            continue
        origin = (record.get("SourceMetadata") or {}).get("Data") or {}
        origin = origin.get("Filesystem") or {}
        line = origin.get("line") or None
        detector = str(record.get("DetectorName") or "secret")
        findings.append(
            ScannerFinding(
                tool="gitleaks",
                rule_id="verified-" + detector.lower(),
                title=f"Live {detector} credential confirmed",
                description=_LIVE_SECRET_DESCRIPTION,
                severity=normalize_severity("CRITICAL"),
                confidence=normalize_confidence("HIGH"),
                file_path=_within(source, origin.get("file")),
                line_start=line,
                line_end=line,
                evidence=record.get("Redacted") or None,
                remediation=_LIVE_SECRET_REMEDIATION,
                proof={"type": "verified_secret", "detector": detector},
            )
        )
    return findings


def _live_secret_findings(source: Path) -> list[ScannerFinding]:
    """Ask TruffleHog which secrets still work.

    Verifying means contacting the service that issued the credential, so this
    only happens with TESSERA_VERIFY_SECRETS=true. A missing or failing
    trufflehog binary simply yields nothing.
    """
    if not _env_switch("TESSERA_VERIFY_SECRETS", "false"):
        return []
    command = ["trufflehog", "filesystem", str(source), "--only-verified", "--json", "--no-update"]
    finished, problem = _execute(command, cwd=source, timeout=600)
    if problem or finished is None:
        return []
    return _trufflehog_findings(finished.stdout, source)


def _copy_subset(root: Path, relative_paths: list[str], destination: Path) -> Path:
    """Mirror the listed files under ``destination``, keeping their layout."""
    destination.mkdir(parents=True, exist_ok=True)
    for relative in relative_paths:
        original = root / relative
        if original.is_file():
            duplicate = destination / relative
            duplicate.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(original, duplicate)
    return destination


def run_gitleaks(target: ScanTarget) -> ScannerResult:
    incremental = not target.full_scan and target.scan_files is not None
    if incremental and not target.scan_files:
        return ScannerResult(tool="gitleaks", findings=[])

    # Gitleaks scans a directory, so an incremental run gets a copy that
    # holds just the changed files.
    source = target.root
    if incremental:
        source = _copy_subset(
            target.root, target.scan_files, target.artifacts_dir / "gitleaks-input"
        )

    output = target.artifacts_dir / "gitleaks.json"
    command = ["gitleaks", "dir", str(source)]
    command += ["--report-format", "json", "--report-path", str(output)]
    command += ["--exit-code", "0", "--redact", "--log-level", "error"]
    report = _collect_report(
        target,
        "gitleaks",
        command,
        output.name,
        extra_env={"GITLEAKS_ENABLE_TELEMETRY": "false"},
    )
    if report.error:
        return _unavailable("gitleaks", report)
    return ScannerResult(
        tool="gitleaks",
        findings=_gitleaks_findings(report.data, source) + _live_secret_findings(source),
        artifact_path=report.artifact_path,
    )


# --------------------------------------------------------------------------
# Code patterns: Semgrep
# --------------------------------------------------------------------------

DEFAULT_SEMGREP_CONFIGS = ",".join(
    (
        "p/security-audit",
        "p/owasp-top-ten",
        "p/secrets",
        "p/jwt",
        "p/sql-injection",
        "p/command-injection",
        "p/nodejs",
        "p/django",
        "p/flask",
        "p/golang",
    )
)

# Tessera's own taint rules, shipped next to this package.
TESSERA_RULES = Path(__file__).resolve().parents[1] / "rules" / "tessera-taint.yml"

_OWN_RULE_PREFIX = "tessera."
_GENERIC_CODE_REMEDIATION = (
    "Review the matched code path, validate untrusted input, "
    "and use the safe API for this operation."
)


def semgrep_configs() -> list[str]:
    """Registry rule packs to run; TESSERA_SEMGREP_CONFIGS replaces the default list."""
    configured = os.getenv("TESSERA_SEMGREP_CONFIGS", DEFAULT_SEMGREP_CONFIGS)
    return [name for name in map(str.strip, configured.split(",")) if name]


def _semgrep_finding(match: dict[str, Any]) -> ScannerFinding:
    extra = match.get("extra") or {}
    metadata = extra.get("metadata") or {}
    message = extra.get("message")

    # Semgrep prefixes rules loaded from a file with that file's path. Cutting
    # the prefix keeps the ids of Tessera's own rules the same on every machine.
    rule_id = str(match.get("check_id") or "semgrep-rule")
    own_rule = _OWN_RULE_PREFIX in rule_id
    if own_rule:
        rule_id = rule_id[rule_id.index(_OWN_RULE_PREFIX):]
        title = str(message or rule_id)
    else:
        title = rule_id

    advice = metadata.get("remediation")
    return ScannerFinding(
        tool="semgrep",
        rule_id=rule_id,
        title=title,
        description=str(message or ""),
        severity=normalize_severity(extra.get("severity")),
        confidence=normalize_confidence("HIGH" if own_rule else "MEDIUM"),
        file_path=match.get("path"),
        line_start=(match.get("start") or {}).get("line"),
        line_end=(match.get("end") or {}).get("line"),
        evidence=extra.get("lines"),
        cwe=coerce_text(metadata.get("cwe")) or None,
        owasp_category=coerce_text(metadata.get("owasp")) or None,
        remediation=str(advice) if advice else _GENERIC_CODE_REMEDIATION,
        references=_truthy_strings(metadata.get("references")),
    )


def _semgrep_findings(data: Any) -> list[ScannerFinding]:
    return [_semgrep_finding(match) for match in (data or {}).get("results", [])]


def run_semgrep(target: ScanTarget) -> ScannerResult:
    if target.scan_files is not None and not target.scan_files:
        return ScannerResult(tool="semgrep", findings=[])

    output = target.artifacts_dir / "semgrep.json"
    command = ["semgrep", "scan"]
    for pack in semgrep_configs():
        command += ["--config", pack]
    if TESSERA_RULES.exists():
        command += ["--config", str(TESSERA_RULES)]
    command += ["--json", "--output", str(output), "--metrics=off", "--quiet"]
    command += target.scan_files or [str(target.root)]

    report = _collect_report(
        target,
        "semgrep",
        command,
        output.name,
        extra_env={"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"},
        # Semgrep exits with 1 when it has findings to report.
        ok_exit_codes=(0, 1),
    )
    if report.error:
        return _unavailable("semgrep", report)
    return ScannerResult(
        tool="semgrep",
        findings=_semgrep_findings(report.data),
        artifact_path=report.artifact_path,
    )


# --------------------------------------------------------------------------
# Dependencies and configuration: Trivy, plus OSV-Scanner as a second source
# --------------------------------------------------------------------------

# OSV labels a middle rating "MODERATE"; the rest already match Trivy's names.
_OSV_SEVERITY = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MODERATE": "MEDIUM",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
}


def _trivy_sections(data: Any, key: str):
    """Yield ``(target file, entry)`` for every entry stored under ``key``."""
    for section in (data or {}).get("Results", []):
        for entry in section.get(key) or []:
            yield section.get("Target"), entry


def _upgrade_advice(package: Any, installed: Any, fixed: Any = None) -> str:
    advice = f"Upgrade {package} from {installed} to a fixed version"
    if fixed:
        advice += f" ({fixed})"
    return advice + "."


def _trivy_findings(data: Any) -> list[ScannerFinding]:
    """Known vulnerabilities in the dependencies Trivy found."""
    findings: list[ScannerFinding] = []
    for manifest, vuln in _trivy_sections(data, "Vulnerabilities"):
        advisory_id = vuln.get("VulnerabilityID")
        score, vector = parse_trivy_cvss(vuln.get("CVSS"))
        findings.append(
            ScannerFinding(
                tool="trivy",
                rule_id=str(advisory_id or "trivy-vulnerability"),
                title=str(vuln.get("Title") or advisory_id or "Vulnerable dependency"),
                description=str(vuln.get("Description") or ""),
                severity=normalize_severity(vuln.get("Severity")),
                confidence=normalize_confidence("HIGH"),
                file_path=manifest,
                cwe=coerce_text(vuln.get("CweIDs")) or None,
                remediation=_upgrade_advice(
                    vuln.get("PkgName"),
                    vuln.get("InstalledVersion"),
                    vuln.get("FixedVersion"),
                ),
                references=_truthy_strings(vuln.get("References")),
                cvss_score=score,
                cvss_vector=vector,
            )
        )
    return findings


def _trivy_misconfig_findings(data: Any) -> list[ScannerFinding]:
    """Failed Dockerfile, Kubernetes and Terraform checks from Trivy."""
    findings: list[ScannerFinding] = []
    for config_file, check in _trivy_sections(data, "Misconfigurations"):
        if str(check.get("Status") or "FAIL").upper() != "FAIL":
            continue
        where = check.get("CauseMetadata") or {}
        message = check.get("Message")
        findings.append(
            ScannerFinding(
                tool="trivy-config",
                rule_id=str(check.get("ID") or check.get("AVDID") or "trivy-misconfig"),
                title=str(check.get("Title") or "Insecure configuration"),
                description=str(check.get("Description") or message or ""),
                severity=normalize_severity(check.get("Severity")),
                confidence=normalize_confidence("HIGH"),
                file_path=config_file,
                line_start=where.get("StartLine") or None,
                line_end=where.get("EndLine") or None,
                evidence=str(message or "") or None,
                remediation=str(check.get("Resolution") or "") or None,
                references=_truthy_strings(check.get("References")),
            )
        )
    return findings


def _advisory_ids(advisory: dict[str, Any]) -> set[str]:
    """Every identifier of an OSV advisory, upper-cased: its id and its aliases."""
    names = [advisory.get("id") or "", *(advisory.get("aliases") or [])]
    return {str(name).upper() for name in names} - {""}


def _osv_findings(data: Any, known_ids: set[str], root: Path | None = None) -> list[ScannerFinding]:
    """Advisories from OSV-Scanner that are not already known.

    An advisory counts as known when any of its identifiers was reported by
    Trivy or by an earlier entry of this same report.
    """
    reported = {known.upper() for known in known_ids}
    findings: list[ScannerFinding] = []
    for section in (data or {}).get("results", []):
        lockfile = str((section.get("source") or {}).get("path") or "") or None
        lockfile = _within(root, lockfile)
        for bundle in section.get("packages") or []:
            package = bundle.get("package") or {}
            name = package.get("name")
            for advisory in bundle.get("vulnerabilities") or []:
                ids = _advisory_ids(advisory)
                if not ids or not ids.isdisjoint(reported):
                    continue
                reported.update(ids)

                # Prefer the CVE number as the rule id when the advisory has one.
                cve_ids = sorted(entry for entry in ids if entry.startswith("CVE-"))
                rating = str((advisory.get("database_specific") or {}).get("severity") or "")
                findings.append(
                    ScannerFinding(
                        tool="trivy",
                        rule_id=cve_ids[0] if cve_ids else str(advisory.get("id")),
                        title=str(advisory.get("summary") or f"Vulnerable dependency: {name}"),
                        description=str(advisory.get("details") or ""),
                        severity=normalize_severity(_OSV_SEVERITY.get(rating.upper())),
                        confidence=normalize_confidence("HIGH"),
                        file_path=lockfile,
                        remediation=_upgrade_advice(name, package.get("version")),
                        references=[
                            str(link["url"])
                            for link in advisory.get("references") or []
                            if isinstance(link, dict) and link.get("url")
                        ],
                    )
                )
    return findings


def _osv_additions(target: ScanTarget, so_far: list[ScannerFinding]) -> list[ScannerFinding]:
    """Dependency advisories only OSV knows about.

    Switched off with TESSERA_OSV_SCANNER=false; a missing or failing
    osv-scanner binary is not treated as a scan error.
    """
    if not _env_switch("TESSERA_OSV_SCANNER", "true"):
        return []
    output = target.artifacts_dir / "osv.json"
    command = ["osv-scanner", "scan", "source", "--recursive"]
    command += ["--format", "json", "--output", str(output), str(target.root)]
    # osv-scanner exits with 1 when it found vulnerabilities.
    report = _collect_report(target, "osv-scanner", command, output.name, ok_exit_codes=(0, 1))
    if report.error:
        return []
    from_trivy = {finding.rule_id for finding in so_far if finding.tool == "trivy"}
    return _osv_findings(report.data, from_trivy, target.root)


def _export_sbom(target: ScanTarget) -> None:
    """Leave a CycloneDX SBOM beside the reports; failure here is ignored."""
    output = target.artifacts_dir / "sbom.cdx.json"
    command = ["trivy", "fs", "--format", "cyclonedx", "--output", str(output)]
    command += ["--quiet", str(target.root)]
    _execute(command, cwd=target.root, timeout=600)


def run_trivy(target: ScanTarget) -> ScannerResult:
    output = target.artifacts_dir / "trivy.json"
    command = ["trivy", "fs", "--format", "json", "--output", str(output)]
    command += ["--scanners", "vuln,misconfig", "--quiet", str(target.root)]
    report = _collect_report(target, "trivy", command, output.name, timeout=900)
    if report.error:
        return _unavailable("trivy", report)

    findings = _trivy_findings(report.data)
    findings.extend(_trivy_misconfig_findings(report.data))
    findings.extend(_osv_additions(target, findings))
    _export_sbom(target)
    return ScannerResult(tool="trivy", findings=findings, artifact_path=report.artifact_path)


SCANNER_SPECS = (
    ScannerSpec(tool="gitleaks", runner=run_gitleaks),
    ScannerSpec(tool="semgrep", runner=run_semgrep),
    ScannerSpec(tool="trivy", runner=run_trivy),
)
