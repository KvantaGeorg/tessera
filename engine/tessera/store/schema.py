"""Table definitions.

Most columns fall into a handful of shapes (surrogate key, cascading
reference to a parent row, bounded string, timestamp, JSON document), so the
small factories below spell each shape out once and the table classes read
as a list of fields.
"""

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from tessera.store.kinds import FindingStatus, JobStatus, RuntimeStatus, ScanStatus
from tessera.store.session import Base


def utcnow() -> datetime:
    """Current time as a timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


# --- column shapes ---------------------------------------------------------


def _key():
    """Auto-incrementing surrogate primary key."""
    return mapped_column(primary_key=True)


def _parent(target: str, **options: Any):
    """Indexed reference to a parent row; the child is deleted with it."""
    return mapped_column(ForeignKey(target, ondelete="CASCADE"), index=True, **options)


def _string(length: int, **options: Any):
    """Required string of at most ``length`` characters."""
    return mapped_column(String(length), **options)


def _maybe_string(length: int, **options: Any):
    """Optional string of at most ``length`` characters."""
    return mapped_column(String(length), nullable=True, **options)


def _state(initial: str):
    """Indexed status column starting at ``initial``."""
    return mapped_column(String(32), default=initial, index=True)


def _long_text():
    """Optional free text of any length."""
    return mapped_column(Text, nullable=True)


def _document():
    """Optional JSON value."""
    return mapped_column(JSON, nullable=True)


def _recorded_at():
    """Timestamp filled in when the row is first written."""
    return mapped_column(DateTime(timezone=True), default=utcnow)


def _modified_at():
    """Timestamp refreshed on every write to the row."""
    return mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


def _instant():
    """Optional timestamp set explicitly by the application."""
    return mapped_column(DateTime(timezone=True), nullable=True)


def _owned(back_reference: str):
    """One-to-many link whose children live and die with the parent."""
    return relationship(back_populates=back_reference, cascade="all, delete-orphan")


# --- key/value preferences -------------------------------------------------


class Setting(Base):
    """One named preference, stored as a JSON object."""

    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    updated_at: Mapped[datetime] = _modified_at()


# --- where the code comes from ---------------------------------------------


class GitHubInstallation(Base):
    """An account that installed the GitHub App (or the local placeholder)."""

    __tablename__ = "github_installations"

    id: Mapped[int] = _key()
    installation_id: Mapped[int] = mapped_column(BigInteger, unique=True, index=True)
    account_login: Mapped[str] = _string(255, index=True)
    account_type: Mapped[str] = _string(64, default="User")
    created_at: Mapped[datetime] = _recorded_at()

    repositories: Mapped[list["Repository"]] = _owned("installation")


class Repository(Base):
    """A project under watch: a GitHub repository or a local folder."""

    __tablename__ = "repositories"

    id: Mapped[int] = _key()
    installation_id: Mapped[int] = _parent("github_installations.id")
    github_repo_id: Mapped[int] = mapped_column(BigInteger, unique=True, index=True)
    owner: Mapped[str] = _string(255, index=True)
    name: Mapped[str] = _string(255)
    full_name: Mapped[str] = _string(511, unique=True, index=True)
    default_branch: Mapped[str] = _string(255, default="main")
    private: Mapped[bool] = mapped_column(Boolean, default=True)
    language_hint: Mapped[str | None] = _maybe_string(64)
    local_path: Mapped[str | None] = _maybe_string(1024)
    scan_mode: Mapped[str] = _string(16, default="auto")
    created_at: Mapped[datetime] = _recorded_at()

    installation: Mapped[GitHubInstallation] = relationship(back_populates="repositories")
    scan_runs: Mapped[list["ScanRun"]] = _owned("repository")
    snapshots: Mapped[list["CodeIndexSnapshot"]] = _owned("repository")

    @property
    def installation_github_id(self) -> int:
        """GitHub's own id for the installation, not our row id."""
        return self.installation.installation_id


class CodeIndexSnapshot(Base):
    """What the indexer learned about a repository at one commit."""

    __tablename__ = "code_index_snapshots"

    id: Mapped[int] = _key()
    repository_id: Mapped[int] = _parent("repositories.id")
    commit_sha: Mapped[str] = _string(64, index=True)
    languages_json: Mapped[dict[str, Any] | None] = _document()
    file_hashes_json: Mapped[dict[str, str] | None] = _document()
    dependencies_json: Mapped[list[Any] | None] = _document()
    routes_json: Mapped[list[Any] | None] = _document()
    sinks_json: Mapped[list[Any] | None] = _document()
    created_at: Mapped[datetime] = _recorded_at()

    repository: Mapped[Repository] = relationship(back_populates="snapshots")


# --- checks and their moving parts -----------------------------------------


class ScanRun(Base):
    """One check of one commit, from queueing to verdict."""

    __tablename__ = "scan_runs"

    id: Mapped[int] = _key()
    repository_id: Mapped[int] = _parent("repositories.id")
    commit_sha: Mapped[str] = _string(64, index=True)
    branch: Mapped[str | None] = _maybe_string(255, index=True)
    base_branch: Mapped[str | None] = _maybe_string(255)
    source_repository: Mapped[str | None] = _maybe_string(511)
    trigger_type: Mapped[str] = _string(32, default="push")
    pull_request_number: Mapped[int | None] = mapped_column(nullable=True)
    scan_profile: Mapped[str] = _string(64, default="full")
    status: Mapped[str] = _state(ScanStatus.QUEUED.value)
    metrics_json: Mapped[dict[str, Any] | None] = _document()
    created_at: Mapped[datetime] = _recorded_at()
    started_at: Mapped[datetime | None] = _instant()
    finished_at: Mapped[datetime | None] = _instant()
    error_message: Mapped[str | None] = _long_text()

    repository: Mapped[Repository] = relationship(back_populates="scan_runs")
    jobs: Mapped[list["ScanJob"]] = _owned("scan_run")
    findings: Mapped[list["Finding"]] = _owned("scan_run")

    # The properties below are read-only views into ``metrics_json``, which
    # doubles as a scratch area for facts that never earned their own column.

    def _metric(self, name: str, fallback: Any = None) -> Any:
        return (self.metrics_json or {}).get(name, fallback)

    @property
    def finding_count(self) -> int:
        return int(self._metric("findings", 0))

    @property
    def workdir(self) -> str | None:
        return self._metric("workdir")

    @property
    def scan_plan(self) -> dict[str, Any]:
        return self._metric("plan") or {}

    @property
    def temporary_workspace(self) -> bool:
        return bool(self._metric("temporary_workspace"))

    @property
    def runtime_url(self) -> str | None:
        return self._metric("runtime_url")


class ScanJob(Base):
    """A single tool invocation that belongs to a check."""

    __tablename__ = "scan_jobs"

    id: Mapped[int] = _key()
    scan_run_id: Mapped[int] = _parent("scan_runs.id")
    job_type: Mapped[str] = _string(64)
    tool: Mapped[str] = _string(64)
    status: Mapped[str] = _state(JobStatus.QUEUED.value)
    started_at: Mapped[datetime | None] = _instant()
    finished_at: Mapped[datetime | None] = _instant()
    log_path: Mapped[str | None] = _maybe_string(1024)
    error_message: Mapped[str | None] = _long_text()

    scan_run: Mapped[ScanRun] = relationship(back_populates="jobs")


class RuntimeEnvironment(Base):
    """The disposable running copy of the app that a check probes."""

    __tablename__ = "runtime_environments"
    __table_args__ = (UniqueConstraint("scan_run_id", name="uq_runtime_environment_scan"),)

    id: Mapped[int] = _key()
    scan_run_id: Mapped[int] = _parent("scan_runs.id")
    app_url: Mapped[str | None] = _maybe_string(1024)
    container_id: Mapped[str | None] = _maybe_string(128)
    image_tag: Mapped[str | None] = _maybe_string(256)
    status: Mapped[str] = _state(RuntimeStatus.BUILDING.value)
    created_at: Mapped[datetime] = _recorded_at()
    destroyed_at: Mapped[datetime | None] = _instant()

    scan_run: Mapped[ScanRun] = relationship()


class GatewayRun(Base):
    """Paper trail for one review request handed to the agent gateway."""

    __tablename__ = "gateway_runs"

    id: Mapped[int] = _key()
    scan_run_id: Mapped[int] = _parent("scan_runs.id")
    repository_id: Mapped[int] = _parent("repositories.id")
    run_id: Mapped[str | None] = _maybe_string(128, unique=True, index=True)
    session_id: Mapped[str | None] = _maybe_string(255, index=True)
    session_key: Mapped[str | None] = _maybe_string(255)
    status: Mapped[str] = _state("starting")
    model: Mapped[str | None] = _maybe_string(128)
    output: Mapped[str | None] = _long_text()
    error: Mapped[str | None] = _long_text()
    meta_json: Mapped[dict[str, Any] | None] = _document()
    created_at: Mapped[datetime] = _recorded_at()
    started_at: Mapped[datetime | None] = _instant()
    finished_at: Mapped[datetime | None] = _instant()

    scan_run: Mapped[ScanRun] = relationship()
    repository: Mapped[Repository] = relationship()


# --- what the checks turn up -----------------------------------------------


class Finding(Base):
    """A problem reported by a tool, de-duplicated by fingerprint per check."""

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("scan_run_id", "fingerprint", name="uq_finding_scan_fingerprint"),
    )

    id: Mapped[int] = _key()
    scan_run_id: Mapped[int] = _parent("scan_runs.id")
    repository_id: Mapped[int] = _parent("repositories.id")
    tool: Mapped[str] = _string(64, index=True)
    rule_id: Mapped[str] = _string(255)
    title: Mapped[str] = _string(512)
    description: Mapped[str | None] = _long_text()
    severity: Mapped[str] = _string(32, index=True)
    confidence: Mapped[str] = _string(32, default="medium")
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = _maybe_string(255)
    status: Mapped[str] = _state(FindingStatus.OPEN.value)
    owasp_category: Mapped[str | None] = _maybe_string(128)
    cwe: Mapped[str | None] = _maybe_string(128)
    file_path: Mapped[str | None] = _maybe_string(1024)
    line_start: Mapped[int | None] = mapped_column(nullable=True)
    line_end: Mapped[int | None] = mapped_column(nullable=True)
    evidence: Mapped[str | None] = _long_text()
    remediation: Mapped[str | None] = _long_text()
    references_json: Mapped[list[Any] | None] = _document()
    fingerprint: Mapped[str] = _string(64, index=True)
    first_seen_commit: Mapped[str] = _string(64)
    last_seen_commit: Mapped[str] = _string(64)
    created_at: Mapped[datetime] = _recorded_at()
    updated_at: Mapped[datetime] = _modified_at()

    scan_run: Mapped[ScanRun] = relationship(back_populates="findings")


class FindingOccurrence(Base):
    """Records that a finding was seen again by a particular check."""

    __tablename__ = "finding_occurrences"
    __table_args__ = (
        UniqueConstraint("finding_id", "scan_run_id", name="uq_finding_occurrence_scan"),
    )

    id: Mapped[int] = _key()
    finding_id: Mapped[int] = _parent("findings.id")
    scan_run_id: Mapped[int] = _parent("scan_runs.id")
    commit_sha: Mapped[str] = _string(64, index=True)
    seen_at: Mapped[datetime] = _recorded_at()

    finding: Mapped[Finding] = relationship()
    scan_run: Mapped[ScanRun] = relationship()


class FindingInsight(Base):
    """Supporting material for one finding.

    Holds the code excerpt, the route an attacker would take, the proof that
    it is exploitable and the result of re-testing after a fix.
    """

    __tablename__ = "finding_insights"

    id: Mapped[int] = _key()
    finding_id: Mapped[int] = _parent("findings.id", unique=True)
    code_snippet_json: Mapped[dict[str, Any] | None] = _document()
    remediation_json: Mapped[dict[str, Any] | None] = _document()
    attack_path_json: Mapped[list[Any] | None] = _document()
    proof_json: Mapped[dict[str, Any] | None] = _document()
    reachability_json: Mapped[dict[str, Any] | None] = _document()
    verification_json: Mapped[dict[str, Any] | None] = _document()
    updated_at: Mapped[datetime] = _modified_at()
