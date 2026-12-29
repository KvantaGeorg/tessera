"use client";

import { ArrowLeft, ChevronDown } from "lucide-react";
import { useEffect, useRef, useState, type MouseEvent, type ReactNode } from "react";

import { api } from "@/core/api";
import { formatDate, formatDuration } from "@/core/format";
import { summarize, things, type Summary } from "@/core/summary";
import { Mascot } from "@/ui/brand/Mascot";
import { ScanFixPrompt } from "@/ui/checks/CheckFixPrompt";
import { CodeScanInsight } from "@/ui/checks/CodeInsight";
import { DenyScanModal } from "@/ui/checks/DenyModal";
import { ScanStatus } from "@/ui/checks/Status";
import { FixedInScan, IssuesList, type IssuesResponse } from "@/ui/findings/IssueList";
import { FindingsTable, type FindingRow } from "@/ui/findings/Table";
import { messageOf, usePolled } from "@/ui/hooks";
import { Card, MicroLabel, Notice, PageHeader, buttonClass } from "@/ui/kit";

/* ---- data ------------------------------------------------------------------------ */

type Scan = {
  id: number;
  repository: { id: number; full_name: string };
  commit_sha: string;
  branch: string | null;
  base_branch: string | null;
  pull_request_number: number | null;
  source_repository: string | null;
  trigger_type: string;
  scan_profile: string;
  status: string;
  finding_count: number;
  metrics: {
    attacks?: {
      endpoints: number;
      requests: number;
      attempts: number;
      proven: number;
      canary: boolean;
      verified_fixes: number;
      reopened: number;
    };
    changed_files?: number;
    scanned_files?: number;
    total_files?: number;
    unchanged_files?: number;
    skipped_files?: number;
    skipped_tools?: string[];
    full_scan?: boolean;
    approval?: { decision?: string; reason?: string | null; at?: string };
    dast_targets?: {
      mode: string;
      discovered_endpoints: number;
      selected_endpoints: number;
      affected_files: string[];
    };
  };
  error_message: string | null;
  created_at: string | null;
  started_at: string | null;
  finished_at: string | null;
  jobs: {
    id: number;
    tool: string;
    job_type: string;
    status: string;
    error_message: string | null;
    started_at: string | null;
    finished_at: string | null;
  }[];
  runtime: { status: string; app_url: string | null; destroyed_at: string | null } | null;
};

/** The three things the page shows; they are always fetched together. */
type CheckData = { scan: Scan; findings: FindingRow[]; issues: IssuesResponse };

async function fetchCheck(scanId: number): Promise<CheckData> {
  const [scan, findings, issues] = await Promise.all([
    api.get<Scan>(`scans/${scanId}`),
    api.get<FindingRow[]>(`scans/${scanId}/findings`),
    api.get<IssuesResponse>(`scans/${scanId}/issues`),
  ]);
  return { scan, findings, issues };
}

/** Statuses during which the check is waiting its turn or still working. */
const UNFINISHED = [
  "queued",
  "checking_out",
  "indexing",
  "scanning_code",
  "building_app",
  "launching_app",
  "scanning_runtime",
  "normalizing_results",
  "publishing_results",
];

const LOCAL_FOLDER = "local-folder";

/* ---- wording ---------------------------------------------------------------------- */

const ATTACK_TYPES: Record<string, string> = {
  ssrf: "SSRF",
  sqli: "SQL injection",
  cmdi: "Command injection",
  xss: "XSS",
  traversal: "Path traversal",
};

const WHOLE_PROFILES: Record<string, string> = {
  full: "Full check",
  code: "Code only",
  dast: "Running app only",
  demo: "Demo check",
};

/** "targeted:xss" names one attack type; this returns "xss", or null for other profiles. */
function targetOf(profile: string): string | null {
  return profile.startsWith("targeted:") ? profile.slice("targeted:".length) : null;
}

function profileName(profile: string): string {
  const target = targetOf(profile);
  if (target !== null && Object.hasOwn(ATTACK_TYPES, target)) {
    return `${ATTACK_TYPES[target]} only`;
  }
  const known = Object.hasOwn(WHOLE_PROFILES, profile) ? WHOLE_PROFILES[profile] : "";
  return known || profile || "Unknown";
}

/** One or two sentences on what a check of this profile did and did not look at. */
function coverageSentence(profile: string): string {
  if (targetOf(profile) !== null) {
    const attack = profileName(profile).replace(/ only$/i, "");
    return `This check ran one attack type only (${attack}). It is not a full security check.`;
  }
  switch (profile) {
    case "code":
      return "This check looked at source code and dependencies only. The app was not started, so runtime attacks were not tested.";
    case "dast":
      return "This check attacked a running copy of the app only. Source code and dependencies were not scanned.";
    case "demo":
      return "This check looked at source code, dependencies, and ran a short passive check plus proof attacks against a running copy of the app.";
    default:
      return "This check looked at source code and dependencies, then ran a full active attack scan against a running copy of the app.";
  }
}

/** " It is serious." / " All are serious." / " 2 are serious.", or nothing. */
function seriousNote({ serious, total }: Summary): string {
  if (!serious) return "";
  if (serious === total) {
    return total === 1 ? " It is serious." : " All are serious.";
  }
  return ` ${serious} ${serious === 1 ? "is" : "are"} serious.`;
}

/* ---- remembering the scroll position ----------------------------------------------- */

/**
 * Going from this page to a finding and back should land on the same spot.
 * The position is saved when a finding link is clicked and applied once, as
 * soon as the page has content again.
 */
function useScrollMemory(scanId: number, hasContent: boolean) {
  const slot = `tessera:scan-scroll:${scanId}`;
  const applied = useRef(false);

  useEffect(() => {
    if (applied.current || !hasContent) return;
    const stored = sessionStorage.getItem(slot);
    const offset = stored === null ? NaN : Number(stored);
    if (!Number.isFinite(offset)) return;

    applied.current = true;
    sessionStorage.removeItem(slot);
    // Two frames: the lists have to be laid out before the jump.
    const first = requestAnimationFrame(() => {
      requestAnimationFrame(() => window.scrollTo(0, offset));
    });
    return () => cancelAnimationFrame(first);
  }, [slot, hasContent]);

  /** For onClickCapture: saves the position on a plain left click on a finding link. */
  return (event: MouseEvent<HTMLElement>) => {
    const modified = event.metaKey || event.ctrlKey || event.shiftKey || event.altKey;
    if (modified || event.button !== 0) return;
    const target = (event.target as HTMLElement).closest("a")?.getAttribute("href");
    if (target?.startsWith("/issues/")) {
      sessionStorage.setItem(slot, String(window.scrollY));
    }
  };
}

/* ---- small pieces -------------------------------------------------------------------- */

const SPEECH_TITLE = "block text-[21px] font-semibold tracking-[-0.015em]";
const SPEECH_NOTE = "block mt-1 font-normal text-[var(--tg-muted)]";

function Speech({ title, note }: { title: ReactNode; note: ReactNode }) {
  return (
    <>
      <strong className={SPEECH_TITLE}>{title}</strong>
      <span className={SPEECH_NOTE}>{note}</span>
    </>
  );
}

function Pair({ name, value }: { name: string; value: string }) {
  return (
    <div className="flex gap-4 justify-between py-2.5 first:pt-0 last:pb-0">
      <dt className="text-muted-foreground">{name}</dt>
      <dd title={value} className="max-w-[60%] truncate text-right font-medium">
        {value}
      </dd>
    </div>
  );
}

function PairList({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Card className="p-5 mt-3">
      <MicroLabel>{title}</MicroLabel>
      <dl className="grid mt-4 text-[15px] divide-y divide-border">{children}</dl>
    </Card>
  );
}

/** A number in a strip of numbers; `size` is the Tailwind text size of the figure. */
function StripCell({
  name,
  value,
  size,
  pad,
  good = false,
}: {
  name: string;
  value: number | string;
  size: string;
  pad: string;
  good?: boolean;
}) {
  return (
    <div className={`bg-subtle ${pad}`}>
      <MicroLabel>{name}</MicroLabel>
      <p className={`mt-1 font-mono-data ${size} font-semibold ${good ? "text-success-text" : ""}`}>{value}</p>
    </div>
  );
}

function BigNumber({ name, value, color = "" }: { name: string; value: number | undefined; color?: string }) {
  return (
    <Card className="p-5">
      <MicroLabel>{name}</MicroLabel>
      <p className={`mt-2 font-mono-data text-[30px] font-semibold tracking-[-0.03em] ${color}`}>
        {value === undefined ? "-" : String(value)}
      </p>
    </Card>
  );
}

/* ---- the mascot's report ---------------------------------------------------------------- */

function MascotReport({ scan, summary }: { scan: Scan; summary: Summary | null }) {
  const working = UNFINISHED.includes(scan.status);

  let mood: "idle" | "happy" | "worried" = "idle";
  if (!working && summary) {
    if (summary.total === 0) mood = "happy";
    else if (summary.serious > 0) mood = "worried";
  }

  let saying: ReactNode;
  if (working) {
    const done = scan.jobs.filter((job) => ["complete", "error"].includes(job.status)).length;
    const progress = scan.jobs.length ? `${done} of ${scan.jobs.length} scanners finished. ` : "";
    saying = <Speech title="I am checking this project now." note={`${progress}This page updates on its own.`} />;
  } else if (scan.status === "error") {
    saying = <Speech title="I could not finish this check." note="The reason is below." />;
  } else if (!summary) {
    saying = "One moment...";
  } else if (summary.total === 0) {
    saying = <Speech title="All clear. I found nothing to fix." note={coverageSentence(scan.scan_profile)} />;
  } else {
    saying = (
      <Speech
        title={`I found ${things(summary.total)} to fix.${seriousNote(summary)}`}
        note={`${summary.breakdown}. Start from the top of the list.`}
      />
    );
  }

  const followUps = summary?.total
    ? ["Open a row to see the file and the fix.", "Copy all fixes gives you one prompt for your coding agent."]
    : ["Run it again after you change the code."];

  return (
    <div className="px-6 py-7 mt-8 bg-[var(--tg-blush)] rounded-3xl sm:px-9 sm:py-8">
      <Mascot lines={followUps} mood={mood} size={132}>
        {saying}
      </Mascot>
    </div>
  );
}

/* ---- notices under the mascot -------------------------------------------------------------- */

function Warnings({ scan }: { scan: Scan }) {
  const missingTools = scan.metrics?.skipped_tools ?? [];
  const jobErrors = scan.jobs.map((job) => job.error_message).filter(Boolean);
  return (
    <>
      {missingTools.length > 0 && (
        <div className="mt-5">
          <Notice tone="warning">
            Not installed on this machine, so skipped: {missingTools.join(", ")}. See Setup on the Apps
            page.
          </Notice>
        </div>
      )}
      {scan.error_message && (
        <div className="mt-5">
          <Notice>{scan.error_message}</Notice>
        </div>
      )}
      {jobErrors.length > 0 && (
        <div className="mt-5">
          <Notice tone="warning">{jobErrors.join(" ")}</Notice>
        </div>
      )}
    </>
  );
}

type Decision = "approve" | "deny";

function ApprovalRequest({
  pending,
  onApprove,
  onDeny,
}: {
  pending: Decision | null;
  onApprove: () => void;
  onDeny: () => void;
}) {
  const locked = pending !== null;
  return (
    <div className="px-5 py-4 mt-5 bg-warning-soft border border-warning-text/20 rounded-2xl">
      <p className="text-[16px] font-semibold text-warning-text">This check is waiting for a decision.</p>
      <p className="mt-1 text-[15px] leading-6 text-muted-foreground">
        Approve it to start scanning this commit. Deny it to close it without running a scan.
      </p>
      <div className="flex flex-wrap gap-2 mt-3">
        <button type="button" className={buttonClass("primary", "sm")} disabled={locked} onClick={onApprove}>
          {pending === "approve" ? "Approving..." : "Approve and run"}
        </button>
        <button type="button" className={buttonClass("outline", "sm")} disabled={locked} onClick={onDeny}>
          Deny
        </button>
      </div>
    </div>
  );
}

function DeniedNote({ reason }: { reason?: string | null }) {
  return (
    <div className="px-5 py-4 mt-5 bg-subtle border border-border rounded-2xl">
      <p className="text-[16px] font-semibold">This check was denied.</p>
      <p className="mt-1 text-[15px] leading-6 text-muted-foreground">
        {reason ? `Reason: ${reason}` : "No reason was recorded. No scan was run."}
      </p>
    </div>
  );
}

/* ---- "Check details" ------------------------------------------------------------------------ */

const STRIP = "grid gap-px overflow-hidden bg-border border border-border sm:grid-cols-4";

function Origin({ scan }: { scan: Scan }) {
  let startedBy = "You";
  if (scan.trigger_type === "push") startedBy = "Push";
  if (scan.trigger_type === "pull_request") startedBy = "Pull request";
  const fromFolder = scan.commit_sha === LOCAL_FOLDER;
  // Rows without a value are left out.
  const optional: [string, string | null][] = [
    ["Branch", scan.branch],
    ["Target branch", scan.base_branch],
    ["Pull request", scan.pull_request_number ? `#${scan.pull_request_number}` : null],
    ["Head repository", scan.source_repository],
  ];
  return (
    <PairList title="Where this check came from">
      <Pair name="Started by" value={startedBy} />
      {optional.map(([name, value]) => (value ? <Pair name={name} value={value} key={name} /> : null))}
      {fromFolder ? (
        <Pair name="Source" value="Folder on this machine" />
      ) : (
        <Pair name="Commit" value={scan.commit_sha} />
      )}
      <Pair name="Started" value={formatDate(scan.started_at)} />
      <Pair name="Finished" value={formatDate(scan.finished_at)} />
    </PairList>
  );
}

/** How many files the code scanners went through, and why some were left out. */
function FileCoverage({ scan }: { scan: Scan }) {
  const { metrics } = scan;
  const total = metrics.total_files ?? 0;
  if (total === 0) return null;

  const targets = metrics.dast_targets;
  let kind = "Incremental";
  let explanation = "Incremental scan: unchanged files were skipped and proof probes were limited to affected routes.";
  if (scan.scan_profile === "code") {
    kind = "Code only";
    explanation = "Code-only check: no runtime tests were run, so no pages were attacked.";
  } else if (metrics.full_scan) {
    kind = "Full baseline";
    explanation = "First scan: the full repository baseline was indexed and scanned.";
  } else if (targets?.mode === "full") {
    explanation =
      "Incremental code scan: unchanged files were skipped. The full runtime check attacked every discovered route.";
  }

  const cell = { size: "text-[20px]", pad: "px-4 py-3" };
  return (
    <div className="mt-3">
      <Card className="p-5">
        <div className="flex flex-wrap gap-2 justify-between items-center">
          <MicroLabel>Files covered</MicroLabel>
          <span className="micro-label text-muted-foreground">{kind}</span>
        </div>
        <div className={`mt-4 rounded-xl ${STRIP}`}>
          <StripCell {...cell} name="Total files" value={total} />
          <StripCell {...cell} name="Scanned" value={metrics.scanned_files ?? metrics.changed_files ?? 0} good />
          <StripCell {...cell} name="Skipped unchanged" value={metrics.skipped_files ?? metrics.unchanged_files ?? 0} />
          <StripCell
            {...cell}
            name="DAST targets"
            value={targets ? `${targets.selected_endpoints}/${targets.discovered_endpoints}` : "-"}
          />
        </div>
        <p className="mt-3 text-xs leading-5 text-muted-foreground">{explanation}</p>
      </Card>
    </div>
  );
}

function Details({ scan, findings, issues }: { scan: Scan; findings: FindingRow[]; issues: IssuesResponse | null }) {
  const counts = issues?.summary;
  const attacks = scan.metrics.attacks;
  const cell = { size: "text-[22px]", pad: "px-5 py-4" };

  return (
    <details className="group mt-12 bg-card border border-border rounded-3xl">
      <summary className="flex gap-4 justify-between items-center px-6 py-5 list-none cursor-pointer sm:px-8 [&::-webkit-details-marker]:hidden">
        <span>
          <span className="block text-[21px] font-semibold tracking-[-0.015em]">Check details</span>
          <span className="block mt-1 text-[15px] text-muted-foreground">
            What was covered, which scanners ran and every raw result.
          </span>
        </span>
        <ChevronDown className="shrink-0 w-5 h-5 transition-transform duration-200 group-open:rotate-180" />
      </summary>

      <div className="px-6 py-6 border-t border-border sm:px-8">
        <p className="text-[15px] leading-6 text-muted-foreground">
          <span className="font-semibold text-foreground">What this check covered. </span>
          {coverageSentence(scan.scan_profile)}
        </p>

        <section className="grid gap-3 mt-6 sm:grid-cols-2 lg:grid-cols-4">
          <BigNumber
            name="Proven exploits"
            value={counts?.proven}
            color={counts && counts.proven > 0 ? "text-danger-text" : ""}
          />
          <BigNumber name="Issues to fix" value={counts?.issues} />
          <BigNumber
            name="Fixes verified"
            value={counts?.fixed}
            color={counts && counts.fixed > 0 ? "text-success-text" : ""}
          />
          <BigNumber name="Raw findings" value={counts?.raw_findings} />
        </section>

        <Origin scan={scan} />

        {attacks && (
          <div className={`mt-3 rounded-2xl ${STRIP}`}>
            <StripCell {...cell} name="Endpoints attacked" value={attacks.endpoints} />
            <StripCell {...cell} name="Attack requests" value={attacks.requests} />
            <StripCell {...cell} name="Raw findings" value={counts?.raw_findings ?? scan.finding_count} />
            <StripCell {...cell} name="Hardening tips" value={counts?.hardening ?? 0} />
          </div>
        )}

        <FileCoverage scan={scan} />

        <div className="mt-3">
          <CodeScanInsight issues={issues} scan={scan} />
        </div>

        {scan.runtime && (
          <PairList title="Running app check">
            <Pair name="Status" value={scan.runtime.status} />
            <Pair name="App address" value={scan.runtime.app_url ?? "not available"} />
            <Pair name="Torn down" value={formatDate(scan.runtime.destroyed_at)} />
          </PairList>
        )}

        {findings.length > 0 && (
          <details className="mt-3 border border-border rounded-2xl">
            <summary className="px-5 py-4 text-[16px] font-semibold list-none cursor-pointer [&::-webkit-details-marker]:hidden">
              All raw findings <span className="font-medium text-muted-foreground">{findings.length}</span>
            </summary>
            <div className="p-3 border-t border-border">
              <FindingsTable findings={findings} />
            </div>
          </details>
        )}
      </div>
    </details>
  );
}

/* ---- the page ---------------------------------------------------------------------------------- */

/** One check: the verdict, what to fix, and the details. Refreshes while open. */
export default function CheckView({ scanId }: { scanId: number }) {
  const { data, setData, error, setError } = usePolled(() => fetchCheck(scanId), "Could not load scan", 3000, scanId);
  const scan = data?.scan ?? null;
  const issues = data?.issues ?? null;
  const findings = data?.findings ?? [];

  const [pending, setPending] = useState<Decision | null>(null);
  const [denyDialog, setDenyDialog] = useState(false);
  const [denyFailure, setDenyFailure] = useState<string | null>(null);

  const rememberScroll = useScrollMemory(scanId, data !== null);

  /** Puts the engine's answer to a decision in place of the scan we have. */
  const replaceScan = (fresh: Scan) =>
    setData((current) => current && { ...current, scan: fresh });

  const approve = async () => {
    setPending("approve");
    setError(null);
    try {
      replaceScan(await api.post<Scan>(`scans/${scanId}/approve`, {}));
    } catch (problem) {
      setError(messageOf(problem, "Could not approve the scan"));
    } finally {
      setPending(null);
    }
  };

  const deny = async (reason: string) => {
    setPending("deny");
    setDenyFailure(null);
    try {
      replaceScan(await api.post<Scan>(`scans/${scanId}/deny`, { reason }));
      setDenyDialog(false);
    } catch (problem) {
      setDenyFailure(messageOf(problem, "Could not deny the scan"));
    } finally {
      setPending(null);
    }
  };

  const openDenyDialog = () => {
    setDenyFailure(null);
    setDenyDialog(true);
  };

  const closeDenyDialog = () => {
    if (pending !== null) return;
    setDenyDialog(false);
    setDenyFailure(null);
  };

  const summary = issues ? summarize(issues.issues) : null;
  const somethingToShow = issues ? issues.issues.length > 0 || issues.fixed.length > 0 : false;

  let title = "Check";
  let subtitle: string | undefined;
  if (scan) {
    const fullName = scan.repository.full_name;
    title = fullName.split("/").pop() ?? fullName;
    const facts = [`Check #${scan.id}`, formatDate(scan.started_at ?? scan.created_at), profileName(scan.scan_profile)];
    if (scan.finished_at) facts.push(`took ${formatDuration(scan.started_at, scan.finished_at)}`);
    subtitle = facts.filter(Boolean).join(" · ");
  }

  return (
    <div onClickCapture={rememberScroll}>
      <a
        href="/checks"
        className="inline-flex gap-1.5 items-center text-[15px] font-medium text-muted-foreground transition-colors duration-150 hover:text-foreground"
      >
        <ArrowLeft className="w-4 h-4" />
        All checks
      </a>
      <div className="mt-4">
        <PageHeader
          title={title}
          description={subtitle}
          aside={scan ? <ScanStatus status={scan.status} /> : undefined}
        />
      </div>

      {error && (
        <div className="mt-5">
          <Notice>{error}</Notice>
        </div>
      )}

      {scan && (
        <>
          <MascotReport scan={scan} summary={summary} />
          <Warnings scan={scan} />
          {scan.status === "awaiting_approval" && (
            <ApprovalRequest pending={pending} onApprove={() => void approve()} onDeny={openDenyDialog} />
          )}
          {scan.metrics.approval?.decision === "denied" && <DeniedNote reason={scan.metrics.approval.reason} />}
        </>
      )}

      {issues && somethingToShow && (
        <section className="grid gap-6 mt-12">
          <div className="flex flex-wrap gap-3 justify-between items-center">
            <h2 className="text-[30px] font-semibold tracking-[-0.025em]">What to fix</h2>
            {scan && issues.summary.issues ? (
              <ScanFixPrompt issueCount={issues.summary.issues} scanId={scan.id} />
            ) : null}
          </div>
          <FixedInScan items={issues.fixed} />
          <IssuesList issues={issues.issues} />
        </section>
      )}

      {scan && <Details scan={scan} findings={findings} issues={issues} />}

      <DenyScanModal
        open={denyDialog}
        busy={pending === "deny"}
        error={denyFailure}
        scanLabel={scan ? `scan #${scan.id}` : "this scan"}
        onClose={closeDenyDialog}
        onConfirm={(reason) => void deny(reason)}
      />
    </div>
  );
}
