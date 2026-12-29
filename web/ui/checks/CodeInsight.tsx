import {
  ChevronDown,
  FileCode2,
  KeyRound,
  PackageSearch,
  ShieldAlert,
} from "lucide-react";
import type { ReactNode } from "react";

import { Card, MicroLabel } from "@/ui/kit";
import type { Issue, IssuesResponse } from "@/ui/findings/IssueList";
import { sourceLabel } from "@/core/format";

type Job = {
  id: number;
  job_type: string;
  tool: string;
  status: string;
  error_message: string | null;
};

type Scan = {
  scan_profile: string;
  jobs: Job[];
  metrics: {
    total_files?: number;
    scanned_files?: number;
    skipped_files?: number;
    changed_files?: number;
    full_scan?: boolean;
  };
};

const codeCategories = new Set(["code", "secret", "dependency"]);
const openStatuses = new Set(["open", "reopened"]);

function isOpen(issue: Issue): boolean {
  return openStatuses.has(issue.status);
}

function topIssues(issues: Issue[], category: Issue["category"]): Issue[] {
  return issues
    .filter((issue) => issue.category === category && isOpen(issue))
    .sort((a, b) => (b.priority?.score ?? 0) - (a.priority?.score ?? 0))
    .slice(0, 2);
}

function countLabel(count: number, singular: string, plural: string): string {
  return count === 1 ? `1 ${singular}` : `${count} ${plural}`;
}

function InsightTile({
  icon,
  label,
  count,
  available,
  emptyLabel,
  issues,
}: {
  icon: ReactNode;
  label: string;
  count: number;
  available: boolean;
  emptyLabel: string;
  issues: Issue[];
}) {
  const samples = issues.slice(0, 2);
  return (
    <div className="rounded-xl border border-border bg-subtle px-4 py-4">
      <div className="flex items-center gap-2 text-muted-foreground">
        {icon}
        <MicroLabel>{label}</MicroLabel>
      </div>
      <p className="mt-2 font-mono-data text-[24px] font-semibold tracking-[-0.03em]">
        {available ? count : "-"}
      </p>
      <p className="mt-1 text-[12.5px] leading-5 text-muted-foreground">
        {!available
          ? "Not part of this check"
          : count === 0
            ? emptyLabel
            : countLabel(count, "open issue", "open issues")}
      </p>
      {samples.length ? (
        <ul className="mt-2 grid gap-1 text-[12px] leading-5 text-muted-foreground">
          {samples.map((issue) => (
            <li key={issue.key} className="truncate" title={issue.title}>
              {issue.title}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

export function CodeScanInsight({
  scan,
  issues,
}: {
  scan: Scan;
  issues: IssuesResponse | null;
}) {
  const codeJobs = scan.jobs.filter((job) => job.job_type === "code_scan");
  const total = scan.metrics.total_files ?? 0;
  const scanned = scan.metrics.scanned_files ?? scan.metrics.changed_files ?? 0;
  const codeProfile = ["full", "demo", "code"].includes(scan.scan_profile);
  const hasCodeScan = codeProfile && (codeJobs.length > 0 || total > 0);
  const hasSecretCheck = codeJobs.some((job) => job.tool === "gitleaks");
  const hasCodeCheck = codeJobs.some((job) => job.tool === "semgrep");
  const hasDependencyCheck = codeJobs.some((job) => job.tool === "trivy");
  const openIssues = (issues?.issues ?? []).filter(isOpen);
  const codeIssues = openIssues.filter((issue) => codeCategories.has(issue.category));
  const secrets = codeIssues.filter((issue) => issue.category === "secret");
  const code = codeIssues.filter((issue) => issue.category === "code");
  const dependencies = codeIssues.filter((issue) => issue.category === "dependency");
  const files = new Set(
    codeIssues.flatMap((issue) =>
      issue.locations.map((location) => location.replace(/:\d+$/, "")),
    ),
  );
  const coverage =
    total > 0
      ? scan.metrics.full_scan === false
        ? `${scanned} of ${total} files rechecked`
        : `${scanned} of ${total} files checked`
      : "coverage not recorded";

  if (!hasCodeScan) {
    return (
      <Card className="p-5">
        <MicroLabel>Code scan</MicroLabel>
        <p className="mt-2 text-sm text-muted-foreground">
          This check did not include a code scan.
        </p>
      </Card>
    );
  }

  return (
    <Card className="p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <MicroLabel>Code scan</MicroLabel>
          <h2 className="mt-1 text-[20px] tracking-[-0.03em]">What the code scan found</h2>
          <p className="mt-1 max-w-2xl text-[13.5px] leading-6 text-muted-foreground">
            {codeIssues.length === 0
              ? `No open code issues were found in the ${coverage} reviewed. This is not a guarantee that the code is risk-free.`
              : `${countLabel(codeIssues.length, "open code issue", "open code issues")} across ${files.size === 1 ? "1 file" : `${files.size} files`}. ${coverage} covered.`}
          </p>
        </div>
        {scan.metrics.full_scan === false ? (
          <span className="micro-label rounded-full bg-secondary px-2.5 py-1 text-muted-foreground">
            Incremental check
          </span>
        ) : null}
      </div>

      <div className="mt-4 grid gap-3 sm:grid-cols-3">
        <InsightTile
          icon={<KeyRound className="h-4 w-4" />}
          label="Exposed secrets"
          count={secrets.length}
          available={hasSecretCheck}
          emptyLabel="No exposed credentials found"
          issues={topIssues(codeIssues, "secret")}
        />
        <InsightTile
          icon={<FileCode2 className="h-4 w-4" />}
          label="Code weaknesses"
          count={code.length}
          available={hasCodeCheck}
          emptyLabel="No unsafe code patterns found"
          issues={topIssues(codeIssues, "code")}
        />
        <InsightTile
          icon={<PackageSearch className="h-4 w-4" />}
          label="Vulnerable dependencies"
          count={dependencies.length}
          available={hasDependencyCheck}
          emptyLabel="No known vulnerable packages found"
          issues={topIssues(codeIssues, "dependency")}
        />
      </div>

      {files.size > 0 ? (
        <div className="mt-4 rounded-xl border border-border bg-subtle px-4 py-3.5">
          <p className="flex items-center gap-2 text-[13px] font-semibold text-muted-foreground">
            <ShieldAlert className="h-3.5 w-3.5" />
            Where to look first
          </p>
          <ul className="mt-2 grid gap-1 text-[13px]">
            {[...files].slice(0, 4).map((file) => (
              <li key={file} className="truncate font-mono-data text-muted-foreground" title={file}>
                {file}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      <details className="group mt-4 rounded-xl border border-border">
        <summary className="flex cursor-pointer list-none items-center justify-between gap-3 px-4 py-3.5 text-[13px] font-semibold [&::-webkit-details-marker]:hidden">
          <span>Technical run details</span>
          <ChevronDown className="h-4 w-4 text-muted-foreground transition-transform duration-150 group-open:rotate-180" />
        </summary>
        <div className="grid gap-2 border-t border-border p-4">
          {scan.jobs.map((job) => (
            <div
              key={job.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-subtle px-3 py-2"
            >
              <span className="text-[13px]">{categoryLabelForJob(job)}</span>
              <span className="text-[12px] text-muted-foreground">
                {sourceLabel(job.tool)} / {job.status.replaceAll("_", " ")}
              </span>
              {job.error_message ? (
                <p className="w-full text-[12px] leading-5 text-danger-text">{job.error_message}</p>
              ) : null}
            </div>
          ))}
          {scan.jobs.length === 0 ? (
            <p className="text-[13px] text-muted-foreground">No engine details recorded.</p>
          ) : null}
        </div>
      </details>
    </Card>
  );
}

function categoryLabelForJob(job: Job): string {
  if (job.job_type === "dast") return "Running app check";
  if (job.tool === "gitleaks") return "Secret check";
  if (job.tool === "trivy") return "Dependency check";
  return "Code analysis";
}
