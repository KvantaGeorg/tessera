import { CheckCircle2, ChevronDown, Wrench } from "lucide-react";
import Link from "next/link";

import { sourceLabel } from "@/core/format";
import { CATEGORY_ORDER, CATEGORY_PLAIN, plainTitle } from "@/core/summary";
import { FixedBadge, ProvenBadge, type Priority } from "@/ui/findings/Evidence";
import { CvssBadge, SeverityBadge } from "@/ui/findings/Table";
import { buttonClass } from "@/ui/kit";

/* ---- what the engine sends for a check's issues ----------------------------- */

/** One scanner's report; an issue merges the reports that describe the same thing. */
export type IssueMember = {
  id: number;
  tool: string;
  rule_id: string;
  title: string;
  severity: string;
  location: string;
  status: string;
  cvss_score?: number | null;
  cvss_vector?: string | null;
};

export type Issue = {
  key: string;
  title: string;
  category: "exploit" | "code" | "secret" | "dependency" | "runtime" | "hardening";
  severity: string;
  cvss_score?: number | null;
  cvss_vector?: string | null;
  priority: Priority;
  proven: boolean;
  fix_verified: boolean;
  status: string;
  primary_finding_id: number;
  cwe: string | null;
  locations: string[];
  location_count: number;
  tools: string[];
  members: IssueMember[];
};

export type FixedItem = {
  finding_id: number;
  title: string;
  replayed: string;
  verified_at: string;
};

export type IssuesResponse = {
  summary: {
    issues: number;
    proven: number;
    urgent: number;
    hardening: number;
    raw_findings: number;
    fixed: number;
  };
  issues: Issue[];
  fixed: FixedItem[];
};

/* ---- one issue ---------------------------------------------------------------- */

/** How many places are named in the collapsed row before "and N more". */
const PLACES_SHOWN = 2;

/** Hides the browser's own disclosure triangle; the rows draw a chevron instead. */
const NO_MARKER = "list-none [&::-webkit-details-marker]:hidden";

function wherePhrase(issue: Issue): string {
  const named = issue.locations.slice(0, PLACES_SHOWN);
  const rest = issue.location_count - named.length;
  const text = named.join(", ") || "Running app";
  return rest > 0 ? `${text} and ${rest} more` : text;
}

function MemberLink({ member }: { member: IssueMember }) {
  return (
    <Link
      href={`/issues/${member.id}`}
      className="flex flex-wrap gap-x-3 gap-y-1 items-center px-4 py-3 border-b border-border text-[14px] transition-colors duration-150 last:border-b-0 hover:bg-subtle"
    >
      <span className="px-2.5 py-0.5 bg-secondary rounded-full text-[13px] font-medium">
        {sourceLabel(member.tool)}
      </span>
      <span className="flex-1 min-w-0 truncate">{member.title}</span>
      <CvssBadge score={member.cvss_score} vector={member.cvss_vector} />
      <span className="text-muted-foreground">{member.location}</span>
    </Link>
  );
}

/** A foldable row: the short story when closed, the scanner reports when open. */
function IssueRow({ issue }: { issue: Issue }) {
  const detailPage = `/issues/${issue.primary_finding_id}`;
  const reasons = issue.priority.reasons;

  return (
    <li className="border-b border-border last:border-b-0">
      <details className="group">
        <summary
          className={`grid grid-cols-[minmax(0,1fr)_auto] gap-4 items-center px-5 py-5 cursor-pointer transition-colors duration-150 hover:bg-[var(--tg-blush)] sm:px-7 ${NO_MARKER}`}
        >
          <div className="min-w-0">
            <div className="flex flex-wrap gap-2 items-center">
              <Link
                href={detailPage}
                title={issue.title}
                className="text-[17px] font-semibold tracking-[-0.01em] text-foreground hover:underline underline-offset-4"
              >
                {plainTitle(issue.title)}
              </Link>
              {issue.proven && <ProvenBadge />}
              {issue.fix_verified && <FixedBadge />}
            </div>
            <p className="mt-1 truncate text-[15px] text-muted-foreground">{wherePhrase(issue)}</p>
          </div>
          <div className="flex gap-3 items-center">
            <SeverityBadge severity={issue.severity} />
            <ChevronDown className="w-5 h-5 text-muted-foreground transition-transform duration-150 group-open:rotate-180" />
          </div>
        </summary>

        <div className="grid gap-4 px-5 pb-6 sm:px-7">
          {reasons.length > 0 && (
            <ul className="grid gap-1.5 text-[15px] text-muted-foreground">
              {reasons.map((text) => (
                <li key={text}>• {text}</li>
              ))}
            </ul>
          )}
          <div className="overflow-hidden border border-border rounded-2xl">
            {issue.members.map((member) => (
              <MemberLink member={member} key={member.id} />
            ))}
          </div>
          <Link className={buttonClass("outline", "sm", "justify-self-start")} href={detailPage}>
            See how to fix it
          </Link>
        </div>
      </details>
    </li>
  );
}

/* ---- lists ---------------------------------------------------------------------- */

/** Green box naming the findings this check confirmed as fixed. */
export function FixedInScan({ items }: { items: FixedItem[] }) {
  if (!items.length) return null;
  return (
    <div className="p-5 bg-success-soft border border-success-border/60 rounded-2xl">
      <p className="flex gap-2 items-center text-[15px] font-semibold text-success-text">
        <CheckCircle2 className="w-5 h-5" /> Fixed and verified in this scan
      </p>
      <ul className="grid gap-2 mt-3">
        {items.map(({ finding_id, title, replayed }) => (
          <li className="text-[14px]" key={finding_id}>
            <Link className="font-semibold hover:underline underline-offset-4" href={`/issues/${finding_id}`}>
              {title}
            </Link>
            <span className="text-muted-foreground"> · replayed the {replayed}; the attack no longer works.</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Hardening tips sit in one folded block under the real issues. */
function HardeningTips({ tips }: { tips: Issue[] }) {
  return (
    <details className="bg-card border border-border rounded-3xl">
      <summary className={`flex gap-3 justify-between items-center px-5 py-4 cursor-pointer sm:px-7 ${NO_MARKER}`}>
        <span className="flex gap-2.5 items-center text-[17px] font-semibold">
          <Wrench className="w-4 h-4 text-muted-foreground" />
          {CATEGORY_PLAIN.hardening.heading}
          <span className="font-medium text-muted-foreground">{tips.length}</span>
        </span>
        <span className="text-[14px] text-muted-foreground">Low risk, quick to fix.</span>
      </summary>
      <ul className="border-t border-border">
        {tips.map((tip) => (
          <IssueRow issue={tip} key={tip.key} />
        ))}
      </ul>
    </details>
  );
}

/** Issues under a heading per category, in the order the summary defines. */
export function IssuesList({ issues }: { issues: Issue[] }) {
  if (!issues.length) return null;

  const inCategory = (category: Issue["category"]) => issues.filter((issue) => issue.category === category);
  const tips = inCategory("hardening");

  return (
    <div className="grid gap-8">
      {CATEGORY_ORDER.map((category) => {
        const members = category === "hardening" ? [] : inCategory(category);
        if (!members.length) return null;
        return (
          <section key={category}>
            <h3 className="flex gap-2.5 items-baseline text-[21px] font-semibold tracking-[-0.015em]">
              {CATEGORY_PLAIN[category].heading}
              <span className="text-[17px] font-medium text-muted-foreground">{members.length}</span>
            </h3>
            <ul className="overflow-hidden mt-4 bg-card border border-border rounded-3xl">
              {members.map((issue) => (
                <IssueRow issue={issue} key={issue.key} />
              ))}
            </ul>
          </section>
        );
      })}
      {tips.length > 0 && <HardeningTips tips={tips} />}
    </div>
  );
}
