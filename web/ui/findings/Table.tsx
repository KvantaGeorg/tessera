import Link from "next/link";
import type { ReactNode } from "react";

import { sourceLabel } from "@/core/format";
import { ScanStatus } from "@/ui/checks/Status";
import { FixedBadge, PriorityPill, ProvenBadge, type Priority } from "@/ui/findings/Evidence";
import { EmptyState } from "@/ui/kit";

export type FindingRow = {
  id: number;
  tool: string;
  rule_id: string;
  title: string;
  severity: string;
  confidence: string;
  status: string;
  file_path: string | null;
  line_start: number | null;
  cwe: string | null;
  owasp_category: string | null;
  cvss_score?: number | null;
  cvss_vector?: string | null;
  priority?: Priority;
  proven?: boolean;
  fix_verified?: boolean;
  has_attack_path?: boolean;
};

/* ---- severity colours --------------------------------------------------- */

type Level = "critical" | "high" | "medium" | "low" | "info";

/** The brand palette doubles as the scale: ink, pink, blue, lime, then grey. */
const LEVEL_FILL: Record<Level, string> = {
  critical: "text-white bg-[var(--tg-ink)]",
  high: "text-white bg-[var(--tg-pink)]",
  medium: "text-white bg-[var(--tg-blue)]",
  low: "text-[var(--tg-ink)] bg-[var(--tg-lime)]",
  info: "text-muted-foreground bg-foreground/[0.07]",
};

const isLevel = (name: string): name is Level => Object.hasOwn(LEVEL_FILL, name);

export function SeverityBadge({ severity }: { severity: string }) {
  const fill = LEVEL_FILL[isLevel(severity) ? severity : "info"];
  return (
    <span className={`inline-flex items-center px-3 py-1 rounded-full text-[13px] font-semibold capitalize ${fill}`}>
      {severity}
    </span>
  );
}

/** CVSS bands: 9 and up critical, 7 and up high, 4 and up medium, the rest low. */
function levelForScore(score: number): Level {
  const bands: [number, Level][] = [
    [9, "critical"],
    [7, "high"],
    [4, "medium"],
  ];
  return bands.find(([floor]) => score >= floor)?.[1] ?? "low";
}

type CvssBadgeProps = { score: number | null | undefined; vector?: string | null };

export function CvssBadge({ score, vector }: CvssBadgeProps) {
  if (score === null || score === undefined) {
    return <span className="font-mono-data text-[12px] text-muted-foreground">-</span>;
  }
  const shown = score.toFixed(1);
  const spoken = vector ? `CVSS ${shown}, ${vector}` : `CVSS ${shown}`;
  return (
    <span
      aria-label={spoken}
      title={vector ?? undefined}
      className={`inline-flex gap-1 items-center px-2.5 py-1 rounded-full font-mono-data text-[12px] font-semibold ${LEVEL_FILL[levelForScore(score)]}`}
    >
      <span className="text-[11px] opacity-70">CVSS</span>
      {shown}
    </span>
  );
}

/* ---- findings table ------------------------------------------------------ */

const CELL = "px-4 py-4";

/** Columns from left to right: heading, extra cell classes, cell content. */
const COLUMNS: { heading: string; cell?: string; render: (row: FindingRow) => ReactNode }[] = [
  {
    heading: "Priority",
    render: (row) => (row.priority ? <PriorityPill priority={row.priority} /> : null),
  },
  {
    heading: "Severity",
    render: (row) => <SeverityBadge severity={row.severity} />,
  },
  {
    heading: "CVSS",
    render: (row) => <CvssBadge score={row.cvss_score} vector={row.cvss_vector} />,
  },
  {
    heading: "Finding",
    cell: "max-w-md",
    render: (row) => (
      <>
        <div className="flex flex-wrap gap-2 items-center">
          <Link
            className="font-semibold text-foreground hover:underline underline-offset-4"
            href={`/issues/${row.id}`}
          >
            {row.title}
          </Link>
          {row.proven && <ProvenBadge />}
          {row.fix_verified && <FixedBadge />}
        </div>
        <p className="mt-1 font-mono-data text-[12px] text-muted-foreground">
          {row.cwe ? `${row.rule_id} / ${row.cwe}` : row.rule_id}
        </p>
      </>
    ),
  },
  {
    heading: "Location",
    cell: "font-mono-data text-[12px] text-muted-foreground",
    render: (row) => (row.file_path ?? "runtime") + (row.line_start ? `:${row.line_start}` : ""),
  },
  {
    heading: "Check",
    render: (row) => (
      <span className="px-2.5 py-1 bg-secondary rounded-full text-[12px] font-medium">
        {sourceLabel(row.tool)}
      </span>
    ),
  },
  {
    heading: "Status",
    cell: "text-[13px] text-muted-foreground capitalize",
    render: (row) => row.status.replaceAll("_", " "),
  },
];

type FindingsTableProps = { findings: FindingRow[]; emptyMessage?: string };

export function FindingsTable({ findings, emptyMessage }: FindingsTableProps) {
  if (!findings.length) {
    return <EmptyState label="No findings">{emptyMessage ?? "No findings on this scan."}</EmptyState>;
  }

  return (
    <div className="overflow-x-auto border border-border rounded-2xl">
      <table className="min-w-full text-sm text-left">
        <thead className="bg-subtle border-b border-border">
          <tr>
            {COLUMNS.map(({ heading }) => (
              <th className="micro-label px-4 py-3 font-semibold" key={heading}>
                {heading}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-border">
          {findings.map((row) => (
            <tr className="align-top hover:bg-subtle transition-colors duration-150" key={row.id}>
              {COLUMNS.map(({ heading, cell, render }) => (
                <td className={cell ? `${cell} ${CELL}` : CELL} key={heading}>
                  {render(row)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** One scanner and how its part of the check went. */
export function JobStatusRow({ tool, status }: { tool: string; status: string }) {
  return (
    <div className="flex gap-3 justify-between items-center px-4 py-3 bg-background border border-border rounded-xl">
      <span className="text-sm font-medium">{tool}</span>
      <ScanStatus status={status} />
    </div>
  );
}
