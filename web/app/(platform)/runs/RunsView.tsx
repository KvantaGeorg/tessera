"use client";

import { ArrowUpRight } from "lucide-react";
import { useRouter } from "next/navigation";
import type { KeyboardEvent, MouseEvent, ReactNode } from "react";

import { api } from "@/core/api";
import { formatDate, shortSha } from "@/core/format";
import { usePolled } from "@/ui/hooks";
import { EmptyState, LoadingLine, Notice, PageHeader } from "@/ui/kit";

type AgentRun = {
  id: number;
  run_id: string | null;
  session_id: string | null;
  status: string;
  kind: string;
  security_plugin?: { name: string; toolset: string } | null;
  subagent_count: number;
  model: string | null;
  error: string | null;
  output_preview: string;
  duration_seconds: number | null;
  created_at: string | null;
  started_at: string | null;
  finished_at: string | null;
  scan: { id: number; commit_sha: string; status: string; scan_profile: string };
  repository: { id: number; full_name: string };
};

const fetchRuns = () => api.get<AgentRun[]>("agent-runs?limit=50");

/** Column headings with the fixed width of each column. */
const COLUMNS = [
  ["Run", "w-[260px]"],
  ["Repository", "w-[200px]"],
  ["Scan", "w-[140px]"],
  ["Status", "w-[110px]"],
  ["Agent", "w-[120px]"],
  ["Duration", "w-[90px]"],
  ["Started", "w-[160px]"],
] as const;

const STATUS_COLORS: Record<string, string> = {
  completed: "bg-success/10 text-success-text",
  failed: "bg-danger/10 text-danger-text",
  timeout: "bg-danger/10 text-danger-text",
  running: "bg-accent/10 text-foreground",
};

const GATEWAY_DOWN = /ConnectError|Connection refused|All connection attempts failed/i;

/** Connection failures get an explanation; other errors are shown as reported. */
function explain(error: string): string {
  return GATEWAY_DOWN.test(error)
    ? "The agent gateway was offline when this run started. Re-run analysis now that it is back."
    : error;
}

/** Elements that handle their own clicks; the row leaves those alone. */
const OWN_CLICK = "a, button, summary, details, input, select, textarea";

function Cell({ clip, className = "", children }: { clip?: boolean; className?: string; children: ReactNode }) {
  return <td className={`${clip ? "overflow-hidden " : ""}px-4 py-4 ${className}`.trimEnd()}>{children}</td>;
}

/** Under the run id: the error if there was one, otherwise a foldable output preview. */
function RunOutcome({ run }: { run: AgentRun }) {
  if (run.error) {
    return (
      <div title={run.error} className="mt-2 text-[12px] leading-5 text-danger-text">
        {explain(run.error)}
      </div>
    );
  }
  if (!run.output_preview) return null;
  return (
    <details className="mt-2">
      <summary className="list-none text-[12px] text-muted-foreground cursor-pointer hover:text-foreground">
        Output preview
      </summary>
      <pre className="overflow-auto max-w-full max-h-40 mt-2 p-2 bg-subtle rounded-lg text-[11px] leading-5 text-muted-foreground break-words whitespace-pre-wrap">
        {run.output_preview}
      </pre>
    </details>
  );
}

function RunRow({ run, onOpen }: { run: AgentRun; onOpen: () => void }) {
  const { scan, repository } = run;
  const session = `${run.kind} / ${run.session_id ?? "no session"}`;

  const clicked = (event: MouseEvent<HTMLTableRowElement>) => {
    const inner = (event.target as HTMLElement).closest(OWN_CLICK);
    if (!inner) onOpen();
  };

  const keyPressed = (event: KeyboardEvent<HTMLTableRowElement>) => {
    const onRowItself = event.target === event.currentTarget;
    if (onRowItself && [" ", "Enter"].includes(event.key)) {
      event.preventDefault();
      onOpen();
    }
  };

  return (
    <tr
      tabIndex={0}
      role="link"
      aria-label={`Open scan #${scan.id} for ${repository.full_name}`}
      title="Open scan details"
      onClick={clicked}
      onKeyDown={keyPressed}
      className="align-top cursor-pointer transition-colors duration-150 hover:bg-subtle focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset focus-visible:outline-none"
    >
      <Cell clip>
        <div
          title={run.run_id ?? "The run failed before it received an id"}
          className="truncate font-mono-data text-[12px] font-semibold"
        >
          {run.run_id ?? "not started"}
        </div>
        <div title={session} className="mt-1 truncate text-[12px] text-muted-foreground">
          {session}
        </div>
        {run.security_plugin && (
          <div className="mt-0.5 truncate text-[11px] text-muted-foreground">
            Plugin: {run.security_plugin.name}
          </div>
        )}
        {run.subagent_count > 0 && (
          <div className="mt-1 text-[12px] font-medium text-foreground">
            {run.subagent_count} {run.subagent_count === 1 ? "subagent" : "subagents"}
          </div>
        )}
        <RunOutcome run={run} />
      </Cell>

      <Cell clip className="font-medium">
        <div title={repository.full_name} className="truncate">
          {repository.full_name}
        </div>
      </Cell>

      <Cell clip className="text-[13px]">
        <a
          aria-label={`Open scan #${scan.id}`}
          href={`/checks/${scan.id}`}
          className="inline-flex gap-1 items-center font-mono-data font-semibold hover:underline underline-offset-4"
        >
          #{scan.id}
          <ArrowUpRight aria-hidden="true" className="w-3.5 h-3.5 text-muted-foreground" />
        </a>
        <div title={`${scan.commit_sha} / ${scan.scan_profile}`} className="mt-1 truncate text-muted-foreground">
          <span className="font-mono-data text-foreground">{shortSha(scan.commit_sha)}</span> / {scan.scan_profile}
        </div>
      </Cell>

      <Cell>
        <span
          className={`px-2.5 py-1 rounded-full text-[12px] font-medium ${
            STATUS_COLORS[run.status] ?? "bg-secondary text-muted-foreground"
          }`}
        >
          {run.status}
        </span>
      </Cell>

      <Cell clip className="text-[13px]">
        <div
          title={run.model ? `Agent profile: ${run.model}` : "The run did not report a profile"}
          className="truncate"
        >
          {run.model ?? "not reported"}
        </div>
      </Cell>

      <Cell className="font-mono-data text-[13px]">
        {run.duration_seconds == null ? "–" : `${run.duration_seconds}s`}
      </Cell>

      <Cell className="text-[13px] text-muted-foreground whitespace-nowrap">{formatDate(run.created_at)}</Cell>
    </tr>
  );
}

function RunsTable({ runs }: { runs: AgentRun[] }) {
  const router = useRouter();
  return (
    <div className="overflow-x-auto mt-8 border border-border rounded-2xl">
      <table className="w-full min-w-[1040px] text-sm text-left table-fixed">
        <colgroup>
          {COLUMNS.map(([name, width]) => (
            <col className={width} key={name} />
          ))}
        </colgroup>
        <thead className="bg-subtle border-b border-border">
          <tr>
            {COLUMNS.map(([name]) => (
              <th className="micro-label px-4 py-3 font-semibold" key={name}>
                {name}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-border">
          {runs.map((run) => (
            <RunRow run={run} key={run.id} onOpen={() => router.push(`/checks/${run.scan.id}`)} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Log of the AI agent's runs, refreshed every few seconds. */
export default function RunsView() {
  const { data, error, loading } = usePolled(fetchRuns, "Could not load agent runs");
  const runs = data ?? [];

  let body: ReactNode = null;
  if (runs.length > 0) {
    body = <RunsTable runs={runs} />;
  } else if (!loading) {
    body = (
      <div className="mt-8">
        <EmptyState label="No agent runs">
          An analysis run will appear here after a scan finds something to analyze.
        </EmptyState>
      </div>
    );
  }

  return (
    <div>
      <PageHeader
        description="What the AI agent did while choosing checks and reviewing findings."
        title="AI agent"
      />

      {error && (
        <div className="mt-5">
          <Notice>{error}</Notice>
        </div>
      )}
      {loading && (
        <div className="mt-8">
          <LoadingLine>Loading agent runs...</LoadingLine>
        </div>
      )}

      {body}
    </div>
  );
}
