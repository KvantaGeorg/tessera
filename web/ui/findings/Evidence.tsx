import { ArrowDown, CheckCircle2, CircleDot, FileCode2, LogIn, ShieldAlert, type LucideIcon } from "lucide-react";
import type { ReactNode } from "react";

import type { RemediationGuide } from "@/ui/findings/FixSteps";
import { Card, MicroLabel } from "@/ui/kit";

/**
 * What backs a finding up: how urgent it is, the recorded exploit, the route
 * from input to weak spot, the code itself, and whether a fix was confirmed.
 */

/* ---- data shapes (as the engine sends them) --------------------------- */

export type Priority = {
  score: number;
  level: "urgent" | "high" | "medium" | "low";
  reasons: string[];
};

export type SnippetLine = { number: number; text: string; highlight: boolean };

export type CodeSnippetData = {
  file: string;
  start: number;
  highlight_start: number;
  highlight_end: number;
  lines: SnippetLine[];
};

export type PathStep = {
  kind: "entry" | "source" | "flow" | "sink";
  label: string;
  file: string;
  line: number;
  code: string;
};

export type ProofStep = { label: string; request: string; status: number; response: string };

export type ProofData = {
  technique: string;
  conclusion: string;
  endpoint?: string;
  parameter?: string;
  steps: ProofStep[];
};

export type Verification = {
  status: string;
  scan_run_id: number;
  commit_sha: string;
  verified_at: string;
  replayed: string;
};

export type Reachability = { package: string; imported: boolean; files: string[] };

export type Insight = {
  code_snippet: CodeSnippetData | null;
  remediation: RemediationGuide | null;
  attack_path: PathStep[] | null;
  proof: ProofData | null;
  reachability: Reachability | null;
  verification: Verification | null;
};

/* ---- small badges ----------------------------------------------------- */

const BADGE = "inline-flex items-center rounded-full text-[11px] font-semibold";

const LEVEL_COLORS: Record<Priority["level"], string> = {
  urgent: "bg-danger-text text-white",
  high: "bg-danger-soft text-danger-text",
  medium: "bg-warning-soft text-warning-text",
  low: "bg-secondary text-muted-foreground",
};

/** Priority score followed by its level, coloured by the level. */
export function PriorityPill({ priority }: { priority: Priority }) {
  const { level, score } = priority;
  return (
    <span className={`${BADGE} gap-1.5 px-2.5 py-1 tabular ${LEVEL_COLORS[level]}`}>
      {score}
      <span className="font-medium capitalize opacity-80">{level}</span>
    </span>
  );
}

export const ProvenBadge = () => (
  <span className={`${BADGE} gap-1 px-2 py-0.5 bg-foreground text-background`}>Proven</span>
);

export const FixedBadge = () => (
  <span className={`${BADGE} gap-1 px-2 py-0.5 bg-success-soft text-success-text`}>
    <CheckCircle2 className="w-3 h-3" /> Fix verified
  </span>
);

/* ---- priority and verification ---------------------------------------- */

export function PriorityCard({ priority }: { priority: Priority }) {
  const reasons = priority.reasons.map((text) => (
    <li className="flex gap-2 items-start text-[14px]" key={text}>
      <CircleDot className="shrink-0 w-3.5 h-3.5 mt-0.5 text-muted-foreground" />
      {text}
    </li>
  ));
  return (
    <Card className="p-6">
      <div className="flex justify-between items-center">
        <MicroLabel>Priority</MicroLabel>
        <PriorityPill priority={priority} />
      </div>
      <ul className="grid gap-2 mt-4">{reasons}</ul>
    </Card>
  );
}

/** Green banner: a later scan replayed the attack and it failed. */
export function VerificationBanner({ verification }: { verification: Verification }) {
  const { replayed, scan_run_id: scanNumber } = verification;
  return (
    <div className="flex gap-3 items-start p-5 bg-success-soft border border-success-border/60 rounded-2xl">
      <CheckCircle2 className="shrink-0 w-5 h-5 mt-0.5 text-success-text" />
      <div>
        <p className="text-[15px] font-semibold text-success-text">Fix verified</p>
        <p className="mt-1 text-[14px] text-foreground">
          Tessera replayed the {replayed} in scan #{scanNumber} and the attack no longer works.
        </p>
      </div>
    </div>
  );
}

/* ---- proof of exploit -------------------------------------------------- */

const EXCHANGE_TEXT = "overflow-x-auto px-4 font-mono-data text-[12px] leading-5 break-all whitespace-pre-wrap";

/** Green for 2xx, grey when nothing came back, amber for everything else. */
function statusColor(status: number): string {
  if (status === 0) return "text-muted-foreground";
  const succeeded = status >= 200 && status < 300;
  return succeeded ? "text-success-text" : "text-warning-text";
}

function ProofExchange({ step, position }: { step: ProofStep; position: number }) {
  return (
    <div className="border border-border rounded-xl">
      <div className="flex gap-3 justify-between items-center px-4 py-2.5 bg-subtle border-b border-border">
        <span className="text-[13px] font-semibold">{position}. {step.label}</span>
        <span className={`font-mono-data text-[12px] font-semibold ${statusColor(step.status)}`}>
          {step.status || "no response"}
        </span>
      </div>
      <pre className={`${EXCHANGE_TEXT} pt-3 text-foreground`}>
        {step.request}
      </pre>
      <pre className={`${EXCHANGE_TEXT} pt-2 pb-3 text-muted-foreground`}>
        → {step.response || "(empty body)"}
      </pre>
    </div>
  );
}

/** The requests that were sent and what the app answered, in order. */
export function ProofPanel({ proof }: { proof: ProofData }) {
  return (
    <Card className="overflow-hidden">
      <div className="flex gap-3 items-center px-6 py-4 bg-foreground text-background border-b border-border">
        <ShieldAlert className="w-5 h-5 text-primary" />
        <div>
          <p className="text-[15px] font-semibold">Proof of exploit · {proof.technique}</p>
          <p className="text-[13px] text-background/70">{proof.conclusion}</p>
        </div>
      </div>
      <div className="grid gap-3 p-6">
        {proof.steps.map((step, i) => (
          <ProofExchange key={i} step={step} position={i + 1} />
        ))}
      </div>
    </Card>
  );
}

/* ---- attack path ------------------------------------------------------- */

const STEP_LOOK: Record<PathStep["kind"], { icon: LucideIcon; bubble: string }> = {
  entry: { icon: LogIn, bubble: "bg-secondary text-foreground" },
  source: { icon: CircleDot, bubble: "bg-warning-soft text-warning-text" },
  flow: { icon: ArrowDown, bubble: "bg-secondary text-muted-foreground" },
  sink: { icon: ShieldAlert, bubble: "bg-danger-soft text-danger-text" },
};

function PathStop({ step, last }: { step: PathStep; last: boolean }) {
  // An unknown kind still gets a dot, just without a colour of its own.
  const look = STEP_LOOK[step.kind] as (typeof STEP_LOOK)[PathStep["kind"]] | undefined;
  const Icon = look?.icon ?? CircleDot;
  return (
    <li className="relative flex gap-4 pb-5 last:pb-0">
      {!last && <span aria-hidden="true" className="absolute top-8 bottom-0 left-[15px] w-px bg-border" />}
      <span className={`relative flex shrink-0 justify-center items-center w-8 h-8 rounded-full ${look?.bubble}`}>
        <Icon className="w-4 h-4" />
      </span>
      <div className="flex-1 min-w-0">
        <p className="text-[14px] font-semibold">{step.label}</p>
        <p className="mt-0.5 font-mono-data text-[12px] text-muted-foreground">
          {step.file}:{step.line}
        </p>
        <pre className="overflow-x-auto mt-2 px-3 py-2 bg-subtle rounded-lg font-mono-data text-[12px] leading-5 whitespace-pre">
          {step.code}
        </pre>
      </div>
    </li>
  );
}

/** Vertical timeline from where input enters to where it does damage. */
export function AttackPathPanel({ steps }: { steps: PathStep[] }) {
  const lastIndex = steps.length - 1;
  return (
    <Card className="p-6">
      <MicroLabel>Attack path</MicroLabel>
      <ol className="grid gap-0 mt-4">
        {steps.map((step, i) => (
          <PathStop key={`${step.line}-${i}`} step={step} last={i >= lastIndex} />
        ))}
      </ol>
    </Card>
  );
}

/* ---- code -------------------------------------------------------------- */

function SnippetRow({ line }: { line: SnippetLine }) {
  const marked = line.highlight;
  return (
    <tr className={marked ? "bg-danger-soft" : undefined}>
      <td className="w-12 pr-3 border-r border-border text-right text-muted-foreground align-top select-none">
        {line.number}
      </td>
      <td className={`pr-5 pl-4 whitespace-pre ${marked ? "font-semibold text-danger-text" : ""}`}>
        {line.text || " "}
      </td>
    </tr>
  );
}

/** A few lines of the file with the weak ones marked in red. */
export function CodeSnippet({ snippet }: { snippet: CodeSnippetData }) {
  const { highlight_start: from, highlight_end: to } = snippet;
  const range = from === to ? `${from}` : `${from}-${to}`;
  return (
    <Card className="overflow-hidden">
      <div className="flex gap-2 items-center px-5 py-3 bg-subtle border-b border-border">
        <FileCode2 className="w-4 h-4 text-muted-foreground" />
        <span className="font-mono-data text-[12px] font-medium">
          {snippet.file}:{range}
        </span>
      </div>
      <div className="overflow-x-auto py-2">
        <table className="w-full border-collapse font-mono-data text-[12.5px] leading-6">
          <tbody>
            {snippet.lines.map((line) => (
              <SnippetRow key={line.number} line={line} />
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

/* ---- dependency reachability ------------------------------------------ */

/** Says whether a vulnerable package is actually imported by the project. */
export function ReachabilityNote({ reach }: { reach: Reachability }) {
  const name = <span className="font-semibold">{reach.package}</span>;
  let colors: string;
  let message: ReactNode;
  if (reach.imported) {
    colors = "bg-warning-soft text-warning-text border-warning-text/20";
    message = (
      <>
        {name} is imported in{" "}
        <span className="font-mono-data text-[12px]">{reach.files.join(", ")}</span>, so the vulnerable code can run.
      </>
    );
  } else {
    colors = "bg-subtle text-muted-foreground border-border";
    message = (
      <>
        {name} is not imported anywhere in the code. Lower priority, but
        still upgrade it.
      </>
    );
  }
  return <div className={`p-4 border rounded-xl text-[14px] ${colors}`}>{message}</div>;
}
