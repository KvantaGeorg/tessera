"use client";

import { ArrowLeft } from "lucide-react";
import { useEffect, useState } from "react";

import { api } from "@/core/api";
import { formatDate, shortSha } from "@/core/format";
import { FAMILY_TEXT, FIX_SENTENCE, PROOF_SENTENCE, familyFromCwe, type Family } from "@/core/wording";
import {
  AttackPathPanel,
  CodeSnippet,
  FixedBadge,
  PriorityCard,
  ProofPanel,
  ProvenBadge,
  ReachabilityNote,
  VerificationBanner,
  type Insight,
  type Priority,
} from "@/ui/findings/Evidence";
import { RemediationWalkthrough, type RemediationGuide } from "@/ui/findings/FixSteps";
import { SeverityBadge } from "@/ui/findings/Table";
import { messageOf } from "@/ui/hooks";
import { Card, LoadingLine, MicroLabel, Notice } from "@/ui/kit";
import { FadeUp } from "@/ui/motion";

type Finding = {
  id: number;
  repository: { id: number; full_name: string };
  tool: string;
  rule_id: string;
  title: string;
  description: string | null;
  severity: string;
  confidence: string;
  cvss_score: number | null;
  cvss_vector: string | null;
  status: string;
  owasp_category: string | null;
  cwe: string | null;
  file_path: string | null;
  line_start: number | null;
  line_end: number | null;
  evidence: string | null;
  remediation: string | null;
  fix_prompt?: string | null;
  references: unknown;
  fingerprint: string;
  first_seen_commit: string;
  last_seen_commit: string;
  occurrences: {
    scan_run_id: number;
    commit_sha: string;
    seen_at: string | null;
    scan_status: string | null;
  }[];
  priority: Priority;
  insight: Insight | null;
  related?: { id: number; tool: string; title: string; location: string; severity: string }[];
  created_at: string | null;
  updated_at: string | null;
};

/** The states a person can put a finding in, in the order they are offered. */
const TRIAGE_STATES = ["open", "false_positive", "accepted_risk", "resolved"];

const TWO_COLUMNS = "grid gap-3 lg:grid-cols-[1.4fr_1fr]";
const STACK = "grid gap-3 content-start";

/**
 * A generic fix guide, assembled from what the scanner reported, for findings
 * the engine sent without a written one.
 */
function genericGuide(finding: Finding, family: Family | null): RemediationGuide {
  const snippet = finding.insight?.code_snippet;
  const numbered = (snippet?.lines ?? []).map(
    ({ number, text }) => `${String(number).padStart(4, " ")}  ${text}`,
  );
  return {
    what_is_wrong: finding.description ?? finding.title,
    why_it_matters: family ? FAMILY_TEXT[family].impact : null,
    steps: [
      finding.remediation ?? "Apply the scanner guidance to the affected code path.",
      "Add a regression test that reproduces the evidence above.",
      "Re-run the scan and confirm the proof no longer succeeds.",
    ],
    vulnerable_code: snippet
      ? {
          file: snippet.file,
          line_start: snippet.start,
          line_end: snippet.start + snippet.lines.length - 1,
          snippet: numbered.join("\n"),
        }
      : null,
    fixed_code: null,
    diff: null,
    verification:
      "Repeat the original request or run a new scan. Tessera should no longer mark this finding as proven.",
  };
}

/* ---- header ------------------------------------------------------------------ */

type StatusSwitchProps = { current: string; locked: boolean; onPick: (status: string) => void };

function StatusSwitch({ current, locked, onPick }: StatusSwitchProps) {
  return (
    <div className="flex flex-col gap-2">
      <span className="micro-label">Status</span>
      <div
        aria-label="Finding status"
        role="radiogroup"
        className="inline-flex flex-wrap items-center p-0.5 bg-background border border-border rounded-full"
      >
        {TRIAGE_STATES.map((state) => {
          const chosen = state === current;
          const colors = chosen ? "bg-foreground text-background" : "text-foreground hover:bg-foreground/[0.06]";
          return (
            <button
              key={state}
              type="button"
              role="radio"
              aria-checked={chosen}
              disabled={locked || chosen}
              onClick={() => onPick(state)}
              className={`px-3.5 py-1.5 rounded-full text-[13px] font-medium capitalize whitespace-nowrap transition-colors duration-150 disabled:cursor-default ${colors}`}
            >
              {state.replaceAll("_", " ")}
            </button>
          );
        })}
      </div>
    </div>
  );
}

/** Green card that retells a proven finding without jargon. */
function PlainWords({ family }: { family: Family }) {
  const { headline, impact } = FAMILY_TEXT[family];
  const line = "text-[14px] leading-6 text-muted-foreground";
  const lead = "font-semibold text-foreground";
  return (
    <Card className="p-6 mt-6 bg-success-soft border-success-border/50">
      <p className="text-[13px] font-semibold text-success-text">In plain words</p>
      <h2 className="mt-2 text-[22px] font-semibold tracking-[-0.02em]">{headline}.</h2>
      <p className="mt-2 text-[15px] leading-7 text-foreground">{impact}</p>
      <p className={`mt-3 ${line}`}>
        <span className={lead}>What we tested: </span>
        {PROOF_SENTENCE[family]}
      </p>
      <p className={`mt-1 ${line}`}>
        <span className={lead}>What to do: </span>
        {FIX_SENTENCE[family]}
      </p>
    </Card>
  );
}

/* ---- facts -------------------------------------------------------------------- */

function FactTiles({ finding }: { finding: Finding }) {
  const tiles: { name: string; value: string; hint?: string }[] = [
    { name: "Severity", value: finding.severity },
    {
      name: "CVSS",
      value: finding.cvss_score == null ? "not scored" : finding.cvss_score.toFixed(1),
      hint: finding.cvss_vector ?? undefined,
    },
    { name: "Confidence", value: finding.confidence },
    { name: "CWE", value: finding.cwe ?? "not mapped" },
    { name: "OWASP", value: finding.owasp_category ?? "not mapped" },
  ];
  return (
    <section className="grid gap-3 mt-8 sm:grid-cols-2 lg:grid-cols-5">
      {tiles.map(({ name, value, hint }, position) => (
        <FadeUp delay={position * 0.05} key={name}>
          <Card className="p-5 h-full">
            <MicroLabel>{name}</MicroLabel>
            <p title={hint} className="mt-2 truncate text-[17px] font-semibold tracking-[-0.02em] capitalize">
              {value}
            </p>
          </Card>
        </FadeUp>
      ))}
    </section>
  );
}

function WhatWasSeen({ finding }: { finding: Finding }) {
  return (
    <Card className="p-6">
      <MicroLabel>Description</MicroLabel>
      <p className="mt-3 text-[15px] leading-7">{finding.description ?? "No description supplied."}</p>

      <MicroLabel className="mt-8">Evidence</MicroLabel>
      <pre className="overflow-auto max-h-80 mt-3 p-4 bg-subtle border border-border rounded-xl font-mono-data text-[12px] leading-6 whitespace-pre-wrap">
        {finding.evidence ?? "No evidence recorded."}
      </pre>
    </Card>
  );
}

function WhereAndWhen({ finding }: { finding: Finding }) {
  const place = finding.file_path
    ? finding.file_path + (finding.line_start ? `:${finding.line_start}` : "")
    : "runtime";
  // [name, value, shown in the monospace face]
  const rows: [string, string, boolean][] = [
    ["File", place, true],
    ["Fingerprint", shortSha(finding.fingerprint), true],
    ["First seen", shortSha(finding.first_seen_commit), true],
    ["Last seen", shortSha(finding.last_seen_commit), true],
    ["Updated", formatDate(finding.updated_at), false],
  ];
  const references = Array.isArray(finding.references) ? (finding.references as unknown[]) : [];

  return (
    <Card className="p-6">
      <MicroLabel>Location</MicroLabel>
      <dl className="grid mt-4 text-sm divide-y divide-border">
        {rows.map(([name, value, mono]) => (
          <div className="flex gap-4 justify-between py-2.5 first:pt-0 last:pb-0" key={name}>
            <dt className="text-muted-foreground">{name}</dt>
            <dd className={`max-w-[60%] truncate text-right font-medium ${mono ? "font-mono-data text-[13px]" : ""}`}>
              {value}
            </dd>
          </div>
        ))}
      </dl>

      <MicroLabel className="mt-8">Occurrences</MicroLabel>
      <div className="grid gap-2 mt-3">
        {finding.occurrences.map((seen) => (
          <a
            key={`${seen.scan_run_id}-${seen.commit_sha}`}
            href={`/checks/${seen.scan_run_id}`}
            className="px-4 py-3 border border-border rounded-xl text-[13px] text-muted-foreground transition-colors duration-150 hover:bg-subtle hover:border-foreground/20"
          >
            <span className="font-semibold text-foreground">Scan #{seen.scan_run_id}</span> /{" "}
            <span className="font-mono-data">{shortSha(seen.commit_sha)}</span> / {seen.scan_status ?? "unknown"}
          </a>
        ))}
      </div>

      {references.length > 0 && (
        <>
          <MicroLabel className="mt-8">References</MicroLabel>
          <ul className="grid gap-2 mt-3 text-[13px] leading-5 text-muted-foreground">
            {references.map((entry, position) => (
              <li className="break-all" key={position}>
                {typeof entry === "string" ? entry : JSON.stringify(entry)}
              </li>
            ))}
          </ul>
        </>
      )}
    </Card>
  );
}

/** Other scanners' reports of the same weakness. */
function AlsoReportedBy({ related }: { related: NonNullable<Finding["related"]> }) {
  return (
    <Card className="p-6">
      <MicroLabel>Same issue, also reported by</MicroLabel>
      <div className="grid gap-2 mt-3">
        {related.map((other) => (
          <a
            key={other.id}
            href={`/issues/${other.id}`}
            className="grid gap-1 px-3.5 py-2.5 border border-border rounded-xl text-[13px] transition-colors duration-150 hover:bg-subtle"
          >
            <span className="flex gap-2 items-center">
              <span className="px-2 py-0.5 bg-secondary rounded-full text-[11.5px] font-medium">{other.tool}</span>
              <span className="font-mono-data text-[12px] text-muted-foreground">{other.location}</span>
            </span>
            <span className="font-medium">{other.title}</span>
          </a>
        ))}
      </div>
    </Card>
  );
}

/** Everything below the header, shown once the finding has arrived. */
function FindingBody({ finding, family }: { finding: Finding; family: Family | null }) {
  const insight = finding.insight;
  const verification = insight?.verification;

  return (
    <>
      <FactTiles finding={finding} />

      <section className="mt-6">
        <RemediationWalkthrough
          guide={insight?.remediation ?? genericGuide(finding, family)}
          prompt={finding.fix_prompt}
          summary={finding.remediation}
        />
      </section>

      {verification?.status === "fixed_verified" && (
        <div className="mt-6">
          <VerificationBanner verification={verification} />
        </div>
      )}

      <section className={`mt-3 ${TWO_COLUMNS}`}>
        <WhatWasSeen finding={finding} />
        <WhereAndWhen finding={finding} />
      </section>

      <section className={`mt-6 ${TWO_COLUMNS}`}>
        <div className={STACK}>
          {insight?.proof && <ProofPanel proof={insight.proof} />}
          {insight?.attack_path?.length ? <AttackPathPanel steps={insight.attack_path} /> : null}
          {insight?.code_snippet && <CodeSnippet snippet={insight.code_snippet} />}
        </div>
        <div className={STACK}>
          {finding.priority && <PriorityCard priority={finding.priority} />}
          {insight?.reachability && <ReachabilityNote reach={insight.reachability} />}
          {finding.related?.length ? <AlsoReportedBy related={finding.related} /> : null}
        </div>
      </section>
    </>
  );
}

/* ---- the view ------------------------------------------------------------------- */

export default function IssueView({ findingId }: { findingId: number }) {
  const [finding, setFinding] = useState<Finding | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    api
      .get<Finding>(`findings/${findingId}`)
      .then(setFinding)
      .catch((problem: Error) => setError(problem.message));
  }, [findingId]);

  const changeStatus = async (status: string) => {
    setSaving(true);
    setError(null);
    try {
      const updated = await api.post<Finding>(`findings/${findingId}/status`, { status });
      setFinding(updated);
    } catch (problem) {
      setError(messageOf(problem, "Could not update status"));
    } finally {
      setSaving(false);
    }
  };

  const family = finding ? familyFromCwe(finding.cwe) : null;
  const proven = Boolean(finding?.insight?.proof);
  const fixConfirmed = finding?.insight?.verification?.status === "fixed_verified";
  const latestScan = finding?.occurrences[0]?.scan_run_id;

  return (
    <div>
      {latestScan ? (
        <a
          href={`/checks/${latestScan}`}
          className="inline-flex gap-1 items-center text-[13px] font-medium text-muted-foreground transition-colors duration-150 hover:text-foreground"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          Back to scan #{latestScan}
        </a>
      ) : null}

      <div className="flex flex-col gap-5 mt-4 lg:flex-row lg:justify-between lg:items-end">
        <div className="min-w-0">
          {finding && (
            <div className="flex flex-wrap gap-2 items-center">
              <SeverityBadge severity={finding.severity} />
              {proven && <ProvenBadge />}
              {fixConfirmed && <FixedBadge />}
            </div>
          )}
          <h1 className="max-w-3xl mt-3 text-[32px] leading-tight font-semibold tracking-[-0.035em]">
            {finding?.title ?? "Finding"}
          </h1>
          {finding && (
            <p className="mt-2 text-[15px] text-muted-foreground">
              {finding.repository.full_name} / {finding.tool} /{" "}
              <span className="font-mono-data text-[13px]">{finding.rule_id}</span>
            </p>
          )}
        </div>
        {finding && <StatusSwitch current={finding.status} locked={saving} onPick={(status) => void changeStatus(status)} />}
      </div>

      {error && (
        <div className="mt-5">
          <Notice>{error}</Notice>
        </div>
      )}

      {family && proven && <PlainWords family={family} />}

      {finding ? (
        <FindingBody finding={finding} family={family} />
      ) : (
        <div className="mt-8">
          <LoadingLine>Loading finding...</LoadingLine>
        </div>
      )}
    </div>
  );
}
