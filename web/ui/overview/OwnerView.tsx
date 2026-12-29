"use client";

import { ArrowRight, Check } from "lucide-react";
import Link from "next/link";

import { isOpen, provenHoles, timeAgo, type Hole } from "@/core/wording";
import type { Issue } from "@/ui/findings/IssueList";
import { buttonClass, Card } from "@/ui/kit";
import { FadeUp } from "@/ui/motion";

/**
 * The overview for the person who owns the app: a single card saying what was
 * proven, how, and how far along the fix-and-recheck loop things are.
 */

export type RepoIssues = {
  repo: { id: number; full_name: string };
  scanId: number | null;
  scannedAt: string | null;
  scanProfile: string | null;
  runtimeTested: boolean;
  issues: Issue[];
  fixed: number;
};

const plural = (count: number, one: string, many: string) => (count === 1 ? one : many);

/* ---- what to say -------------------------------------------------------- */

/** How much we know: proven holes, a clean app test, code only, or nothing yet. */
type Standing = "holes" | "clear" | "code-only" | "unchecked";

const STANDING_LABEL: Record<Standing, string> = {
  holes: "Action needed",
  clear: "Looking good",
  "code-only": "Code check only",
  unchecked: "Not checked yet",
};

const STANDING_COLOR: Record<Standing, string> = {
  holes: "text-danger-text",
  clear: "text-success-text",
  "code-only": "text-warning-text",
  unchecked: "text-warning-text",
};

type Step = { label: string; done: boolean; current: boolean };

const step = (label: string, done = false, current = false): Step => ({ label, done, current });

function readSituation(repos: RepoIssues[]) {
  const issues = repos.flatMap((entry) => entry.issues);
  const holes = provenHoles(issues);
  const checked = repos.filter((entry) => entry.scanId);
  const anyChecked = checked.length > 0;
  const appTested = checked.some((entry) => entry.runtimeTested);
  const fixed = repos.reduce((total, entry) => total + entry.fixed, 0);
  const several = repos.length > 1;
  const target = several ? "your apps" : "a copy of your app";

  // ISO timestamps sort as text, so the last one is the most recent check.
  const stamps = checked.flatMap((entry) => (entry.scannedAt ? [entry.scannedAt] : [])).sort();
  const when = timeAgo(stamps.at(-1) ?? null);

  let standing: Standing = "unchecked";
  if (holes.length) standing = "holes";
  else if (appTested) standing = "clear";
  else if (anyChecked) standing = "code-only";

  const headline: Record<Standing, string> = {
    holes: `${holes.length} ${plural(holes.length, "type", "types")} of security ${plural(holes.length, "issue", "issues")} in your ${several ? "apps" : "app"}.`,
    clear: "No proven exploits in the latest app check.",
    "code-only": "Code checked. The running app was not tested.",
    unchecked: repos.length ? "No checks yet. Start your first check." : "Add an app to get started.",
  };

  const explanation: Record<Standing, string> = {
    holes: `We broke in safely on ${target}, so these are proven, not guesses. Fix them in this order.`,
    clear: `We tried known attacks against ${target} and none were proven. This is not a guarantee that the app is risk-free.`,
    "code-only":
      "The latest check only looked at the code. Run a full check to test the running app and confirm which issues are exploitable.",
    unchecked: "Tessera checks your code and shows proof for every hole it finds.",
  };

  // The loop is check, prove, fix, re-check. Without an app test it stalls at step two.
  const steps = appTested
    ? [
        step(`Checked ${when}`, anyChecked),
        step(holes.length ? `${holes.length} proven` : "Nothing proven", true),
        step("Fix", holes.length === 0, holes.length > 0),
        step(fixed ? `${fixed} re-checked` : "Re-check", fixed > 0 && holes.length === 0),
      ]
    : [
        step(anyChecked ? `Code checked ${when}` : "Not checked yet", anyChecked, !anyChecked),
        step("Running app not tested", false, anyChecked),
        step("Test the running app"),
        step("Re-check"),
      ];

  return {
    holes,
    fixed,
    steps,
    standing,
    headline: headline[standing],
    explanation: explanation[standing],
    /** Open issues nobody has proven yet; they are for a developer to judge. */
    unproven: issues.filter((issue) => isOpen(issue) && !issue.proven).length,
  };
}

/* ---- pieces -------------------------------------------------------------- */

function StepTrail({ steps }: { steps: Step[] }) {
  const color = (s: Step) => {
    if (s.current) return "font-semibold text-foreground";
    return s.done ? "text-success-text" : "text-muted-foreground";
  };
  return (
    <ol className="flex flex-wrap gap-x-2 gap-y-1 items-center text-[13px]">
      {steps.map((s, i) => (
        <li className="flex gap-2 items-center" key={s.label}>
          <span className={`flex gap-1.5 items-center ${color(s)}`}>
            {s.done ? (
              <Check className="w-3.5 h-3.5" />
            ) : (
              <span className={`w-1.5 h-1.5 rounded-full ${s.current ? "bg-foreground" : "bg-foreground/25"}`} />
            )}
            {s.label}
          </span>
          {i + 1 < steps.length && <span aria-hidden="true" className="w-6 h-px bg-border" />}
        </li>
      ))}
    </ol>
  );
}

function HoleRow({ hole, rank }: { hole: Hole; rank: number }) {
  const numberColors = rank === 1 ? "bg-foreground text-background" : "bg-secondary text-muted-foreground";
  const spread = hole.places.length > 1 ? `${hole.places.length} pages` : "1 place";
  return (
    <li className="border-b border-border last:border-b-0">
      <Link
        href={`/issues/${hole.findingId}`}
        className="group grid grid-cols-[28px_minmax(0,1fr)_auto] gap-4 items-start px-6 py-5 hover:bg-subtle transition-colors duration-150 sm:px-8"
      >
        <span className={`flex justify-center items-center w-7 h-7 mt-0.5 rounded-full text-[13px] font-semibold ${numberColors}`}>
          {rank}
        </span>
        <span className="min-w-0">
          <span className="block text-[16px] font-semibold tracking-[-0.01em]">{hole.headline}</span>
          <span className="block mt-1 text-[14px] text-muted-foreground">{hole.proof}</span>
          <span className="block mt-1 text-[13px] text-muted-foreground">
            <span className="text-foreground/80">Risk:</span> {hole.impact}
          </span>
        </span>
        <span className="flex gap-3 items-center pt-0.5">
          <span className="hidden text-right sm:block">
            <span className="block text-[12px] font-semibold text-danger-text">Confirmed</span>
            <span className="block font-mono-data text-[12px] text-muted-foreground">{spread}</span>
          </span>
          <ArrowRight className="w-4 h-4 text-muted-foreground transition-transform duration-150 group-hover:translate-x-0.5" />
        </span>
      </Link>
    </li>
  );
}

/** Bottom strip of the card: what is already fixed, and what is left for a developer. */
function Tally({ fixed, unproven, onShowDeveloper }: { fixed: number; unproven: number; onShowDeveloper: () => void }) {
  return (
    <div className="flex flex-wrap gap-3 justify-between items-center px-6 py-3.5 bg-subtle border-t border-border text-[13.5px] sm:px-8">
      <span className="flex gap-1.5 items-center text-success-text">
        {fixed > 0 && (
          <>
            <Check className="w-4 h-4" /> {fixed} {plural(fixed, "hole", "holes")} fixed and re-checked
          </>
        )}
      </span>
      {unproven > 0 && (
        <button
          type="button"
          className="flex gap-1 items-center text-muted-foreground hover:text-foreground transition-colors duration-150"
          onClick={onShowDeveloper}
        >
          {unproven} code {plural(unproven, "risk", "risks")} for a developer <ArrowRight className="w-3.5 h-3.5" />
        </button>
      )}
    </div>
  );
}

/** One line per app, linking to its latest check (or to Apps when there is none). */
function AppLine({ entry }: { entry: RepoIssues }) {
  const holeTypes = provenHoles(entry.issues).length;
  let color = "text-warning-text";
  let verdict = "Code only";
  if (holeTypes) {
    color = "text-danger-text";
    verdict = `${holeTypes} ${plural(holeTypes, "type", "types")}`;
  } else if (entry.runtimeTested) {
    color = "text-success-text";
    verdict = "Clear";
  }
  return (
    <Link
      href={entry.scanId ? `/checks/${entry.scanId}` : "/apps"}
      className="flex gap-3 justify-between items-center px-6 py-3.5 text-[14px] hover:bg-subtle transition-colors duration-150"
    >
      <span className="font-semibold">{entry.repo.full_name.split("/").pop()}</span>
      <span className={color}>{entry.scanId ? verdict : "Not checked"}</span>
    </Link>
  );
}

/* ---- the view ------------------------------------------------------------ */

type OwnerViewProps = { repos: RepoIssues[]; onShowDeveloper: () => void };

export function OwnerView({ repos, onShowDeveloper }: OwnerViewProps) {
  const { holes, fixed, unproven, steps, standing, headline, explanation } = readSituation(repos);
  const worst = holes.at(0);

  return (
    <div className="grid gap-5">
      <FadeUp>
        <Card className="overflow-hidden">
          <div className="px-6 pt-7 pb-6 sm:px-8">
            <div className="flex flex-col gap-5 sm:flex-row sm:justify-between sm:items-start">
              <div>
                <p className={`text-[13px] font-semibold ${STANDING_COLOR[standing]}`}>{STANDING_LABEL[standing]}</p>
                <h2 className="mt-1.5 text-[28px] leading-tight tracking-[-0.035em]">{headline}</h2>
                <p className="max-w-2xl mt-2 text-[15px] text-muted-foreground">{explanation}</p>
              </div>
              {worst && (
                <Link className={buttonClass("primary", "sm", "shrink-0")} href={`/issues/${worst.findingId}`}>
                  Start with fix 1
                  <ArrowRight className="w-3.5 h-3.5" />
                </Link>
              )}
            </div>
            <div className="mt-5">
              <StepTrail steps={steps} />
            </div>
          </div>

          {holes.length > 0 && (
            <ol className="border-t border-border">
              {holes.map((hole, i) => (
                <HoleRow hole={hole} rank={i + 1} key={hole.family} />
              ))}
            </ol>
          )}

          {(fixed > 0 || unproven > 0) && (
            <Tally fixed={fixed} unproven={unproven} onShowDeveloper={onShowDeveloper} />
          )}
        </Card>
      </FadeUp>

      {repos.length > 1 && (
        <FadeUp delay={0.05}>
          <Card className="divide-y divide-border">
            {repos.map((entry) => (
              <AppLine entry={entry} key={entry.repo.id} />
            ))}
          </Card>
        </FadeUp>
      )}
    </div>
  );
}
