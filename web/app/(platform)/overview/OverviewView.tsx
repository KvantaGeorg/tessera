"use client";

import { ArrowRight } from "lucide-react";
import Link from "next/link";
import { useEffect, useState, type ReactNode } from "react";

import { api } from "@/core/api";
import { formatDate } from "@/core/format";
import { plainTitle, things } from "@/core/summary";
import { Mascot } from "@/ui/brand/Mascot";
import { ScanStatus } from "@/ui/checks/Status";
import { ProvenBadge } from "@/ui/findings/Evidence";
import type { Issue, IssuesResponse } from "@/ui/findings/IssueList";
import { SeverityBadge } from "@/ui/findings/Table";
import { messageOf } from "@/ui/hooks";
import { Card, LoadingLine, MicroLabel, Notice, PageHeader, PillToggle, buttonClass } from "@/ui/kit";
import { OwnerView, type RepoIssues } from "@/ui/overview/OwnerView";

/**
 * Overview of everything that is open across the projects. Hosted installs can
 * switch between the owner's summary and the technical one; local installs
 * only have the technical one.
 */

/* ---- data ---------------------------------------------------------------------- */

type ScanBrief = {
  id: number;
  commit_sha: string;
  status: string;
  scan_profile: string;
  finding_count: number;
  runtime_tested?: boolean;
  created_at: string | null;
};

type Repo = {
  id: number;
  full_name: string;
  latest_scan: ScanBrief | null;
  latest_runtime_scan?: ScanBrief | null;
};

/** An issue that still needs a fix, with the app it belongs to. */
type OpenIssue = { issue: Issue; app: string };

type Loaded = { repos: Repo[]; open: OpenIssue[]; perApp: RepoIssues[] };

/** Mildest last; ties in priority are broken by this order. */
const SEVERITIES = ["critical", "high", "medium", "low", "info"];

const lastPart = (fullName: string) => fullName.split("/").pop();

const needsFix = (issue: Issue) =>
  issue.category !== "hardening" && (issue.status === "open" || issue.status === "reopened");

/**
 * Reads the apps, then the issues of each app's most telling check: the latest
 * one that tested the running app if there is one, otherwise the latest check.
 * Counting issues (not raw findings) keeps the numbers equal to the check page.
 */
async function loadOverview(): Promise<Loaded> {
  const repos = await api.get<Repo[]>("repos");
  const perApp = await Promise.all(
    repos.map(async (repo): Promise<RepoIssues> => {
      const scan = repo.latest_runtime_scan ?? repo.latest_scan ?? null;
      const answer = scan ? await api.get<IssuesResponse>(`scans/${scan.id}/issues`) : null;
      return {
        repo: { id: repo.id, full_name: repo.full_name },
        scanId: scan?.id ?? null,
        scannedAt: scan?.created_at ?? null,
        scanProfile: scan?.scan_profile ?? null,
        runtimeTested: Boolean(scan?.runtime_tested),
        issues: answer?.issues ?? [],
        fixed: answer?.summary.fixed ?? 0,
      };
    }),
  );
  const open = perApp.flatMap((entry) =>
    entry.issues.filter(needsFix).map((issue) => ({ issue, app: entry.repo.full_name })),
  );
  return { repos, open, perApp };
}

/** The five to deal with first: highest priority score, then the more severe. */
function mostPressing(open: OpenIssue[]): OpenIssue[] {
  const rank = (severity: string) => SEVERITIES.indexOf(severity);
  const byUrgency = (a: OpenIssue, b: OpenIssue) =>
    (b.issue.priority?.score ?? 0) - (a.issue.priority?.score ?? 0) ||
    rank(a.issue.severity) - rank(b.issue.severity);
  return [...open].sort(byUrgency).slice(0, 5);
}

/* ---- owner / technical switch ----------------------------------------------------- */

const VIEWS = ["Owner view", "Technical view"] as const;
type View = (typeof VIEWS)[number];

const VIEW_STORAGE_KEY = "tessera-overview-view";

/** The chosen view, remembered in the browser when storage is available. */
function useRememberedView(): [View, (view: View) => void] {
  const [view, setView] = useState<View>("Owner view");

  useEffect(() => {
    let stored: string | null = null;
    try {
      stored = window.localStorage.getItem(VIEW_STORAGE_KEY);
    } catch {
      // Storage is blocked: stay on the default.
    }
    // "Developer view" is what the technical view used to be called.
    if (stored === "Developer view") stored = "Technical view";
    const known = VIEWS.find((name) => name === stored);
    if (known) setView(known);
  }, []);

  const choose = (next: View) => {
    setView(next);
    try {
      window.localStorage.setItem(VIEW_STORAGE_KEY, next);
    } catch {
      // Not remembered this time; nothing else to do.
    }
  };

  return [view, choose];
}

/* ---- technical view ------------------------------------------------------------------ */

const ROW = "flex items-center border border-border rounded-2xl px-4 py-3.5 transition-colors duration-150 hover:bg-[var(--tg-blush)]";
const PANEL_TITLE = "text-[21px] font-semibold tracking-[-0.015em]";
const QUIET = "text-[16px] text-muted-foreground";

function Tile({ name, value, look }: { name: string; value: string; look: string }) {
  return (
    <Card className="p-6 h-full">
      <MicroLabel className="text-[15px]">{name}</MicroLabel>
      <p className={`mt-2 font-semibold tracking-[-0.03em] tabular ${look}`}>{value}</p>
    </Card>
  );
}

const BIG_FIGURE = "text-[40px] leading-[44px]";
const SMALL_FIGURE = "text-[21px] leading-[1.3] sm:pt-2";

type Wording = { localMode: boolean; noun: string };

type Totals = { open: number; serious: number; apps: number; checked: number };

function MascotSummary({ loading, totals, wording }: { loading: boolean; totals: Totals; wording: Wording }) {
  const { open, serious, apps, checked } = totals;
  const { localMode, noun } = wording;
  const headline = "block text-[21px] font-semibold tracking-[-0.015em]";
  const aside = "block mt-1 font-normal text-[var(--tg-muted)]";

  let mood: "idle" | "happy" | "worried" = "idle";
  let saying: ReactNode;

  if (loading) {
    saying = "Looking at your projects...";
  } else {
    if (open === 0 && checked > 0) mood = "happy";
    else if (serious > 0) mood = "worried";

    if (apps === 0) {
      saying = (
        <>
          <strong className={headline}>
            Nothing here yet. Give me a {localMode ? "folder" : "repository"} to check.
          </strong>
          <Link className={buttonClass("primary", "md", "mt-4")} href="/apps">
            {localMode ? "Check a folder" : "Add an app"}
            <ArrowRight className="w-4 h-4" />
          </Link>
        </>
      );
    } else if (open === 0) {
      saying = (
        <>
          <strong className={headline}>{checked ? "Nothing to fix. Nice work." : "No checks have finished yet."}</strong>
          <span className={aside}>
            {checked} of {apps} {apps === 1 ? noun : `${noun}s`} checked.
          </span>
        </>
      );
    } else {
      const where = apps > 1 ? ` in ${checked} ${noun}s` : "";
      const howBad = serious ? ` ${serious} ${serious === 1 ? "is" : "are"} serious.` : "";
      saying = (
        <>
          <strong className={headline}>{`You have ${things(open)} to fix${where}.${howBad}`}</strong>
          <span className={aside}>Start with the first one below.</span>
        </>
      );
    }
  }

  return (
    <div className="px-6 py-7 mt-8 bg-[var(--tg-blush)] rounded-3xl sm:px-9 sm:py-8">
      <Mascot
        lines={["I check the folders you give me.", "Fix the top one first. Then check again."]}
        mood={mood}
        size={132}
      >
        {saying}
      </Mascot>
    </div>
  );
}

function FixFirst({ items }: { items: OpenIssue[] }) {
  return (
    <Card className="p-6 sm:p-7">
      <h2 className={PANEL_TITLE}>Fix these first</h2>
      <div className="grid gap-2 mt-4 [&>*]:min-w-0">
        {items.map(({ issue, app }) => {
          const place = issue.locations.at(0);
          return (
            <Link className={`group gap-4 ${ROW}`} href={`/issues/${issue.primary_finding_id}`} key={issue.primary_finding_id}>
              <span className="flex-1 min-w-0">
                <span className="block truncate text-[16px] font-semibold">{plainTitle(issue.title)}</span>
                <span className="block mt-0.5 truncate text-[14px] text-muted-foreground">
                  {place ? `${lastPart(app)} · ${place}` : lastPart(app)}
                </span>
              </span>
              {issue.proven ? <ProvenBadge /> : <SeverityBadge severity={issue.severity} />}
              <ArrowRight className="shrink-0 w-4 h-4 text-muted-foreground transition-transform duration-150 group-hover:translate-x-0.5" />
            </Link>
          );
        })}
        {items.length === 0 && <p className={QUIET}>Nothing is waiting for a fix.</p>}
      </div>
    </Card>
  );
}

function AppList({ repos, localMode }: { repos: Repo[]; localMode: boolean }) {
  return (
    <Card className="p-6 sm:p-7">
      <h2 className={PANEL_TITLE}>{localMode ? "Projects" : "Apps"}</h2>
      <div className="grid gap-2 mt-4 [&>*]:min-w-0">
        {repos.slice(0, 5).map(({ id, full_name, latest_scan: latest }) => (
          <Link className={`gap-3 text-[16px] ${ROW}`} href={latest ? `/checks/${latest.id}` : "/apps"} key={id}>
            <span className="flex-1 truncate font-semibold">{lastPart(full_name)}</span>
            {latest ? (
              <ScanStatus status={latest.status} />
            ) : (
              <span className="text-[14px] text-muted-foreground">Not checked</span>
            )}
          </Link>
        ))}
        {repos.length === 0 && <p className={QUIET}>{localMode ? "No projects yet." : "No apps yet."}</p>}
      </div>
      <Link className={buttonClass("outline", "sm", "mt-5")} href="/apps">
        {localMode ? "Check a folder" : "Manage apps"}
      </Link>
    </Card>
  );
}

function TechnicalView({ loaded, localMode }: { loaded: Loaded | null; localMode: boolean }) {
  const loading = loaded === null;
  const repos = loaded?.repos ?? [];
  const open = loaded?.open ?? [];

  const serious = open.filter(({ issue }) => issue.severity === "critical" || issue.severity === "high").length;
  const checkDates = repos.flatMap((repo) => (repo.latest_scan?.created_at ? [repo.latest_scan.created_at] : []));
  const newest = checkDates.sort().at(-1);
  const totals: Totals = {
    open: open.length,
    serious,
    apps: repos.length,
    checked: repos.filter((repo) => repo.latest_scan).length,
  };
  const figure = (value: string) => (loading ? "–" : value);

  return (
    <>
      <MascotSummary
        loading={loading}
        totals={totals}
        wording={{ localMode, noun: localMode ? "project" : "app" }}
      />

      <section className="grid gap-4 mt-4 sm:grid-cols-3">
        <Tile
          name="Serious"
          value={figure(String(serious))}
          look={serious > 0 ? `${BIG_FIGURE} text-danger-text` : BIG_FIGURE}
        />
        <Tile name="To fix in total" value={figure(String(open.length))} look={BIG_FIGURE} />
        <Tile name="Last check" value={figure(newest ? formatDate(newest) : "None yet")} look={SMALL_FIGURE} />
      </section>

      {!loading && (
        <div className="grid gap-4 mt-4 [&>*]:min-w-0 lg:grid-cols-[1.3fr_1fr]">
          <FixFirst items={mostPressing(open)} />
          <AppList repos={repos} localMode={localMode} />
        </div>
      )}
    </>
  );
}

/* ---- the page --------------------------------------------------------------------------- */

export default function OverviewView({ localMode = false }: { localMode?: boolean }) {
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const [error, setError] = useState<string | null>(null);
  // Becomes true after the one load attempt, whether it worked or not.
  const [settled, setSettled] = useState(false);
  const [view, chooseView] = useRememberedView();

  useEffect(() => {
    let mounted = true;
    loadOverview()
      .then((result) => {
        if (!mounted) return;
        setLoaded(result);
        setError(null);
      })
      .catch((problem) => {
        if (mounted) setError(messageOf(problem, "Could not load the overview"));
      })
      .finally(() => {
        if (mounted) setSettled(true);
      });
    return () => {
      mounted = false;
    };
  }, []);

  const showOwnerView = !localMode && view === "Owner view";
  // After a failed load the screens show their empty state, as with no apps.
  const shown: Loaded | null = settled ? (loaded ?? { repos: [], open: [], perApp: [] }) : null;

  return (
    <div>
      <PageHeader
        title="Overview"
        description={`What needs your attention across your ${localMode ? "project" : "app"}s.`}
        aside={
          localMode ? undefined : (
            <PillToggle label="Overview view" options={VIEWS} value={view} onChange={chooseView} />
          )
        }
      />

      {error && (
        <div className="mt-6">
          <Notice>{error}</Notice>
        </div>
      )}

      {showOwnerView ? (
        <div className="mt-8">
          {shown ? (
            <OwnerView repos={shown.perApp} onShowDeveloper={() => chooseView("Technical view")} />
          ) : (
            <LoadingLine>Checking your apps...</LoadingLine>
          )}
        </div>
      ) : (
        <TechnicalView loaded={shown} localMode={localMode} />
      )}
    </div>
  );
}
