"use client";

import { ChevronRight, Folder, GitBranch, Lock, Unlock } from "lucide-react";
import { useRouter } from "next/navigation";
import { useEffect, useState, type FormEvent } from "react";

import { api } from "@/core/api";
import { formatDate, scanProfileLabel, shortSha } from "@/core/format";
import { Mascot } from "@/ui/brand/Mascot";
import { ScanStatus } from "@/ui/checks/Status";
import { messageOf } from "@/ui/hooks";
import { buttonClass, Card, EmptyState, fieldClass, LoadingLine, MicroLabel, Notice, PageHeader } from "@/ui/kit";
import { LocalFolderPanel } from "@/ui/local/FolderPanel";
import { LocalSetup } from "@/ui/local/Setup";
import { FadeUp } from "@/ui/motion";

type ScanMode = "auto" | "manual";

type Repo = {
  id: number;
  full_name: string;
  owner: string;
  name: string;
  default_branch: string;
  private: boolean;
  language_hint: string | null;
  /** Set for folders on this machine, empty for apps connected through GitHub. */
  local_path: string | null;
  installation: { account_login: string; account_type: string };
  scan_count: number;
  latest_scan: {
    id: number;
    commit_sha: string;
    status: string;
    scan_profile: string;
    finding_count: number;
    created_at: string | null;
  } | null;
  scan_mode: ScanMode;
};

/** Check types offered in the form: [value sent to the engine, text shown]. */
const CHECK_TYPES: [string, string][] = [
  ["full", "Full check: code and full active attack scan"],
  ["code", "Code only: skip running app"],
  ["dast", "Running app only: skip code"],
  ["demo", "Demo check"],
  ["targeted:ssrf", "SSRF only"],
  ["targeted:sqli", "SQL injection only"],
  ["targeted:cmdi", "Command injection only"],
  ["targeted:xss", "XSS only"],
  ["targeted:traversal", "Path traversal only"],
];

const SELECT = `${fieldClass} w-full`;
const CHIP = "px-2 py-0.5 rounded-full font-medium text-muted-foreground";

/* ---- start a check (hosted) ------------------------------------------------- */

type StartFormProps = {
  repos: Repo[];
  busy: boolean;
  /** Receives the chosen app id ("" when none was chosen) and the check type. */
  onStart: (repoId: string, profile: string) => void;
};

function StartCheckForm({ repos, busy, onStart }: StartFormProps) {
  const [repoId, setRepoId] = useState("");
  const [profile, setProfile] = useState("full");

  const submit = (event: FormEvent) => {
    event.preventDefault();
    onStart(repoId, profile);
  };

  return (
    <Card className="p-5 mt-8 bg-subtle">
      <form className="flex flex-col gap-5" onSubmit={submit}>
        <div className="flex flex-col gap-1">
          <MicroLabel>Start a check</MicroLabel>
          <p className="text-sm text-muted-foreground">
            Choose an app and a check. Full checks look at the code and the running app. Code-only skips the running app. Running-app-only skips the code. Targeted checks run one attack class only.
          </p>
        </div>
        <div className="flex flex-col gap-4 lg:flex-row lg:items-end">
          <label className="flex flex-col gap-2 w-full lg:w-72">
            <span className="micro-label">App</span>
            <select className={SELECT} value={repoId} onChange={(event) => setRepoId(event.target.value)}>
              <option value="">Choose repository</option>
              {repos.map(({ id, full_name }) => (
                <option value={id} key={id}>
                  {full_name}
                </option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-2 w-full lg:w-72">
            <span className="micro-label">Check type</span>
            <select className={SELECT} value={profile} onChange={(event) => setProfile(event.target.value)}>
              {CHECK_TYPES.map(([value, text]) => (
                <option value={value} key={value}>
                  {text}
                </option>
              ))}
            </select>
          </label>
          <button type="submit" className={buttonClass("primary", "md", "lg:ml-auto")} disabled={busy}>
            {busy ? "Starting..." : "Run check"}
          </button>
        </div>
      </form>
    </Card>
  );
}

/* ---- one app ------------------------------------------------------------------ */

function LatestCheck({ repo }: { repo: Repo }) {
  const scan = repo.latest_scan;
  if (!scan) {
    return <span className="text-[13px] text-muted-foreground">No scans yet</span>;
  }
  return (
    <a
      href={`/checks/${scan.id}`}
      className="group flex gap-4 items-center px-4 py-3 bg-subtle border border-border rounded-xl transition-colors duration-150 hover:border-foreground/20"
    >
      <div>
        <MicroLabel>Latest check</MicroLabel>
        <span className="flex gap-2 items-center mt-1.5">
          <ScanStatus status={scan.status} />
          {!repo.local_path && <span className="text-[14px] text-foreground">{shortSha(scan.commit_sha)}</span>}
          <span className="text-[14px] text-muted-foreground tabular">{scan.finding_count} findings</span>
        </span>
        <span className="block mt-1.5 text-[14px] text-muted-foreground">
          {formatDate(scan.created_at)} / {scanProfileLabel(scan.scan_profile)}
        </span>
      </div>
      <ChevronRight className="w-4 h-4 text-muted-foreground transition-transform duration-150 group-hover:translate-x-0.5" />
    </a>
  );
}

type ModePickerProps = { mode: ScanMode; disabled: boolean; onChange: (mode: ScanMode) => void };

/** Whether pushes to a connected app are checked at once or wait for a yes. */
function ScanModePicker({ mode, disabled, onChange }: ModePickerProps) {
  return (
    <label className="flex flex-wrap gap-2 items-center mt-3 text-[12px] text-muted-foreground">
      <span className="micro-label">Scan mode</span>
      <select
        value={mode}
        disabled={disabled}
        onChange={(event) => onChange(event.target.value === "manual" ? "manual" : "auto")}
        className="px-2 py-1 bg-background border border-border rounded-lg text-[12px] font-medium text-foreground disabled:opacity-50"
      >
        <option value="auto">Automatic after a change</option>
        <option value="manual">Manual approval</option>
      </select>
      <span>{mode === "manual" ? "New pushes wait for approval." : "New pushes scan immediately."}</span>
    </label>
  );
}

type AppCardProps = {
  repo: Repo;
  starting: boolean;
  savingMode: boolean;
  onRecheck: (path: string) => void;
  onMode: (mode: ScanMode) => void;
};

function AppCard({ repo, starting, savingMode, onRecheck, onMode }: AppCardProps) {
  const folder = repo.local_path;
  const Padlock = repo.private ? Lock : Unlock;

  return (
    <Card className="p-6 hover:shadow-card transition-shadow duration-200 sm:p-7">
      <div className="flex flex-col gap-4 md:flex-row md:justify-between md:items-center">
        <div className="min-w-0">
          <div className="flex flex-wrap gap-2 items-center">
            <h2 className="truncate text-[21px] font-semibold tracking-[-0.015em]">
              {folder ? repo.full_name.split("/").pop() : repo.full_name}
            </h2>
            {!folder && (
              <span className={`inline-flex gap-1 items-center border border-border text-[12px] ${CHIP}`}>
                <Padlock className="w-3 h-3" />
                {repo.private ? "Private" : "Public"}
              </span>
            )}
            {repo.language_hint && (
              <span className={`bg-secondary text-[11px] ${CHIP}`}>{repo.language_hint}</span>
            )}
          </div>

          <p className="flex flex-wrap gap-x-3 gap-y-1 items-center mt-2 text-[15px] text-muted-foreground">
            {folder ? (
              <span className="inline-flex gap-1.5 items-center min-w-0 font-mono-data">
                <Folder className="shrink-0 w-3.5 h-3.5" />
                <span className="truncate">{folder}</span>
              </span>
            ) : (
              <>
                <span className="inline-flex gap-1 items-center">
                  <GitBranch className="w-3.5 h-3.5" />
                  {repo.default_branch}
                </span>
                <span>
                  {repo.installation.account_login} / {repo.installation.account_type}
                </span>
              </>
            )}
            <span className="tabular">
              {repo.scan_count} {repo.scan_count === 1 ? "check" : "checks"}
            </span>
          </p>

          {folder ? (
            <button
              type="button"
              className={buttonClass("outline", "sm", "mt-4")}
              disabled={starting}
              onClick={() => onRecheck(folder)}
            >
              Check again
            </button>
          ) : (
            <ScanModePicker mode={repo.scan_mode} disabled={savingMode} onChange={onMode} />
          )}
        </div>
        <LatestCheck repo={repo} />
      </div>
    </Card>
  );
}

/* ---- the page ------------------------------------------------------------------ */

function NothingYet({ localMode }: { localMode: boolean }) {
  if (!localMode) {
    return (
      <EmptyState label="No apps">
        No apps are connected yet. Install the GitHub App on a repository
        and push a commit.
      </EmptyState>
    );
  }
  return (
    <div className="px-6 py-7 bg-[var(--tg-blush)] rounded-3xl sm:px-9">
      <Mascot lines={["Paste a path or press Browse.", "Any folder with code works."]} size={112}>
        No projects yet. Pick a folder above and I will check it.
      </Mascot>
    </div>
  );
}

export default function AppsView({ localMode = false }: { localMode?: boolean }) {
  const router = useRouter();
  const [repos, setRepos] = useState<Repo[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [modeSavingFor, setModeSavingFor] = useState<number | null>(null);

  useEffect(() => {
    api
      .get<Repo[]>("repos")
      .then((list) => {
        setRepos(list);
        setError(null);
      })
      .catch((problem) => setError(messageOf(problem, "Could not load repositories")))
      .finally(() => setLoading(false));
  }, []);

  /** Starts a check of a connected app and opens it. */
  const startCheck = async (repoId: string, profile: string) => {
    if (repoId === "") {
      setError("Choose a repository first.");
      return;
    }
    setStarting(true);
    setError(null);
    try {
      const created = await api.post<{ id: number }>("scans", {
        repository_id: Number(repoId),
        scan_profile: profile,
      });
      router.push(`/checks/${created.id}`);
    } catch (problem) {
      setError(messageOf(problem, "Could not start the scan"));
    } finally {
      setStarting(false);
    }
  };

  /** Checks a local folder again; the button stays disabled until the new page opens. */
  const recheckFolder = async (path: string) => {
    setStarting(true);
    setError(null);
    try {
      const { scan_id } = await api.post<{ scan_id: number }>("local/folders", { path });
      router.push(`/checks/${scan_id}`);
    } catch (problem) {
      setError(messageOf(problem, "Could not start the check"));
      setStarting(false);
    }
  };

  const changeMode = async (id: number, mode: ScanMode) => {
    setModeSavingFor(id);
    setError(null);
    try {
      await api.patch(`repos/${id}`, { scan_mode: mode });
      setRepos((list) => list.map((repo) => (repo.id === id ? { ...repo, scan_mode: mode } : repo)));
    } catch (problem) {
      setError(messageOf(problem, "Could not update the scan mode"));
    } finally {
      setModeSavingFor(null);
    }
  };

  return (
    <div>
      {localMode ? (
        <>
          <PageHeader
            title="Your projects"
            description="Folders on this machine and their most recent check."
          />
          <div className="grid grid-cols-1 gap-4 mt-8">
            <LocalFolderPanel />
            <LocalSetup />
            <Card className="flex flex-wrap gap-x-4 gap-y-2 items-center px-6 py-5 sm:px-8">
              <GitBranch className="shrink-0 w-5 h-5 text-muted-foreground" />
              <div className="flex-1 min-w-[14em]">
                <p className="text-[17px] font-semibold">GitHub checks</p>
                <p className="mt-0.5 text-[15px] text-muted-foreground">
                  A check on every push and pull request, with the result posted in the pull request.
                </p>
              </div>
              <span className="inline-flex items-center px-2.5 h-[26px] text-[13px] font-semibold rounded-full bg-[var(--tg-lime)] text-[var(--tg-ink)]">
                Coming soon
              </span>
            </Card>
          </div>
        </>
      ) : (
        <>
          <PageHeader
            title="Connected apps"
            description="Apps connected to Tessera and their most recent check."
          />
          <StartCheckForm repos={repos} busy={starting} onStart={startCheck} />
        </>
      )}

      {error && (
        <div className="mt-5">
          <Notice>{error}</Notice>
        </div>
      )}

      {loading && (
        <div className="mt-8">
          <LoadingLine>Loading repositories...</LoadingLine>
        </div>
      )}

      <div className="grid gap-3 mt-8">
        {repos.map((repo, position) => (
          <FadeUp delay={position * 0.05} key={repo.id}>
            <AppCard
              repo={repo}
              starting={starting}
              savingMode={modeSavingFor === repo.id}
              onRecheck={(path) => void recheckFolder(path)}
              onMode={(mode) => void changeMode(repo.id, mode)}
            />
          </FadeUp>
        ))}
      </div>

      {!loading && repos.length === 0 && (
        <div className="mt-8">
          <NothingYet localMode={localMode} />
        </div>
      )}
    </div>
  );
}
