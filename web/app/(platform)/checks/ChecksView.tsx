"use client";

import { ArrowRight, Check, Loader, Minus } from "lucide-react";
import { useState, type ReactNode } from "react";

import { api } from "@/core/api";
import { formatDate, refLabel } from "@/core/format";
import { Mascot } from "@/ui/brand/Mascot";
import { DenyScanModal } from "@/ui/checks/DenyModal";
import { messageOf, usePolled } from "@/ui/hooks";
import { buttonClass, LoadingLine, Notice, PageHeader } from "@/ui/kit";

type ScanRow = {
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
  metrics?: { approval?: { decision?: string; reason?: string | null } };
  created_at: string | null;
  finished_at: string | null;
};

const fetchScans = () => api.get<ScanRow[]>("scans?limit=50");

/* ---- the square at the start of each row ---------------------------------- */

type Tile = { tone: "busy" | "fix" | "clean" | "idle"; face: ReactNode; caption: string };

const WORKING_STATUSES = [
  "checking_out",
  "indexing",
  "scanning_code",
  "building_app",
  "launching_app",
  "scanning_runtime",
  "normalizing_results",
  "publishing_results",
  "running",
];

const IDLE_CAPTIONS: Record<string, string> = {
  queued: "Waiting",
  awaiting_approval: "Waiting for approval",
  denied: "Denied",
  canceled: "Canceled",
  error: "Could not finish",
};

/**
 * Blue spinner while a check runs, pink with the number of findings when there
 * is something to fix, lime tick when clean, grey dash for everything else.
 */
function tileFor({ status, finding_count: found }: ScanRow): Tile {
  if (WORKING_STATUSES.includes(status)) {
    return { tone: "busy", face: <Loader className="w-6 h-6 animate-spin" />, caption: "Checking now" };
  }
  const finished = status === "complete";
  if (status === "failed" || (finished && found > 0)) {
    return { tone: "fix", face: found, caption: found === 1 ? "1 finding" : `${found} findings` };
  }
  if (finished || status === "passed") {
    return { tone: "clean", face: <Check strokeWidth={2.5} className="w-7 h-7" />, caption: "All clear" };
  }
  return {
    tone: "idle",
    face: <Minus className="w-6 h-6" />,
    caption: IDLE_CAPTIONS[status] ?? status.replaceAll("_", " "),
  };
}

/* ---- one check ------------------------------------------------------------ */

type Decision = "approve" | "deny";

type CheckRowProps = {
  scan: ScanRow;
  /** The decision being sent for this check right now, if any. */
  pending: Decision | null;
  onApprove: () => void;
  onDeny: () => void;
};

function CheckRow({ scan, pending, onApprove, onDeny }: CheckRowProps) {
  const tile = tileFor(scan);
  // Checks of a local folder have no branch or pull request to mention.
  const fromGit = scan.commit_sha !== "local-folder";
  const details = [tile.caption, formatDate(scan.created_at)];
  if (fromGit) details.push(refLabel(scan.branch, scan.pull_request_number));

  return (
    <li className="list-none">
      <div className="check-row relative">
        <span aria-hidden="true" className={`check-tile check-tile-${tile.tone}`}>
          {tile.face}
        </span>
        <span className="flex-1 min-w-0">
          {/* The ::after layer stretches the link over the whole row. */}
          <a
            className="block truncate text-[21px] font-semibold tracking-[-0.015em] after:absolute after:inset-0 after:content-['']"
            href={`/checks/${scan.id}`}
          >
            {scan.repository.full_name.split("/").pop()}
          </a>
          <span className="block mt-1 truncate text-[15px] text-muted-foreground">{details.join(" · ")}</span>
          {scan.status === "awaiting_approval" && (
            <span className="relative z-10 flex flex-wrap gap-2 mt-3">
              <button
                type="button"
                className={buttonClass("primary", "sm")}
                disabled={pending !== null}
                onClick={onApprove}
              >
                {pending === "approve" ? "Approving..." : "Approve"}
              </button>
              <button
                type="button"
                className={buttonClass("outline", "sm")}
                disabled={pending !== null}
                onClick={onDeny}
              >
                {pending === "deny" ? "Denying..." : "Deny"}
              </button>
            </span>
          )}
        </span>
        <ArrowRight className="shrink-0 w-5 h-5 text-muted-foreground" />
      </div>
    </li>
  );
}

/* ---- the list --------------------------------------------------------------- */

/** Every check, newest first, refreshed every few seconds. */
export default function ChecksView() {
  const { data, setData, error, setError, loading } = usePolled(fetchScans, "Could not load scans");
  const scans = data ?? [];

  const [approvingId, setApprovingId] = useState<number | null>(null);
  const [denyingId, setDenyingId] = useState<number | null>(null);
  const [toDeny, setToDeny] = useState<ScanRow | null>(null);
  const [denyFailure, setDenyFailure] = useState<string | null>(null);

  /** Swaps one check in the list without waiting for the next refresh. */
  const patchScan = (id: number, change: (scan: ScanRow) => ScanRow) =>
    setData((list) => (list ?? []).map((scan) => (scan.id === id ? change(scan) : scan)));

  const approve = async (id: number) => {
    setApprovingId(id);
    setError(null);
    try {
      await api.post(`scans/${id}/approve`, {});
      patchScan(id, (scan) => ({ ...scan, status: "queued" }));
    } catch (problem) {
      setError(messageOf(problem, "Could not approve the scan"));
    } finally {
      setApprovingId(null);
    }
  };

  const deny = async (reason: string) => {
    if (toDeny === null) return;
    const { id } = toDeny;
    setDenyingId(id);
    setDenyFailure(null);
    try {
      const denied = await api.post<ScanRow>(`scans/${id}/deny`, { reason });
      patchScan(id, () => denied);
      setToDeny(null);
    } catch (problem) {
      setDenyFailure(messageOf(problem, "Could not deny the scan"));
    } finally {
      setDenyingId(null);
    }
  };

  const askToDeny = (scan: ScanRow) => {
    setDenyFailure(null);
    setToDeny(scan);
  };

  const closeDenyDialog = () => {
    // Stays open until the request that is underway has finished.
    if (denyingId !== null) return;
    setToDeny(null);
    setDenyFailure(null);
  };

  const pendingFor = (id: number): Decision | null => {
    if (approvingId === id) return "approve";
    return denyingId === id ? "deny" : null;
  };

  return (
    <div>
      <PageHeader title="Checks" />

      {error && (
        <div className="mt-5">
          <Notice>{error}</Notice>
        </div>
      )}
      {loading && (
        <div className="mt-10">
          <LoadingLine>Loading...</LoadingLine>
        </div>
      )}

      <ul className="grid gap-4 mt-10">
        {scans.map((scan) => (
          <CheckRow
            key={scan.id}
            scan={scan}
            pending={pendingFor(scan.id)}
            onApprove={() => void approve(scan.id)}
            onDeny={() => askToDeny(scan)}
          />
        ))}
      </ul>

      {!loading && scans.length === 0 && (
        <div className="px-6 py-7 bg-[var(--tg-blush)] rounded-3xl sm:px-9">
          <Mascot size={112}>No checks yet. Start one on the Apps page.</Mascot>
        </div>
      )}

      <DenyScanModal
        open={toDeny !== null}
        busy={denyingId !== null}
        error={denyFailure}
        scanLabel={`scan #${toDeny?.id ?? ""}`}
        onClose={closeDenyDialog}
        onConfirm={(reason) => void deny(reason)}
      />
    </div>
  );
}
