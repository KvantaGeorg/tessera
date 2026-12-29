/** The coloured pill that says where a check currently stands. */

type Tone = "quiet" | "working" | "good" | "bad";

const TONE_CLASS: Record<Tone, string> = {
  quiet: "bg-secondary text-muted-foreground border-border",
  working: "bg-background text-foreground border-border",
  good: "bg-success-soft text-success-text border-success-border/50",
  bad: "bg-danger-soft text-danger-text border-danger-text/20",
};

/** Every status the engine reports: its tone and, where it has one, a friendlier name. */
const STATUSES: Record<string, [tone: Tone, label?: string]> = {
  // not started, or stopped without a result
  queued: ["quiet", "Waiting"],
  awaiting_approval: ["quiet", "Awaiting approval"],
  denied: ["quiet", "Denied"],
  canceled: ["quiet", "Canceled"],
  // steps of a check that is underway
  checking_out: ["working", "Preparing code"],
  indexing: ["working", "Reading code"],
  scanning_code: ["working", "Checking code"],
  building_app: ["working", "Starting app"],
  launching_app: ["working", "Starting app"],
  scanning_runtime: ["working", "Testing running app"],
  normalizing_results: ["working", "Summarizing"],
  publishing_results: ["working", "Publishing"],
  running: ["working"],
  // finished
  passed: ["good", "Clean"],
  complete: ["good", "Complete"],
  failed: ["bad", "Action needed"],
  error: ["bad", "Could not finish"],
};

export function ScanStatus({ status }: { status: string }) {
  const [tone, label] = Object.hasOwn(STATUSES, status) ? STATUSES[status] : (["quiet"] as const);
  const text = label ?? status.replaceAll("_", " ");
  const pill = `inline-flex gap-1.5 items-center px-2.5 py-1 border rounded-full text-[12px] font-semibold capitalize whitespace-nowrap ${TONE_CLASS[tone]}`;

  return (
    <span className={pill}>
      {tone === "working" && <span className="w-1.5 h-1.5 rounded-full bg-foreground animate-pulse" />}
      {text}
    </span>
  );
}
