/** Small text formatters shared by the dashboard screens. */

type Text = string | null | undefined;

const dateTime = new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "short" });

export function formatDate(value: Text): string {
  return value ? dateTime.format(new Date(value)) : "not available";
}

/** Commit ids are cut to their first 12 characters. */
export function shortSha(value: Text): string {
  if (!value) return "unknown";
  return value.slice(0, 12);
}

export function formatDuration(start: string | null, finish: string | null): string {
  if (!start || !finish) return "in progress";
  const elapsedMs = Date.parse(finish) - Date.parse(start);
  const total = Math.max(0, Math.round(elapsedMs / 1000));
  const minutes = Math.floor(total / 60);
  const rest = total % 60;
  return minutes === 0 ? `${rest}s` : `${minutes}m ${rest}s`;
}

/** Looks a key up in a label table without tripping over inherited keys. */
function lookup(table: Record<string, string>, key: Text): string | undefined {
  return key && Object.hasOwn(table, key) ? table[key] : undefined;
}

const TARGETED_PROFILES = {
  ssrf: "SSRF",
  sqli: "SQL injection",
  cmdi: "Command injection",
  xss: "XSS",
  traversal: "Path traversal",
};

const PROFILE_NAMES: Record<string, string> = {
  full: "Full check",
  code: "Code only",
  dast: "Running app only",
  demo: "Demo check",
  ...Object.fromEntries(
    Object.entries(TARGETED_PROFILES).map(([key, name]) => [`targeted:${key}`, `${name} only`]),
  ),
};

export function scanProfileLabel(profile: Text): string {
  if (!profile) return "Unknown check";
  return lookup(PROFILE_NAMES, profile) ?? profile;
}

const TRIGGER_NAMES: Record<string, string> = {
  push: "Automatic",
  manual: "Manual",
  pull_request: "Pull request",
};

export function triggerLabel(trigger: Text): string {
  return lookup(TRIGGER_NAMES, trigger) ?? (trigger || "Unknown");
}

/** Where a check ran: the branch, prefixed by the pull request when there is one. */
export function refLabel(branch: Text, pullRequestNumber: number | null | undefined): string {
  if (!pullRequestNumber) {
    return branch || "branch not recorded";
  }
  const pull = `PR #${pullRequestNumber}`;
  return branch ? `${pull} / ${branch}` : pull;
}

const TOOL_NAMES: Record<string, string> = {
  gitleaks: "Secret check",
  semgrep: "Code analysis",
  trivy: "Dependency check",
  zap: "Running app check",
  "tessera-dast": "Running app check",
  "tessera-attack": "Attack test",
};

export function sourceLabel(tool: Text): string {
  return lookup(TOOL_NAMES, tool) ?? "Security check";
}

const CATEGORY_NAMES: Record<string, string> = {
  exploit: "Proven exploit",
  code: "Code weakness",
  secret: "Exposed secret",
  dependency: "Vulnerable dependency",
  runtime: "Runtime issue",
  hardening: "Hardening tip",
};

export function categoryLabel(category: Text): string {
  return lookup(CATEGORY_NAMES, category) ?? "Security issue";
}
