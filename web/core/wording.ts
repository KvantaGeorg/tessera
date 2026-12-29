import type { Issue } from "@/ui/findings/IssueList";

/**
 * Everyday wording for proven weaknesses, used where the reader is the owner
 * of the app rather than its developer.
 */

type Wording = {
  /** CWE numbers that belong to this kind of weakness. */
  cwe: number[];
  headline: string;
  impact: string;
  /** One sentence on how the weakness was demonstrated. */
  proof: string;
  /** One sentence on what the developer has to change. */
  fix: string;
};

/** Listed from most to least damaging; provenHoles() reports in this order. */
const CATALOG = {
  cmdi: {
    cwe: [78, 77],
    headline: "Someone can run commands on your server",
    impact: "An attacker could take full control of the server, its data and its passwords.",
    proof: "We asked your server to run a harmless test command. It ran it.",
    fix: "Never pass user input to a shell command; use a fixed list of allowed values.",
  },
  sqli: {
    cwe: [89],
    headline: "Attackers can read or change your database",
    impact: "Customer data could be stolen, changed or deleted.",
    proof: "We asked your database a trick question. It answered with data it should not have.",
    fix: "Use parameterized database queries instead of building SQL from text.",
  },
  ssti: {
    cwe: [1336],
    headline: "Attackers can run code through your page templates",
    impact: "An attacker could read server data or run commands with the app's permissions.",
    proof: "We sent a template expression. Your server calculated it and sent back the result.",
    fix: "Never render user input as a template; pass it as data to a fixed template.",
  },
  ssrf: {
    cwe: [918],
    headline: "Your server can be tricked into reaching private systems",
    impact: "Internal services and cloud access keys could be exposed.",
    proof: "We gave your server a link to our own test server. Your server visited it.",
    fix: "Only allow requests to an approved list of addresses and block internal ones.",
  },
  traversal: {
    cwe: [22, 23],
    headline: "Attackers can read private files on your server",
    impact: "Configuration files and passwords stored on the server could leak.",
    proof: "We asked for a private system file. Your server sent it back.",
    fix: "Only serve files from one allowed folder and reject paths with '..'.",
  },
  xss: {
    cwe: [79, 80],
    headline: "Attackers can inject fake content into your site",
    impact: "Visitors could be shown fake pages or have their accounts taken over.",
    proof: "We sent a harmless test tag. Your page showed it as if it were real content.",
    fix: "Escape user input before showing it on a page.",
  },
  open_redirect: {
    cwe: [601],
    headline: "Attackers can send your visitors to a fake site",
    impact: "A trusted link on your domain could land users on a phishing page.",
    proof: "We gave a link parameter an outside address. Your app redirected us there.",
    fix: "Redirect only to a fixed list of internal routes, not to a URL from the request.",
  },
  crlf: {
    cwe: [93],
    headline: "Attackers can add their own headers to your responses",
    impact:
      "Responses could be split, cookies poisoned, or content injected into other users' pages.",
    proof: "We put a line break in a value. Your app added our header to its own response.",
    fix: "Reject line breaks in values that are written into response headers.",
  },
} satisfies Record<string, Wording>;

export type Family = keyof typeof CATALOG;

const WORST_FIRST = Object.keys(CATALOG) as Family[];

/** Builds a per-family table out of one column of the catalog. */
function column<T>(pick: (entry: Wording) => T): Record<Family, T> {
  const table = {} as Record<Family, T>;
  for (const name of WORST_FIRST) {
    table[name] = pick(CATALOG[name]);
  }
  return table;
}

export const FAMILY_TEXT = column(({ headline, impact }) => ({ headline, impact }));
export const PROOF_SENTENCE = column((entry) => entry.proof);
export const FIX_SENTENCE = column((entry) => entry.fix);

export function familyFromCwe(cwe: string | null | undefined): Family | null {
  const digits = /CWE-?(\d+)/i.exec(cwe ?? "")?.[1];
  if (!digits) return null;
  // Compared as text so that "CWE-089" does not pass for 89.
  return WORST_FIRST.find((name) => CATALOG[name].cwe.some((n) => String(n) === digits)) ?? null;
}

export function family(issue: Issue): Family | null {
  return familyFromCwe(issue.cwe);
}

/** Still needs attention: not fixed, and more than a hardening tip. */
export function isOpen(issue: Issue): boolean {
  if (issue.category === "hardening") return false;
  return ["open", "reopened"].includes(issue.status);
}

export function timeAgo(iso: string | null | undefined): string {
  if (!iso) return "never";
  const elapsedSeconds = Math.max(0, Date.now() - Date.parse(iso)) / 1000;
  if (elapsedSeconds < 90) return "just now";
  const minutes = Math.round(elapsedSeconds / 60);
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  return hours < 36 ? `${hours} h ago` : `${Math.round(hours / 24)} days ago`;
}

export type Hole = {
  family: Family;
  headline: string;
  impact: string;
  proof: string;
  fix: string;
  places: string[];
  findingId: number;
  issues: Issue[];
};

/** Proven issues that are still open, grouped by family, most damaging first. */
export function provenHoles(issues: Issue[]): Hole[] {
  const holes: Hole[] = [];
  for (const name of WORST_FIRST) {
    const group = issues
      .filter((issue) => issue.proven && isOpen(issue) && family(issue) === name)
      .sort((left, right) => right.priority.score - left.priority.score);
    if (group.length === 0) continue;

    const firstPlaces = group.map((issue) => issue.locations[0]).filter(Boolean);
    const { cwe: _cwe, ...text } = CATALOG[name];
    holes.push({
      family: name,
      ...text,
      places: Array.from(new Set(firstPlaces)),
      findingId: group[0].primary_finding_id,
      issues: group,
    });
  }
  return holes;
}
