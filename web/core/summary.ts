import type { Issue } from "@/ui/findings/IssueList";

/* Plain-language words for what a check found, used by the mascot and the fix list. */

type Category = Issue["category"];

export const CATEGORY_ORDER: Category[] = ["exploit", "secret", "code", "dependency", "runtime", "hardening"];

export const CATEGORY_PLAIN: Record<Category, { heading: string; one: string; many: string }> = {
  exploit: { heading: "Attacks that worked", one: "attack that worked", many: "attacks that worked" },
  secret: { heading: "Leaked keys and passwords", one: "leaked key or password", many: "leaked keys or passwords" },
  code: { heading: "Unsafe code", one: "piece of unsafe code", many: "pieces of unsafe code" },
  dependency: { heading: "Packages with known holes", one: "package with known holes", many: "packages with known holes" },
  runtime: { heading: "Problems in the running app", one: "problem in the running app", many: "problems in the running app" },
  hardening: { heading: "Small hardening tips", one: "small hardening tip", many: "small hardening tips" },
};

const OPEN = new Set(["open", "reopened"]);
const SERIOUS = new Set(["critical", "high"]);

/** Scanner titles are often a full sentence; keep the part that names the problem. */
export function plainTitle(title: string): string {
  const clean = title.trim().replace(/\.$/, "");
  if (clean.length <= 80) return clean;
  const cut = clean.search(/[,.:;] /);
  return cut >= 20 ? clean.slice(0, cut) : clean;
}

function joinWords(parts: string[]): string {
  if (parts.length <= 1) return parts.join("");
  return `${parts.slice(0, -1).join(", ")} and ${parts.at(-1)}`;
}

export type Summary = {
  total: number;
  serious: number;
  /** For example "4 leaked keys or passwords, 1 piece of unsafe code and 1 package with known holes". */
  breakdown: string;
  first: Issue | null;
};

export function summarize(issues: Issue[]): Summary {
  const open = issues.filter((issue) => issue.category !== "hardening" && OPEN.has(issue.status));
  const parts = CATEGORY_ORDER.map((category) => {
    const count = open.filter((issue) => issue.category === category).length;
    if (!count) return null;
    const words = CATEGORY_PLAIN[category];
    return `${count} ${count === 1 ? words.one : words.many}`;
  }).filter((part): part is string => part !== null);
  return {
    total: open.length,
    serious: open.filter((issue) => issue.proven || SERIOUS.has(issue.severity)).length,
    breakdown: joinWords(parts),
    first: [...open].sort((a, b) => (b.priority?.score ?? 0) - (a.priority?.score ?? 0))[0] ?? null,
  };
}

export function things(count: number): string {
  return count === 1 ? "1 thing" : `${count} things`;
}
