import { createHmac, timingSafeEqual } from "node:crypto";
import { cookies } from "next/headers";
import { redirect } from "next/navigation";

/**
 * Who is using the dashboard.
 *
 * A session is a signed cookie: base64url(JSON of the user) + "." + HMAC of
 * that text. Nothing is stored on the server.
 */

export const SESSION_COOKIE = "tessera_session";

/** The cookie lives for a week. */
const WEEK_IN_SECONDS = 7 * 24 * 60 * 60;

const LOOPBACK_HOSTS = ["localhost", "127.0.0.1", "[::1]"];

export type SessionUser = {
  githubId: number;
  login: string;
  name: string | null;
  avatarUrl: string | null;
  /** Set only for the built-in user of local mode (no account, no sign-in). */
  local?: boolean;
};

const env = (name: string): string => process.env[name] ?? "";

/* ---- modes ---------------------------------------------------------- */

function servedFromLoopback(): boolean {
  let hostname: string;
  try {
    hostname = new URL(env("DASHBOARD_URL")).hostname;
  } catch {
    return false;
  }
  return LOOPBACK_HOSTS.includes(hostname);
}

/**
 * Local mode means one person scanning folders on their own machine, so the
 * dashboard skips sign-in. The flag has to be set on purpose, and outside
 * development the dashboard address must be a loopback one as well.
 */
export function localModeEnabled(): boolean {
  if (env("TESSERA_LOCAL_MODE") !== "true") return false;
  if (process.env.NODE_ENV !== "production") return true;
  return servedFromLoopback();
}

/** Development-only shortcut: a demo session without going through GitHub. */
export function demoLoginEnabled(): boolean {
  if (process.env.NODE_ENV === "production") return false;
  return env("TESSERA_DEMO_LOGIN") === "true" && env("AUTH_SECRET") !== "";
}

export function githubLoginConfigured(): boolean {
  return ["GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET", "AUTH_SECRET"].every(
    (name) => env(name) !== "",
  );
}

/* ---- token ---------------------------------------------------------- */

function sign(text: string, key: string): string {
  return createHmac("sha256", key).update(text).digest("base64url");
}

export function createSessionToken(user: SessionUser): string {
  const key = env("AUTH_SECRET");
  if (key === "") {
    throw new Error("AUTH_SECRET is not configured");
  }
  const encoded = Buffer.from(JSON.stringify(user)).toString("base64url");
  return [encoded, sign(encoded, key)].join(".");
}

/** Constant-time comparison of two signatures. */
function sameSignature(given: string, wanted: string): boolean {
  const a = Buffer.from(given);
  const b = Buffer.from(wanted);
  return a.length === b.length && timingSafeEqual(a, b);
}

/** Keeps only the known fields of a decoded payload, or rejects it. */
function toUser(data: unknown): SessionUser | null {
  if (!data) return null;
  const fields = data as Record<string, unknown>;
  if (typeof fields.githubId !== "number" || typeof fields.login !== "string") {
    return null;
  }
  const text = (value: unknown) => (typeof value === "string" ? value : null);
  return {
    githubId: fields.githubId,
    login: fields.login,
    name: text(fields.name),
    avatarUrl: text(fields.avatarUrl),
  };
}

export function verifySessionToken(token: string | undefined): SessionUser | null {
  const key = env("AUTH_SECRET");
  if (!token || key === "") return null;

  const [encoded, mac] = token.split(".");
  if (!encoded || !mac) return null;
  if (!sameSignature(mac, sign(encoded, key))) return null;

  try {
    return toUser(JSON.parse(Buffer.from(encoded, "base64url").toString("utf8")));
  } catch {
    return null;
  }
}

export function sessionCookieOptions() {
  return {
    path: "/",
    maxAge: WEEK_IN_SECONDS,
    httpOnly: true,
    secure: env("DASHBOARD_URL").startsWith("https://"),
    sameSite: "lax" as const,
  };
}

/* ---- current user --------------------------------------------------- */

const LOCAL_WORKSPACE_USER: SessionUser = {
  githubId: 0,
  login: "local",
  name: "Local workspace",
  avatarUrl: null,
  local: true,
};

export async function getSession(): Promise<SessionUser | null> {
  if (localModeEnabled()) return LOCAL_WORKSPACE_USER;
  const jar = await cookies();
  return verifySessionToken(jar.get(SESSION_COOKIE)?.value);
}

/** For pages: the signed-in user, or a redirect to the sign-in page. */
export async function requireSession(): Promise<SessionUser> {
  const current = await getSession();
  return current ?? redirect("/login");
}

/**
 * Public address of the dashboard without a trailing slash. The configured
 * DASHBOARD_URL wins; the origin of the incoming request is the fallback.
 */
export function dashboardOrigin(requestOrigin: string): string {
  return (process.env.DASHBOARD_URL ?? requestOrigin).replace(/\/$/, "");
}
