import { NextResponse, type NextRequest } from "next/server";

import {
  SESSION_COOKIE,
  createSessionToken,
  dashboardOrigin,
  sessionCookieOptions,
} from "@/core/session";

export const dynamic = "force-dynamic";

const STATE_COOKIE = "tessera_oauth_state";

type GithubProfile = {
  id: number;
  login: string;
  name?: string | null;
  avatar_url?: string | null;
};

/** Trades the one-time code for an access token; null when GitHub refuses. */
async function exchangeCode(
  code: string,
  app: { id: string; secret: string },
  redirectUri: string,
): Promise<string | null> {
  const reply = await fetch("https://github.com/login/oauth/access_token", {
    method: "POST",
    cache: "no-store",
    headers: { Accept: "application/json", "Content-Type": "application/json" },
    body: JSON.stringify({
      client_id: app.id,
      client_secret: app.secret,
      code,
      redirect_uri: redirectUri,
    }),
  });
  const data = (await reply.json()) as { access_token?: string };
  return reply.ok && data.access_token ? data.access_token : null;
}

/** Reads the account the token belongs to; null when the request fails. */
async function fetchProfile(accessToken: string): Promise<GithubProfile | null> {
  const reply = await fetch("https://api.github.com/user", {
    cache: "no-store",
    headers: {
      Accept: "application/vnd.github+json",
      Authorization: `Bearer ${accessToken}`,
    },
  });
  return reply.ok ? ((await reply.json()) as GithubProfile) : null;
}

/** Step two of GitHub sign-in: check the state, then start a session. */
export async function GET(request: NextRequest) {
  const origin = dashboardOrigin(request.nextUrl.origin);
  const backToLogin = (reason: string) =>
    NextResponse.redirect(new URL(`/login?error=${reason}`, origin));

  // The state we get back must be the one we stored before leaving for GitHub.
  const query = request.nextUrl.searchParams;
  const code = query.get("code");
  const returnedState = query.get("state");
  const storedState = request.cookies.get(STATE_COOKIE)?.value;
  if (!code || !returnedState || !storedState || returnedState !== storedState) {
    return backToLogin("state_mismatch");
  }

  const app = {
    id: process.env.GITHUB_CLIENT_ID ?? "",
    secret: process.env.GITHUB_CLIENT_SECRET ?? "",
  };
  if (!app.id || !app.secret) {
    return backToLogin("oauth_not_configured");
  }

  const accessToken = await exchangeCode(code, app, `${origin}/api/auth/callback`);
  if (!accessToken) {
    return backToLogin("token_exchange_failed");
  }

  const profile = await fetchProfile(accessToken);
  if (!profile) {
    return backToLogin("user_fetch_failed");
  }

  const session = createSessionToken({
    githubId: profile.id,
    login: profile.login,
    name: profile.name ?? null,
    avatarUrl: profile.avatar_url ?? null,
  });
  const reply = NextResponse.redirect(new URL("/apps", origin));
  reply.cookies.set(SESSION_COOKIE, session, sessionCookieOptions());
  reply.cookies.delete(STATE_COOKIE);
  return reply;
}
