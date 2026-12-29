import { randomUUID } from "node:crypto";
import { NextResponse, type NextRequest } from "next/server";

import { dashboardOrigin, githubLoginConfigured } from "@/core/session";

export const dynamic = "force-dynamic";

/** Short-lived cookie that the callback compares with the returned state. */
const STATE_COOKIE = "tessera_oauth_state";
const TEN_MINUTES = 600;

/** Step one of GitHub sign-in: remember a random state and go to GitHub. */
export function GET(request: NextRequest) {
  const origin = dashboardOrigin(request.nextUrl.origin);
  if (!githubLoginConfigured()) {
    return NextResponse.redirect(new URL("/login?error=oauth_not_configured", origin));
  }

  const state = randomUUID();
  const github = new URL("https://github.com/login/oauth/authorize");
  const query: Record<string, string> = {
    client_id: process.env.GITHUB_CLIENT_ID ?? "",
    redirect_uri: origin + "/api/auth/callback",
    scope: "read:user",
    state,
  };
  for (const [key, value] of Object.entries(query)) {
    github.searchParams.set(key, value);
  }

  const reply = NextResponse.redirect(github);
  reply.cookies.set(STATE_COOKIE, state, {
    path: "/",
    maxAge: TEN_MINUTES,
    httpOnly: true,
    secure: origin.startsWith("https://"),
    sameSite: "lax",
  });
  return reply;
}
