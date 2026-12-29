import { NextResponse, type NextRequest } from "next/server";

import {
  SESSION_COOKIE,
  createSessionToken,
  demoLoginEnabled,
  sessionCookieOptions,
  type SessionUser,
} from "@/core/session";

export const dynamic = "force-dynamic";

const DEMO_USER: SessionUser = {
  githubId: 0,
  login: "offline-demo",
  name: "Offline demo",
  avatarUrl: null,
};

/** Starts the demo session; the route does not exist unless demo login is on. */
export function POST(request: NextRequest) {
  if (!demoLoginEnabled()) {
    return NextResponse.json({ detail: "Not found" }, { status: 404 });
  }
  // 303 so the browser follows the form POST with a GET.
  const reply = NextResponse.redirect(new URL("/apps", request.nextUrl.origin), 303);
  reply.cookies.set(SESSION_COOKIE, createSessionToken(DEMO_USER), sessionCookieOptions());
  return reply;
}
