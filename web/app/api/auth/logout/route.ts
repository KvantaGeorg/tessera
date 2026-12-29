import { NextResponse, type NextRequest } from "next/server";

import { SESSION_COOKIE, dashboardOrigin } from "@/core/session";

export const dynamic = "force-dynamic";

/** Signing out is just dropping the session cookie. */
export function GET(request: NextRequest) {
  const loginPage = new URL("/login", dashboardOrigin(request.nextUrl.origin));
  const reply = NextResponse.redirect(loginPage);
  reply.cookies.delete(SESSION_COOKIE);
  return reply;
}
