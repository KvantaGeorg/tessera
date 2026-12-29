import type { NextRequest } from "next/server";

import { ENGINE_URL, engineTokenHeader, relay, unauthenticated } from "@/core/engine";
import { getSession } from "@/core/session";

export const dynamic = "force-dynamic";

type RouteArgs = { params: Promise<{ path: string[] }> };

/**
 * Authenticated pass-through to the engine API: /api/engine/a/b?x=1 becomes
 * <engine>/api/a/b?x=1. Only signed-in users get through.
 */
async function proxy(request: NextRequest, { params }: RouteArgs) {
  if (!(await getSession())) {
    return unauthenticated();
  }

  const segments = (await params).path;
  const upstream = new URL(ENGINE_URL.replace(/\/$/, "") + "/api/" + segments.join("/"));
  upstream.search = request.nextUrl.search;

  const hasBody = request.method !== "GET";
  return relay(
    await fetch(upstream, {
      method: request.method,
      cache: "no-store",
      headers: {
        Accept: "application/json",
        ...engineTokenHeader(),
        ...(hasBody ? { "Content-Type": "application/json" } : {}),
      },
      body: hasBody ? await request.text() : undefined,
    }),
  );
}

export { proxy as GET, proxy as POST, proxy as PUT, proxy as PATCH };
