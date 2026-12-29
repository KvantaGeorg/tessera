import { ENGINE_URL, engineTokenHeader, relay, unauthenticated } from "@/core/engine";
import { getSession } from "@/core/session";

export const dynamic = "force-dynamic";

const AGENT_SETTINGS = `${ENGINE_URL}/api/settings/agent`;

/** Sends one request to the engine's agent settings, for signed-in users only. */
async function agentSettings(method: "GET" | "PUT", readBody?: () => Promise<string>) {
  const user = await getSession();
  if (user === null) {
    return unauthenticated();
  }
  const upstream = await fetch(AGENT_SETTINGS, {
    method,
    body: await readBody?.(),
    cache: "no-store",
    headers: { "Content-Type": "application/json", ...engineTokenHeader() },
  });
  return relay(upstream);
}

export function GET() {
  return agentSettings("GET");
}

export function PUT(request: Request) {
  // The body is read only after the session check has passed.
  return agentSettings("PUT", () => request.text());
}
