/** Server-side helpers shared by the route handlers that talk to the engine. */

export const ENGINE_URL = process.env.TESSERA_ENGINE_URL ?? "http://localhost:8000";

/** The shared secret the engine expects from the dashboard, when one is set. */
export function engineTokenHeader(): Record<string, string> {
  const token = process.env.TESSERA_SETTINGS_TOKEN ?? "";
  return token ? { "X-Tessera-Settings-Token": token } : {};
}

export function unauthenticated(): Response {
  return Response.json({ detail: "Authentication required" }, { status: 401 });
}

/** Hands the engine's answer back unchanged: same status, same content type. */
export async function relay(upstream: Response): Promise<Response> {
  return new Response(await upstream.text(), {
    status: upstream.status,
    headers: {
      "Content-Type": upstream.headers.get("content-type") ?? "application/json",
    },
  });
}
