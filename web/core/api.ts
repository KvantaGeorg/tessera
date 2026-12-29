/** Browser-side client for the engine, reached through the /api/engine proxy. */

export class ApiError extends Error {
  constructor(
    message: string,
    public status: number,
  ) {
    super(message);
  }
}

type Verb = "GET" | "POST" | "PUT" | "PATCH";

/** FastAPI wraps errors as {"detail": ...}; anything else is shown as it came. */
function readFailure(raw: string): string {
  try {
    const parsed = JSON.parse(raw) as { detail?: string };
    return parsed.detail ?? raw;
  } catch {
    return raw;
  }
}

async function call<T>(verb: Verb, path: string, payload?: unknown): Promise<T> {
  const url = "/api/engine/" + path.replace(/^\//, "");
  const options: RequestInit = {
    cache: "no-store",
    headers: { "Content-Type": "application/json" },
  };
  if (verb !== "GET") {
    options.method = verb;
    options.body = JSON.stringify(payload);
  }

  const reply = await fetch(url, options);
  const raw = await reply.text();
  if (reply.ok) {
    return (raw ? JSON.parse(raw) : undefined) as T;
  }
  throw new ApiError(
    readFailure(raw) || `Request failed with ${reply.status}`,
    reply.status,
  );
}

export const api = {
  get<T>(path: string) {
    return call<T>("GET", path);
  },
  post<T>(path: string, body: unknown) {
    return call<T>("POST", path, body);
  },
  put<T>(path: string, body: unknown) {
    return call<T>("PUT", path, body);
  },
  patch<T>(path: string, body: unknown) {
    return call<T>("PATCH", path, body);
  },
};
