// Shared fetch-mock helpers for the page tests that need several routes.

import { vi } from "vitest";

export function jsonResponse(status: number, body: unknown) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

/** A fetch mock dispatching on `${method} ${url}`. Route entries are
 * FACTORIES — a Response body is readable exactly once, so every call
 * builds a fresh one. */
export function stubRoutes(routes: Array<[string, () => Response]>) {
  const mock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : String(input);
    const method = (init?.method ?? "GET").toUpperCase();
    const hit = routes.find(([route]) => route === `${method} ${url}`);
    if (!hit) throw new Error(`no mock route for ${method} ${url}`);
    return hit[1]();
  });
  vi.stubGlobal("fetch", mock);
  return mock;
}

/** The registry rows the chip tests share. */
export const ALGORITHMS = [
  {
    id: "rsa2048",
    status: "deprecated",
    deprecated_after: 2030,
    leaf: true,
    ca: true,
    pq: false,
  },
  {
    id: "ed25519",
    status: "deprecated",
    deprecated_after: 2030,
    leaf: true,
    ca: true,
    pq: false,
  },
];
