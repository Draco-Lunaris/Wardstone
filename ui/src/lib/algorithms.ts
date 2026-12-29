// The algorithm registry as the server publishes it
// (`GET /api/v1/algorithms`, any authenticated actor). The UI never
// hard-codes a classification: the server's registry is the one source,
// so a key id is always shown with the status the server reports.

import { useEffect, useState } from "react";

import { apiFetch } from "./api";

export type AlgorithmStatus = "recommended" | "acceptable" | "deprecated" | "refused";

export interface Algorithm {
  id: string;
  status: AlgorithmStatus;
  deprecated_after: number | null;
  leaf: boolean;
  ca: boolean;
  pq: boolean;
}

// The registry is static for a server version: one fetch per page load,
// shared by every chip on screen. A failed fetch is not cached.
let cache: Promise<Algorithm[]> | null = null;

export function fetchAlgorithms(): Promise<Algorithm[]> {
  if (cache === null) {
    cache = apiFetch<Algorithm[]>("/api/v1/algorithms").catch((error) => {
      cache = null;
      throw error;
    });
  }
  return cache;
}

/** Test seam: forget the cached registry. */
export function resetAlgorithmsCache(): void {
  cache = null;
}

/** The human wording of a status: "deprecated after 2030", "recommended". */
export function statusText(algorithm: Pick<Algorithm, "status" | "deprecated_after">): string {
  if (algorithm.status === "deprecated" && algorithm.deprecated_after != null) {
    return `deprecated after ${algorithm.deprecated_after}`;
  }
  return algorithm.status;
}

/** The registry, or `null` while loading; `"unavailable"` once a fetch
 * failed (the chip then says so rather than guess a status). */
export function useAlgorithms(): Algorithm[] | null | "unavailable" {
  const [state, setState] = useState<Algorithm[] | null | "unavailable">(null);
  useEffect(() => {
    let cancelled = false;
    fetchAlgorithms()
      .then((rows) => {
        if (!cancelled) setState(rows);
      })
      .catch(() => {
        if (!cancelled) setState("unavailable");
      });
    return () => {
      cancelled = true;
    };
  }, []);
  return state;
}
