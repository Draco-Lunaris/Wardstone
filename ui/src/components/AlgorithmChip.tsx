// A key algorithm id with its registry status: the id never renders bare.

import { statusText, useAlgorithms } from "../lib/algorithms";

const STATUS_CLASS: Record<string, string> = {
  recommended: "status-active",
  acceptable: "status-active",
  deprecated: "status-muted",
  refused: "status-revoked",
};

export default function AlgorithmChip({ id }: { id: string }) {
  const registry = useAlgorithms();
  if (registry === null) {
    return <span className="status-badge status-muted">{id}</span>;
  }
  const entry = registry === "unavailable" ? undefined : registry.find((row) => row.id === id);
  if (!entry) {
    return <span className="status-badge status-muted">{id} · status unavailable</span>;
  }
  return (
    <span className={`status-badge ${STATUS_CLASS[entry.status] ?? "status-muted"}`}>
      {id} · {statusText(entry)}
    </span>
  );
}
