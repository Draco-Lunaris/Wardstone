// The algorithm chip: a key id never shows without its registry status.

import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { resetAlgorithmsCache } from "../lib/algorithms";
import { ALGORITHMS, jsonResponse, stubRoutes } from "../test-helpers";
import AlgorithmChip from "./AlgorithmChip";

afterEach(() => {
  cleanup();
  resetAlgorithmsCache();
  vi.unstubAllGlobals();
});

describe("AlgorithmChip", () => {
  it('renders "deprecated after 2030" for rsa2048', async () => {
    stubRoutes([["GET /api/v1/algorithms", () => jsonResponse(200, ALGORITHMS)]]);
    render(<AlgorithmChip id="rsa2048" />);
    expect(await screen.findByText(/deprecated after 2030/)).toBeTruthy();
    expect(screen.getByText(/rsa2048/)).toBeTruthy();
  });

  it("still shows the id, flagged status unavailable, when the registry cannot load", async () => {
    stubRoutes([["GET /api/v1/algorithms", () => jsonResponse(500, { code: "internal" })]]);
    render(<AlgorithmChip id="ed25519" />);
    expect(await screen.findByText(/status unavailable/)).toBeTruthy();
    expect(screen.getByText(/ed25519/)).toBeTruthy();
  });
});
