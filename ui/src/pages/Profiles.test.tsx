// The Profiles page: the inactive badge, the issuing CA, the key chip.

import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { resetAlgorithmsCache } from "../lib/algorithms";
import { ALGORITHMS, jsonResponse, stubRoutes } from "../test-helpers";
import Profiles from "./Profiles";

vi.mock("../lib/auth", () => ({
  useAuthState: () => ({
    status: "authenticated",
    me: { actor_id: "op", tenant_id: "t", capabilities: ["read_profiles", "read_cas"] },
  }),
}));

const CA_ID = "11111111-1111-4111-8111-0000000000aa";
const PROFILE_ID = "22222222-2222-4222-8222-0000000000bb";

const PROFILE = {
  id: PROFILE_ID,
  tenant_id: "t",
  name: "legacy-rsa",
  description: null,
  active: false,
  key_status: null,
  chain_weakest: null,
  current_revision: null,
  created_at: "2026-12-01T00:00:00Z",
};

afterEach(() => {
  cleanup();
  resetAlgorithmsCache();
  vi.unstubAllGlobals();
});

describe("Profiles", () => {
  it("shows the issuing CA and an inactive badge", async () => {
    stubRoutes([
      ["GET /api/v1/algorithms", () => jsonResponse(200, ALGORITHMS)],
      ["GET /api/v1/profiles", () => jsonResponse(200, [PROFILE])],
      [
        `GET /api/v1/profiles/${PROFILE_ID}`,
        () =>
          jsonResponse(200, {
            ...PROFILE,
            key_status: "deprecated",
            chain_weakest: "deprecated",
            current_revision: {
              id: "r1",
              profile_id: PROFILE_ID,
              issuing_ca_id: CA_ID,
              revision: 1,
              name: "legacy-rsa",
              key_type: "rsa2048",
              key_usages: ["digital_signature"],
              eku: ["server_auth"],
              lifetime_days: 30,
              san_patterns: ["a.test"],
              created_at: "2026-12-01T00:00:00Z",
            },
          }),
      ],
      [
        "GET /api/v1/cas",
        () =>
          jsonResponse(200, [
            {
              id: CA_ID,
              tenant_id: "t",
              name: "Home Root",
              subject: "Home Root",
              is_root: true,
              parent_id: null,
              key_type: "ed25519",
              key_status: "deprecated",
              chain_weakest: "deprecated",
              advisory: null,
              not_before: "2026-01-01T00:00:00Z",
              not_after: "2030-01-01T00:00:00Z",
              cert_pem: "",
              created_at: "2026-01-01T00:00:00Z",
            },
          ]),
      ],
    ]);

    render(<Profiles />);
    const row = (await screen.findByText("legacy-rsa")).closest("tr");
    expect(row?.textContent).toContain("inactive");

    fireEvent.click(screen.getByRole("button", { name: "Policy" }));
    expect(await screen.findByText("Home Root")).toBeTruthy();
    expect(await screen.findByText(/deprecated after 2030/)).toBeTruthy();
  });
});
