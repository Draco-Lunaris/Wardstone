// The Cas page: a deprecated CA key certified past 2035 carries the
// server-computed advisory.

import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { resetAlgorithmsCache } from "../lib/algorithms";
import { ALGORITHMS, jsonResponse, stubRoutes } from "../test-helpers";
import Cas from "./Cas";

const session = vi.hoisted(() => ({ capabilities: ["read_cas"] as string[] }));

vi.mock("../lib/auth", () => ({
  useAuthState: () => ({
    status: "authenticated",
    me: { actor_id: "op", tenant_id: "t", capabilities: session.capabilities },
  }),
}));

const CA_ID = "11111111-1111-4111-8111-0000000000aa";

afterEach(() => {
  session.capabilities = ["read_cas"];
  cleanup();
  resetAlgorithmsCache();
  vi.unstubAllGlobals();
});

describe("Cas", () => {
  it("shows the 2035 advisory for a 10-year root", async () => {
    stubRoutes([
      ["GET /api/v1/algorithms", () => jsonResponse(200, ALGORITHMS)],
      [
        "GET /api/v1/cas",
        () =>
          jsonResponse(200, [
            {
              id: CA_ID,
              tenant_id: "t",
              name: "Long Root",
              subject: "Long Root",
              is_root: true,
              parent_id: null,
              key_type: "rsa2048",
              key_status: "deprecated",
              chain_weakest: "deprecated",
              advisory: "this CA's rsa2048 key is certified until 2037, past 2035",
              not_before: "2027-01-01T00:00:00Z",
              not_after: "2037-01-01T00:00:00Z",
              cert_pem: "",
              created_at: "2027-01-01T00:00:00Z",
            },
          ]),
      ],
      [`GET /api/v1/cas/${CA_ID}/crl`, () => jsonResponse(404, { code: "not_found" })],
    ]);

    render(
      <MemoryRouter>
        <Cas />
      </MemoryRouter>,
    );
    const row = (await screen.findAllByText("Long Root"))[0].closest("tr");
    // The chip reads the registry asynchronously; wait for it.
    await waitFor(() => expect(row?.textContent).toMatch(/deprecated after 2030/));
    fireEvent.click(screen.getByRole("button", { name: /details|expand|show/i }));
    expect(await screen.findByRole("note")).toBeTruthy();
    expect(screen.getByRole("note").textContent).toContain("2035");
  });

  it("creates a further root CA with a chosen key type and reloads the list", async () => {
    session.capabilities = ["read_cas", "manage_cas"];
    const mock = stubRoutes([
      ["GET /api/v1/algorithms", () => jsonResponse(200, ALGORITHMS)],
      ["GET /api/v1/cas", () => jsonResponse(200, [])],
      ["POST /api/v1/cas", () => jsonResponse(201, { id: CA_ID, name: "Second Root" })],
    ]);

    render(
      <MemoryRouter>
        <Cas />
      </MemoryRouter>,
    );
    fireEvent.click(await screen.findByRole("button", { name: "New root CA" }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Second Root" } });
    fireEvent.change(screen.getByLabelText("Subject common name"), {
      target: { value: "Second Root" },
    });
    fireEvent.change(screen.getByLabelText("Key type"), { target: { value: "rsa4096" } });
    fireEvent.click(screen.getByRole("button", { name: "Create root CA" }));

    await screen.findByRole("button", { name: "New root CA" });
    const post = mock.mock.calls.find(([, init]) => (init as RequestInit)?.method === "POST");
    expect(JSON.parse(String((post?.[1] as RequestInit).body))).toEqual({
      name: "Second Root",
      subject: "Second Root",
      key_type: "rsa4096",
      is_root: true,
    });
  });

  it("offers no create control without manage_cas", async () => {
    stubRoutes([
      ["GET /api/v1/algorithms", () => jsonResponse(200, ALGORITHMS)],
      ["GET /api/v1/cas", () => jsonResponse(200, [])],
    ]);
    render(
      <MemoryRouter>
        <Cas />
      </MemoryRouter>,
    );
    await screen.findByText(/No certificate authorities/);
    expect(screen.queryByRole("button", { name: "New root CA" })).toBeNull();
  });
});
