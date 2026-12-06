import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router";
import i18n from "@/i18n";
import type { CryptoInventory } from "@/lib/types";
import { CryptoTab, isHybrid } from "./CryptoInventory";

const base: CryptoInventory = {
  tls: {
    mode: "self",
    configuredKeyExchange: ["X25519MLKEM768", "SecP384r1MLKEM1024", "X25519"],
    effectiveKeyExchange: ["X25519MLKEM768", "SecP384r1MLKEM1024", "X25519"],
    postQuantumKeyExchange: true,
    handshakesByKeyExchange: { X25519MLKEM768: 3, SecP384r1MLKEM1024: 0, X25519: 1 },
  },
  fips140: false,
  keyProvider: "software",
  authorities: [
    { id: "r1", name: "Conrad Root", kind: "root", status: "active", notAfter: "2036-01-01T00:00:00Z", keyAlgorithm: "ecdsa-p384", signsWith: "ECDSA-SHA384", signedWith: "ECDSA-SHA384", postQuantum: false },
  ],
  certificates: { activeByKeyAlgorithm: { "ecdsa-p256": 12 } },
  postQuantumSignatures: { supported: false, status: "not supported" },
};

function renderWith(inv: CryptoInventory) {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(inv), { status: 200, headers: { "Content-Type": "application/json" } })));
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={qc}><MemoryRouter><CryptoTab /></MemoryRouter></QueryClientProvider>);
}

beforeAll(async () => { await i18n.changeLanguage("en"); });
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("CryptoTab", () => {
  it("shows active post-quantum key exchange and the handshake share", async () => {
    renderWith(base);
    expect(await screen.findByText("Active")).toBeInTheDocument();
    expect(screen.getByText("3 of 4 used post-quantum key exchange (75%).")).toBeInTheDocument();
    expect(screen.getByRole("meter")).toHaveAttribute("aria-valuenow", "75");
    expect(screen.getByRole("link", { name: "Conrad Root" })).toHaveAttribute("href", "/authorities/r1");
    expect(screen.getByText("ECDSA-SHA384")).toBeInTheDocument();
    expect(screen.getByText("Not supported yet")).toBeInTheDocument();
    expect(screen.queryByText("Unavailable")).not.toBeInTheDocument();
    // Groups with no handshakes are listed as effective but not in the breakdown.
    expect(screen.getAllByText("SecP384r1MLKEM1024")).toHaveLength(1);
  });

  it("warns when configured hybrid groups are not in effect", async () => {
    renderWith({
      ...base,
      tls: { ...base.tls, effectiveKeyExchange: ["X25519"], postQuantumKeyExchange: false, handshakesByKeyExchange: { X25519: 0 } },
    });
    expect(await screen.findByText("Not active")).toBeInTheDocument();
    expect(screen.getByText("Unavailable")).toBeInTheDocument();
    expect(screen.getByText("No handshakes yet.")).toBeInTheDocument();
  });

  it("explains that a reverse proxy handles TLS when tls_mode is off", async () => {
    renderWith({
      ...base,
      tls: { mode: "off", configuredKeyExchange: null, effectiveKeyExchange: null, postQuantumKeyExchange: false, handshakesByKeyExchange: null },
      certificates: { activeByKeyAlgorithm: {} },
    });
    expect(await screen.findByText("TLS handled by a reverse proxy")).toBeInTheDocument();
    expect(screen.getByText("No valid certificates yet.")).toBeInTheDocument();
  });
});

describe("isHybrid", () => {
  it("recognises ML-KEM hybrid groups only", () => {
    expect(["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"].every(isHybrid)).toBe(true);
    expect(["X25519", "CurveP256", "CurveP384"].some(isHybrid)).toBe(false);
  });
});
