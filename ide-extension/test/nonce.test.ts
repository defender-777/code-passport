import { describe, expect, it } from "vitest";

import { generateNonce } from "../src/core/nonce";
import { PassportState } from "../src/core/types";
import { renderActivityHtml } from "../src/views/activityPanel";
import { renderSidebarHtml } from "../src/views/sidebarViewProvider";

const state: PassportState = {
  connection: { status: "disconnected", baseUrl: "http://localhost:8000" },
  repo: null,
  session: null,
  evidence: {
    pending: 0,
    failed: 0,
    synced: 0,
    lastSyncAt: null,
    syncState: "idle",
    lastError: null,
    recent: [],
  },
  timeline: {
    loading: false,
    error: null,
    fetchedAt: null,
    sessionId: null,
    entries: [],
    commits: [],
    operations: [],
    validation: null,
    integrity: null,
    fileSummary: null,
    linkedArtifacts: [],
  },
  gitEvidence: { commits: [], lastError: null },
  operations: { test: null, build: null, lastError: null },
  excludedPatternCount: 10,
  sourceContentCaptureEnabled: false,
};

describe("CSP nonce generation", () => {
  it("returns cryptographically random base64 nonces", () => {
    const seen = new Set<string>();
    for (let index = 0; index < 100; index += 1) {
      const nonce = generateNonce();
      expect(nonce).toMatch(/^[A-Za-z0-9+/]+={0,2}$/);
      expect(nonce.length).toBeGreaterThanOrEqual(16);
      seen.add(nonce);
    }
    expect(seen.size).toBe(100);
  });

  it("uses the same nonce in the sidebar CSP header and script tag", () => {
    const nonce = "c2VjdXJlLXRlc3Qtbm9uY2U=";
    const html = renderSidebarHtml(state, nonce);
    expect(html).toContain(`script-src 'nonce-${nonce}'`);
    expect(html).toContain(`<script nonce="${nonce}">`);
  });

  it("uses the same nonce in the activity panel CSP header and script tag", () => {
    const nonce = "YW5vdGhlci1zZWN1cmUtbm9uY2U=";
    const html = renderActivityHtml(state, null, null, nonce);
    expect(html).toContain(`script-src 'nonce-${nonce}'`);
    expect(html).toContain(`<script nonce="${nonce}">`);
  });
});
