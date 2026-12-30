import { describe, expect, it, vi } from "vitest";

import type { AttributionRevisionPayload } from "../src/core/attribution";
import {
  AttributionQueue,
  MAX_ATTRIBUTION_ATTEMPTS,
  attributionBackoffMs,
  attributionIdentity,
  isRetryableAttributionStatus,
  type AttributionSubmitOutcome,
  type AttributionSubmitter,
} from "../src/core/attributionQueue";

class MemoryStorage {
  private data = new Map<string, unknown>();
  get<T>(key: string, defaultValue: T): T {
    return this.data.has(key) ? (this.data.get(key) as T) : defaultValue;
  }
  async set(key: string, value: unknown): Promise<void> {
    // Round-trip through JSON to mirror workspace storage persistence.
    this.data.set(key, JSON.parse(JSON.stringify(value)) as unknown);
  }
}

function payload(overrides: Partial<AttributionRevisionPayload> = {}): AttributionRevisionPayload {
  return {
    repository_identifier: "repo-a",
    relative_path: "src/app.ts",
    revision_label: "wt:aaaaaaaaaaaa",
    file_digest: "a".repeat(64),
    line_hashes: ["b".repeat(64)],
    change_kind: "modified",
    ...overrides,
  };
}

function okOutcome(): AttributionSubmitOutcome {
  return { ok: true, retryable: false, revisionId: "rev-1" };
}

const ACCOUNT_A = "alice@example.com";
const ACCOUNT_B = "bob@example.com";

describe("attribution retry policy", () => {
  it("uses bounded exponential backoff with jitter", () => {
    expect(attributionBackoffMs(1, 0)).toBe(1000);
    expect(attributionBackoffMs(1, 1)).toBe(2000);
    expect(attributionBackoffMs(2, 0)).toBe(2000);
    expect(attributionBackoffMs(10, 1)).toBe(60000);
    expect(attributionBackoffMs(10, 0)).toBe(30000);
  });

  it("classifies retryable statuses", () => {
    expect(isRetryableAttributionStatus(0)).toBe(true);
    expect(isRetryableAttributionStatus(408)).toBe(true);
    expect(isRetryableAttributionStatus(429)).toBe(true);
    expect(isRetryableAttributionStatus(503)).toBe(true);
    expect(isRetryableAttributionStatus(400)).toBe(false);
    expect(isRetryableAttributionStatus(401)).toBe(false);
    expect(isRetryableAttributionStatus(403)).toBe(false);
    expect(isRetryableAttributionStatus(409)).toBe(false);
  });
});

describe("AttributionQueue", () => {
  it("submits queued revisions after evidence sync confirmed persistence", async () => {
    const submitter = vi.fn<AttributionSubmitter>().mockResolvedValue(okOutcome());
    const queue = new AttributionQueue(new MemoryStorage(), submitter);
    await queue.enqueue(payload(), ACCOUNT_A);
    // Queued but not submitted until flush is called after evidence sync.
    expect(submitter).not.toHaveBeenCalled();
    expect(queue.pendingCount(ACCOUNT_A)).toBe(1);

    queue.setAccount(ACCOUNT_A);
    const result = await queue.flush();
    expect(result.submitted).toBe(1);
    expect(result.remaining).toBe(0);
    expect(submitter).toHaveBeenCalledTimes(1);
  });

  it("keeps work pending when evidence has not synced yet (delayed upload)", async () => {
    const submitter = vi.fn<AttributionSubmitter>().mockResolvedValue(okOutcome());
    const queue = new AttributionQueue(new MemoryStorage(), submitter);
    await queue.enqueue(payload(), ACCOUNT_A);
    // No flush yet: evidence upload delayed, attribution stays queued.
    expect(queue.pendingCount()).toBe(1);
    expect(submitter).not.toHaveBeenCalled();
  });

  it("retries a temporary failure with backoff and then succeeds", async () => {
    let now = Date.parse("2026-12-30T05:00:00Z");
    const submitter = vi
      .fn<AttributionSubmitter>()
      .mockResolvedValueOnce({ ok: false, retryable: true, status: 503, error: "unavailable" })
      .mockResolvedValueOnce(okOutcome());
    const queue = new AttributionQueue(new MemoryStorage(), submitter, {
      now: () => now,
      jitter: () => 0,
    });
    await queue.enqueue(payload(), ACCOUNT_A);
    queue.setAccount(ACCOUNT_A);

    const first = await queue.flush();
    expect(first.submitted).toBe(0);
    expect(first.remaining).toBe(1);
    expect(submitter).toHaveBeenCalledTimes(1);

    // Immediately again: still backing off, no new call.
    const duringBackoff = await queue.flush();
    expect(duringBackoff.submitted).toBe(0);
    expect(submitter).toHaveBeenCalledTimes(1);

    // After the backoff window the retry succeeds.
    now += 2000;
    const second = await queue.flush();
    expect(second.submitted).toBe(1);
    expect(second.remaining).toBe(0);
    expect(submitter).toHaveBeenCalledTimes(2);
  });

  it("drops permanent validation and authorization failures instead of retrying", async () => {
    const submitter = vi
      .fn<AttributionSubmitter>()
      .mockResolvedValue({ ok: false, retryable: false, status: 422, error: "invalid" });
    const queue = new AttributionQueue(new MemoryStorage(), submitter);
    await queue.enqueue(payload(), ACCOUNT_A);
    queue.setAccount(ACCOUNT_A);
    const result = await queue.flush();
    expect(result.dropped).toBe(1);
    expect(result.remaining).toBe(0);
    expect(submitter).toHaveBeenCalledTimes(1);
  });

  it("stops retrying after the bounded attempt limit", async () => {
    let now = Date.parse("2026-12-30T05:00:00Z");
    const submitter = vi
      .fn<AttributionSubmitter>()
      .mockResolvedValue({ ok: false, retryable: true, status: 500, error: "boom" });
    const queue = new AttributionQueue(new MemoryStorage(), submitter, {
      now: () => now,
      jitter: () => 1,
    });
    await queue.enqueue(payload(), ACCOUNT_A);
    queue.setAccount(ACCOUNT_A);
    let dropped = 0;
    for (let attempt = 0; attempt < MAX_ATTRIBUTION_ATTEMPTS; attempt += 1) {
      dropped += (await queue.flush()).dropped;
      now += 60000;
    }
    const final = await queue.flush();
    dropped += final.dropped;
    expect(dropped).toBe(1);
    expect(final.remaining).toBe(0);
    expect(submitter).toHaveBeenCalledTimes(MAX_ATTRIBUTION_ATTEMPTS);
  });

  it("replaces a pending entry for the same snapshot instead of duplicating", async () => {
    const submitter = vi.fn<AttributionSubmitter>().mockResolvedValue(okOutcome());
    const queue = new AttributionQueue(new MemoryStorage(), submitter);
    await queue.enqueue(payload(), ACCOUNT_A);
    await queue.enqueue(payload(), ACCOUNT_A);
    expect(queue.pendingCount(ACCOUNT_A)).toBe(1);
    queue.setAccount(ACCOUNT_A);
    await queue.flush();
    expect(submitter).toHaveBeenCalledTimes(1);
    expect(attributionIdentity(payload())).toBe(attributionIdentity(payload()));
  });

  it("persists pending work across a restart", async () => {
    const storage = new MemoryStorage();
    const firstSubmitter = vi.fn<AttributionSubmitter>().mockResolvedValue(okOutcome());
    const first = new AttributionQueue(storage, firstSubmitter);
    await first.enqueue(payload(), ACCOUNT_A);

    // New instance reads the persisted queue (extension restart).
    const submitter = vi.fn<AttributionSubmitter>().mockResolvedValue(okOutcome());
    const restarted = new AttributionQueue(storage, submitter);
    expect(restarted.pendingCount(ACCOUNT_A)).toBe(1);
    restarted.setAccount(ACCOUNT_A);
    const result = await restarted.flush();
    expect(result.submitted).toBe(1);
    expect(submitter).toHaveBeenCalledTimes(1);
  });

  it("never submits another account's queued work (account switch)", async () => {
    const storage = new MemoryStorage();
    const submitter = vi.fn<AttributionSubmitter>().mockResolvedValue(okOutcome());
    const queue = new AttributionQueue(storage, submitter);
    await queue.enqueue(payload({ relative_path: "src/alice.ts" }), ACCOUNT_A);

    queue.setAccount(ACCOUNT_B);
    const forBob = await queue.flush();
    expect(forBob.submitted).toBe(0);
    expect(forBob.skippedOtherAccount).toBe(1);
    expect(submitter).not.toHaveBeenCalled();

    // Back to account A: their pending work still submits.
    queue.setAccount(ACCOUNT_A);
    const forAlice = await queue.flush();
    expect(forAlice.submitted).toBe(1);
    expect(submitter).toHaveBeenCalledTimes(1);
  });

  it("requires an account scope for queued work", async () => {
    const queue = new AttributionQueue(new MemoryStorage(), vi.fn());
    await expect(queue.enqueue(payload(), "")).rejects.toThrow(/account/);
  });

  it("does not submit while disconnected (no active account)", async () => {
    const submitter = vi.fn<AttributionSubmitter>().mockResolvedValue(okOutcome());
    const queue = new AttributionQueue(new MemoryStorage(), submitter);
    await queue.enqueue(payload(), ACCOUNT_A);
    queue.setAccount(null);
    const result = await queue.flush();
    expect(result.submitted).toBe(0);
    expect(result.remaining).toBe(1);
    expect(submitter).not.toHaveBeenCalled();
  });

  it("re-submits the same snapshot after evidence arrives (server reconciles)", async () => {
    const storage = new MemoryStorage();
    const submitter = vi
      .fn<AttributionSubmitter>()
      .mockResolvedValueOnce({ ok: true, retryable: false, revisionId: "rev-1" })
      .mockResolvedValueOnce({ ok: true, retryable: false, revisionId: "rev-2" });
    const queue = new AttributionQueue(storage, submitter);
    queue.setAccount(ACCOUNT_A);
    await queue.enqueue(payload(), ACCOUNT_A);
    await queue.flush();
    // The same snapshot is queued again after its supporting evidence synced;
    // the backend decides whether to return it or reconcile a new revision.
    await queue.enqueue(payload(), ACCOUNT_A);
    const second = await queue.flush();
    expect(second.submitted).toBe(1);
    expect(submitter).toHaveBeenCalledTimes(2);
  });
});
