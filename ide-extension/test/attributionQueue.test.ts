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
    expect(attributionIdentity(payload(), ACCOUNT_A)).toBe(
      attributionIdentity(payload(), ACCOUNT_A),
    );
    expect(attributionIdentity(payload(), ACCOUNT_A)).not.toBe(
      attributionIdentity(payload(), ACCOUNT_B),
    );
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

describe("AttributionQueue account-safe deduplication", () => {
  it("deduplicates identical revisions within the same account", async () => {
    const queue = new AttributionQueue(new MemoryStorage(), vi.fn());
    await queue.enqueue(payload(), ACCOUNT_A);
    await queue.enqueue(payload(), ACCOUNT_A);
    expect(queue.pendingCount(ACCOUNT_A)).toBe(1);
    expect(queue.pendingCount()).toBe(1);
  });

  it("keeps identical revisions of different accounts as separate entries", async () => {
    const storage = new MemoryStorage();
    const queue = new AttributionQueue(storage, vi.fn());
    const alice = payload({ session_id: "session-alice" });
    const bob = payload({ session_id: "session-bob" });
    await queue.enqueue(alice, ACCOUNT_A);
    await queue.enqueue(bob, ACCOUNT_B);
    expect(queue.pendingCount()).toBe(2);
    expect(queue.pendingCount(ACCOUNT_A)).toBe(1);
    expect(queue.pendingCount(ACCOUNT_B)).toBe(1);
    const stored = storage.get<{ items: Array<{ accountKey: string; payload: AttributionRevisionPayload }> }>(
      "codePassport.attributionQueue.v1",
      { items: [] },
    );
    const owners = stored.items.map((item) => `${item.accountKey}:${item.payload.session_id}`);
    expect(owners.sort()).toEqual([
      `${ACCOUNT_A}:session-alice`,
      `${ACCOUNT_B}:session-bob`,
    ]);
  });

  it("never reassigns an existing entry when another account queues the same snapshot", async () => {
    const storage = new MemoryStorage();
    const queue = new AttributionQueue(storage, vi.fn());
    await queue.enqueue(payload({ session_id: "session-alice" }), ACCOUNT_A);
    await queue.enqueue(payload({ session_id: "session-bob" }), ACCOUNT_B);
    await queue.enqueue(payload({ session_id: "session-bob-2" }), ACCOUNT_B);
    const stored = storage.get<{ items: Array<{ accountKey: string; payload: AttributionRevisionPayload }> }>(
      "codePassport.attributionQueue.v1",
      { items: [] },
    );
    // Account A's entry is untouched, with its original payload and account.
    const aliceEntry = stored.items.find((item) => item.accountKey === ACCOUNT_A);
    expect(aliceEntry?.payload.session_id).toBe("session-alice");
    // Account B's re-queue replaced only its own entry.
    expect(queue.pendingCount(ACCOUNT_A)).toBe(1);
    expect(queue.pendingCount(ACCOUNT_B)).toBe(1);
  });

  it("flushes only the active account's entries", async () => {
    const submitted: Array<{ account: string; session: string | undefined }> = [];
    const submitter: AttributionSubmitter = async (item) => {
      submitted.push({ account: String(item.repository_identifier), session: item.session_id });
      return okOutcome();
    };
    const queue = new AttributionQueue(new MemoryStorage(), submitter);
    await queue.enqueue(payload({ session_id: "session-alice" }), ACCOUNT_A);
    await queue.enqueue(payload({ session_id: "session-bob" }), ACCOUNT_B);

    queue.setAccount(ACCOUNT_A);
    const first = await queue.flush();
    expect(first.submitted).toBe(1);
    expect(submitted.map((item) => item.session)).toEqual(["session-alice"]);

    queue.setAccount(ACCOUNT_B);
    const second = await queue.flush();
    expect(second.submitted).toBe(1);
    expect(submitted.map((item) => item.session)).toEqual([
      "session-alice",
      "session-bob",
    ]);
    expect(queue.pendingCount()).toBe(0);
  });

  it("restores both accounts' identical revisions from storage after restart", async () => {
    const storage = new MemoryStorage();
    const first = new AttributionQueue(storage, vi.fn());
    await first.enqueue(payload({ session_id: "session-alice" }), ACCOUNT_A);
    await first.enqueue(payload({ session_id: "session-bob" }), ACCOUNT_B);

    const submitter = vi.fn<AttributionSubmitter>().mockResolvedValue(okOutcome());
    const restarted = new AttributionQueue(storage, submitter);
    expect(restarted.pendingCount(ACCOUNT_A)).toBe(1);
    expect(restarted.pendingCount(ACCOUNT_B)).toBe(1);
    restarted.setAccount(ACCOUNT_A);
    const result = await restarted.flush();
    expect(result.submitted).toBe(1);
    expect(restarted.pendingCount(ACCOUNT_B)).toBe(1);
  });

  it("a permanent failure for one account does not discard another account's entry", async () => {
    const submitted: string[] = [];
    const submitter: AttributionSubmitter = async (item) => {
      submitted.push(String(item.session_id));
      if (item.session_id === "session-alice") {
        return { ok: false, retryable: false, status: 403, error: "forbidden" };
      }
      return okOutcome();
    };
    const queue = new AttributionQueue(new MemoryStorage(), submitter);
    await queue.enqueue(payload({ session_id: "session-alice" }), ACCOUNT_A);
    await queue.enqueue(payload({ session_id: "session-bob" }), ACCOUNT_B);

    queue.setAccount(ACCOUNT_A);
    const alice = await queue.flush();
    expect(alice.dropped).toBe(1);
    // Account B's identical revision is still queued and can be submitted.
    expect(queue.pendingCount(ACCOUNT_B)).toBe(1);
    queue.setAccount(ACCOUNT_B);
    const bob = await queue.flush();
    expect(bob.submitted).toBe(1);
    expect(submitted).toEqual(["session-alice", "session-bob"]);
    expect(queue.pendingCount()).toBe(0);
  });

  it("keeps same-account superseding-revision semantics", async () => {
    const submitter = vi.fn<AttributionSubmitter>().mockResolvedValue(okOutcome());
    const queue = new AttributionQueue(new MemoryStorage(), submitter);
    queue.setAccount(ACCOUNT_A);
    await queue.enqueue(payload({ session_id: "session-alice" }), ACCOUNT_A);
    await queue.flush();
    // Same snapshot queued again after its supporting evidence arrived: it is
    // submitted again so the server can reconcile a superseding revision.
    await queue.enqueue(payload({ session_id: "session-alice" }), ACCOUNT_A);
    expect(queue.pendingCount(ACCOUNT_A)).toBe(1);
    // A materially different snapshot is a separate entry for the same account.
    await queue.enqueue(
      payload({
        session_id: "session-alice",
        file_digest: "c".repeat(64),
        revision_label: "wt:bbbbbbbbbbbb",
      }),
      ACCOUNT_A,
    );
    expect(queue.pendingCount(ACCOUNT_A)).toBe(2);
    const result = await queue.flush();
    expect(result.submitted).toBe(2);
    expect(submitter).toHaveBeenCalledTimes(3);
  });
});


describe("AttributionQueue account-bound submissions", () => {
  it("passes the originating account key to the submitter", async () => {
    const submitter = vi.fn<AttributionSubmitter>().mockResolvedValue(okOutcome());
    const queue = new AttributionQueue(new MemoryStorage(), submitter);
    await queue.enqueue(payload(), ACCOUNT_A);
    queue.setAccount(ACCOUNT_A);
    await queue.flush();
    expect(submitter).toHaveBeenCalledWith(
      expect.objectContaining({ relative_path: "src/app.ts" }),
      ACCOUNT_A,
    );
  });

  it("keeps a deferred account-switch entry untouched for a later flush", async () => {
    const storage = new MemoryStorage();
    const submitter = vi
      .fn<AttributionSubmitter>()
      .mockResolvedValueOnce({
        ok: false,
        retryable: true,
        deferred: true,
        status: 0,
        error: "account changed",
      })
      .mockResolvedValue(okOutcome());
    const queue = new AttributionQueue(storage, submitter);
    await queue.enqueue(payload(), ACCOUNT_A);
    queue.setAccount(ACCOUNT_A);

    const first = await queue.flush();
    expect(first.submitted).toBe(0);
    expect(first.deferred).toBe(1);
    expect(first.dropped).toBe(0);
    expect(first.remaining).toBe(1);
    expect(queue.pendingCount(ACCOUNT_A)).toBe(1);

    const stored = storage.get<{
      items: Array<{ attempts: number; nextAttemptAt?: string }>;
    }>("codePassport.attributionQueue.v1", { items: [] });
    expect(stored.items[0].attempts).toBe(0);
    expect(stored.items[0].nextAttemptAt).toBeUndefined();

    // The original account's next flush submits it without an attempt penalty.
    const second = await queue.flush();
    expect(second.submitted).toBe(1);
    expect(second.remaining).toBe(0);
    expect(queue.pendingCount(ACCOUNT_A)).toBe(0);
    expect(submitter).toHaveBeenCalledTimes(2);
  });

  it("stops the current flush pass after a deferred entry", async () => {
    const storage = new MemoryStorage();
    const submitter = vi
      .fn<AttributionSubmitter>()
      .mockResolvedValueOnce({
        ok: false,
        retryable: true,
        deferred: true,
        status: 0,
        error: "account changed",
      })
      .mockResolvedValue(okOutcome());
    const queue = new AttributionQueue(storage, submitter);
    await queue.enqueue(payload({ relative_path: "src/one.ts" }), ACCOUNT_A);
    await queue.enqueue(payload({ relative_path: "src/two.ts" }), ACCOUNT_A);
    queue.setAccount(ACCOUNT_A);

    const first = await queue.flush();
    expect(first.submitted).toBe(0);
    expect(first.deferred).toBe(1);
    expect(first.remaining).toBe(2);
    expect(submitter).toHaveBeenCalledTimes(1);
    expect(queue.pendingCount(ACCOUNT_A)).toBe(2);

    const second = await queue.flush();
    expect(second.submitted).toBe(2);
    expect(queue.pendingCount(ACCOUNT_A)).toBe(0);
  });
});


describe("AttributionQueue per-account capacity", () => {
  const CAPACITY = 2;
  const storageItems = (storage: MemoryStorage) =>
    storage.get<{
      items: Array<{
        accountKey: string;
        payload: { relative_path: string; line_hashes: string[] };
        attempts: number;
        lastError?: string;
        nextAttemptAt?: string;
      }>;
    }>("codePassport.attributionQueue.v1", { items: [] }).items;

  it("keeps account A entries when account B enqueues at capacity", async () => {
    const storage = new MemoryStorage();
    const queue = new AttributionQueue(
      storage,
      vi.fn<AttributionSubmitter>().mockResolvedValue(okOutcome()),
      { maxItemsPerAccount: CAPACITY },
    );
    const a1 = await queue.enqueue(payload({ relative_path: "src/a1.ts" }), ACCOUNT_A);
    const a2 = await queue.enqueue(payload({ relative_path: "src/a2.ts" }), ACCOUNT_A);
    expect(a1).toMatchObject({ queued: true, accountPending: 1 });
    expect(a2).toMatchObject({ queued: true, accountPending: 2 });

    const b1 = await queue.enqueue(payload({ relative_path: "src/b1.ts" }), ACCOUNT_B);
    expect(b1).toMatchObject({
      queued: true,
      accountPending: 1,
      accountCapacity: CAPACITY,
    });
    expect(queue.pendingCount()).toBe(3);
    expect(queue.pendingCount(ACCOUNT_A)).toBe(2);
    expect(queue.pendingCount(ACCOUNT_B)).toBe(1);
    expect(storageItems(storage).map((item) => `${item.accountKey}:${item.payload.relative_path}`)).toEqual([
      `${ACCOUNT_A}:src/a1.ts`,
      `${ACCOUNT_A}:src/a2.ts`,
      `${ACCOUNT_B}:src/b1.ts`,
    ]);
  });

  it("rejects a new same-account entry at capacity without evicting pending evidence", async () => {
    const storage = new MemoryStorage();
    const submitter = vi.fn<AttributionSubmitter>().mockResolvedValue(okOutcome());
    const queue = new AttributionQueue(storage, submitter, {
      maxItemsPerAccount: CAPACITY,
    });
    await queue.enqueue(payload({ relative_path: "src/a1.ts" }), ACCOUNT_A);
    await queue.enqueue(payload({ relative_path: "src/a2.ts" }), ACCOUNT_A);

    const rejected = await queue.enqueue(
      payload({ relative_path: "src/a3.ts" }),
      ACCOUNT_A,
    );
    expect(rejected).toEqual({
      queued: false,
      reason: "account_capacity_reached",
      accountPending: 2,
      accountCapacity: CAPACITY,
    });
    expect(queue.pendingCount()).toBe(2);
    expect(queue.pendingCount(ACCOUNT_A)).toBe(2);
    expect(storageItems(storage).map((item) => item.payload.relative_path)).toEqual([
      "src/a1.ts",
      "src/a2.ts",
    ]);

    queue.setAccount(ACCOUNT_A);
    const flush = await queue.flush();
    expect(flush.submitted).toBe(2);
    expect(flush.remaining).toBe(0);
    expect(submitter).toHaveBeenCalledTimes(2);
  });

  it("updates an existing same-account entry at capacity instead of rejecting", async () => {
    const storage = new MemoryStorage();
    const queue = new AttributionQueue(
      storage,
      vi.fn<AttributionSubmitter>().mockResolvedValue(okOutcome()),
      { maxItemsPerAccount: CAPACITY },
    );
    await queue.enqueue(payload({ relative_path: "src/a1.ts" }), ACCOUNT_A);
    await queue.enqueue(payload({ relative_path: "src/a2.ts" }), ACCOUNT_A);

    const updated = await queue.enqueue(
      payload({
        relative_path: "src/a1.ts",
        line_hashes: ["c".repeat(64)],
      }),
      ACCOUNT_A,
    );
    expect(updated).toMatchObject({ queued: true, updated: true, accountPending: 2 });
    expect(queue.pendingCount()).toBe(2);
    expect(queue.pendingCount(ACCOUNT_A)).toBe(2);
    const items = storageItems(storage);
    expect(items).toHaveLength(2);
    expect(items.find((item) => item.payload.relative_path === "src/a1.ts")?.payload.line_hashes).toEqual([
      "c".repeat(64),
    ]);
    expect(items.some((item) => item.payload.relative_path === "src/a2.ts")).toBe(true);
  });

  it("persists and restores both accounts' entries and retry metadata", async () => {
    const storage = new MemoryStorage();
    let now = Date.parse("2026-12-31T10:00:00Z");
    const submitter = vi
      .fn<AttributionSubmitter>()
      .mockResolvedValueOnce({
        ok: false,
        retryable: true,
        status: 503,
        error: "temporary",
      })
      .mockResolvedValue(okOutcome());
    const queue = new AttributionQueue(storage, submitter, {
      maxItemsPerAccount: 3,
      now: () => now,
      jitter: () => 0,
    });
    await queue.enqueue(payload({ relative_path: "src/a1.ts" }), ACCOUNT_A);
    queue.setAccount(ACCOUNT_A);
    const retry = await queue.flush();
    expect(retry.remaining).toBe(1);
    await queue.enqueue(payload({ relative_path: "src/a2.ts" }), ACCOUNT_A);
    await queue.enqueue(payload({ relative_path: "src/b1.ts" }), ACCOUNT_B);

    const before = storageItems(storage);
    expect(before.map((item) => `${item.accountKey}:${item.payload.relative_path}`).sort()).toEqual([
      `${ACCOUNT_A}:src/a1.ts`,
      `${ACCOUNT_A}:src/a2.ts`,
      `${ACCOUNT_B}:src/b1.ts`,
    ]);
    const a1Before = before.find((item) => item.payload.relative_path === "src/a1.ts");
    expect(a1Before?.attempts).toBe(1);
    expect(a1Before?.lastError).toBe("temporary");
    expect(a1Before?.nextAttemptAt).toBeDefined();

    const restarted = new AttributionQueue(
      storage,
      vi.fn<AttributionSubmitter>().mockResolvedValue(okOutcome()),
      { maxItemsPerAccount: 3, now: () => now, jitter: () => 0 },
    );
    expect(restarted.pendingCount()).toBe(3);
    expect(restarted.pendingCount(ACCOUNT_A)).toBe(2);
    expect(restarted.pendingCount(ACCOUNT_B)).toBe(1);
    const after = storageItems(storage);
    expect(after.find((item) => item.payload.relative_path === "src/a1.ts")).toEqual(a1Before);

    // Retry metadata survives restart: A1 is still backing off, A2 is due.
    const restartedSubmitter = vi
      .fn<AttributionSubmitter>()
      .mockResolvedValue(okOutcome());
    const queueAfterRestart = new AttributionQueue(storage, restartedSubmitter, {
      maxItemsPerAccount: 3,
      now: () => now,
      jitter: () => 0,
    });
    queueAfterRestart.setAccount(ACCOUNT_A);
    const immediate = await queueAfterRestart.flush();
    expect(immediate.submitted).toBe(1);
    expect(restartedSubmitter).toHaveBeenCalledTimes(1);
    expect(queueAfterRestart.pendingCount(ACCOUNT_A)).toBe(1);
    now += 2000;
    const later = await queueAfterRestart.flush();
    expect(later.submitted).toBe(1);
    expect(queueAfterRestart.pendingCount(ACCOUNT_A)).toBe(0);
    expect(queueAfterRestart.pendingCount(ACCOUNT_B)).toBe(1);
  });

  it("keeps account A entries across account switching and flushes only the active account", async () => {
    const storage = new MemoryStorage();
    const submitter = vi.fn<AttributionSubmitter>().mockResolvedValue(okOutcome());
    const queue = new AttributionQueue(storage, submitter, {
      maxItemsPerAccount: CAPACITY + 1,
    });
    await queue.enqueue(payload({ relative_path: "src/a1.ts" }), ACCOUNT_A);
    await queue.enqueue(payload({ relative_path: "src/a2.ts" }), ACCOUNT_A);

    queue.setAccount(ACCOUNT_B);
    const b1 = await queue.enqueue(payload({ relative_path: "src/b1.ts" }), ACCOUNT_B);
    expect(b1).toMatchObject({ queued: true, accountPending: 1 });
    expect(queue.pendingCount(ACCOUNT_A)).toBe(2);

    const bobFlush = await queue.flush();
    expect(bobFlush.submitted).toBe(1);
    expect(bobFlush.skippedOtherAccount).toBe(2);
    expect(queue.pendingCount(ACCOUNT_A)).toBe(2);
    expect(queue.pendingCount(ACCOUNT_B)).toBe(0);
    expect(submitter).toHaveBeenCalledTimes(1);
    expect(submitter).toHaveBeenCalledWith(
      expect.objectContaining({ relative_path: "src/b1.ts" }),
      ACCOUNT_B,
    );

    queue.setAccount(ACCOUNT_A);
    const aliceFlush = await queue.flush();
    expect(aliceFlush.submitted).toBe(2);
    expect(queue.pendingCount(ACCOUNT_A)).toBe(0);
    expect(submitter).toHaveBeenCalledTimes(3);
  });
});
