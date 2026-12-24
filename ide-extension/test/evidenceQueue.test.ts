import { describe, expect, it } from "vitest";

import {
  EvidenceQueue,
  QueueStorage,
  backoffSeconds,
} from "../src/core/evidenceQueue";
import { EvidenceEventPayload, EvidenceSubmitResult } from "../src/core/types";

class MemoryStorage implements QueueStorage {
  private readonly map = new Map<string, unknown>();

  get<T>(key: string, defaultValue: T): T {
    if (!this.map.has(key)) {
      return defaultValue;
    }
    return this.map.get(key) as T;
  }

  async set(key: string, value: unknown): Promise<void> {
    this.map.set(key, JSON.parse(JSON.stringify(value)));
  }
}

function makeEvent(id: string, sessionId = "session-1"): EvidenceEventPayload {
  return {
    event_id: id,
    session_id: sessionId,
    repository_identifier: "acme/passport",
    event_type: "file_modified",
    relative_path: "src/index.ts",
    occurred_at: "2026-12-24T10:00:00.000Z",
    evidence_source: "vscode-extension",
  };
}

describe("EvidenceQueue", () => {
  it("queues events and prevents duplicates", async () => {
    const queue = new EvidenceQueue(new MemoryStorage());
    expect(await queue.enqueue([makeEvent("e1"), makeEvent("e2")])).toBe(2);
    expect(await queue.enqueue([makeEvent("e2"), makeEvent("e3")])).toBe(1);
    expect(queue.counts()).toEqual({ pending: 3, failed: 0, total: 3 });
    expect(queue.isPending("e1")).toBe(true);
    expect(queue.isPending("missing")).toBe(false);
  });

  it("syncs batches and removes synced items", async () => {
    const queue = new EvidenceQueue(new MemoryStorage());
    await queue.enqueue([makeEvent("e1"), makeEvent("e2")]);
    const sent: string[][] = [];
    const result = await queue.sync(async (events): Promise<EvidenceSubmitResult> => {
      sent.push(events.map((event) => event.event_id));
      return { accepted: events.length, duplicates: 0, total_events: events.length };
    });
    expect(result).toMatchObject({
      ok: true,
      syncedEvents: 2,
      accepted: 2,
      pending: 0,
      failed: 0,
    });
    expect(sent).toEqual([["e1", "e2"]]);
    expect(queue.counts().total).toBe(0);
    expect(queue.getState().syncedCount).toBe(2);
    expect(queue.getState().lastSyncAt).not.toBeNull();

    // Previously synced event ids are not re-queued.
    expect(await queue.enqueue([makeEvent("e1")])).toBe(0);

    // New events are queued again and keep the synced count.
    expect(await queue.enqueue([makeEvent("e3")])).toBe(1);
    expect(queue.getState().syncedCount).toBe(2);
  });

  it("keeps failed items, applies backoff and retries after success", async () => {
    const queue = new EvidenceQueue(new MemoryStorage());
    await queue.enqueue([makeEvent("e1")]);
    const now = new Date("2026-12-24T10:00:00.000Z");
    const offline = await queue.sync(
      async () => {
        throw new Error("backend unreachable");
      },
      { now },
    );
    expect(offline).toMatchObject({
      ok: false,
      syncedEvents: 0,
      pending: 0,
      failed: 1,
      error: "backend unreachable",
    });
    const state = queue.getState();
    expect(state.items[0].attempts).toBe(1);
    const nextAttempt = new Date(state.items[0].nextAttemptAt ?? "");
    expect(nextAttempt.getTime() - now.getTime()).toBe(backoffSeconds(1) * 1000);

    // Before backoff expires the automatic sync does nothing.
    const early = await queue.sync(
      async () => ({ accepted: 1, duplicates: 0, total_events: 1 }),
      { now: new Date(now.getTime() + 5000) },
    );
    expect(early.ok).toBe(true);
    expect(early.syncedEvents).toBe(0);
    expect(queue.counts().failed).toBe(1);

    // Manual sync ignores backoff and succeeds.
    const manual = await queue.sync(
      async (events) => ({
        accepted: events.length,
        duplicates: 0,
        total_events: events.length,
      }),
      { now: new Date(now.getTime() + 5000), ignoreBackoff: true },
    );
    expect(manual).toMatchObject({ ok: true, syncedEvents: 1, pending: 0, failed: 0 });
    expect(queue.counts().total).toBe(0);
  });

  it("retries multiple batches until drained", async () => {
    const queue = new EvidenceQueue(new MemoryStorage());
    const events = Array.from({ length: 250 }, (_, index) =>
      makeEvent(`event-${index}`),
    );
    await queue.enqueue(events);
    const batchSizes: number[] = [];
    const result = await queue.sync(async (batch) => {
      batchSizes.push(batch.length);
      return { accepted: batch.length, duplicates: 0, total_events: batch.length };
    });
    expect(result.ok).toBe(true);
    expect(batchSizes).toEqual([100, 100, 50]);
    expect(queue.counts().total).toBe(0);
  });

  it("restores persisted queue state across instances", async () => {
    const storage = new MemoryStorage();
    const first = new EvidenceQueue(storage);
    await first.enqueue([makeEvent("e1")]);
    const second = new EvidenceQueue(storage);
    expect(second.counts().total).toBe(1);
    expect(second.isPending("e1")).toBe(true);
  });

  it("uses bounded exponential backoff", () => {
    expect(backoffSeconds(1)).toBe(30);
    expect(backoffSeconds(2)).toBe(60);
    expect(backoffSeconds(10)).toBe(900);
  });
});
