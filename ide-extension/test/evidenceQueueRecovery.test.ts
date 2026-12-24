import { describe, expect, it } from "vitest";

import { EvidenceQueue, QueueStorage } from "../src/core/evidenceQueue";
import { EvidenceEventPayload, EvidenceSubmitResult } from "../src/core/types";

class MemoryStorage implements QueueStorage {
  private readonly values = new Map<string, unknown>();
  get<T>(key: string, fallback: T): T {
    return (this.values.has(key) ? this.values.get(key) : fallback) as T;
  }
  async set(key: string, value: unknown): Promise<void> {
    this.values.set(key, JSON.parse(JSON.stringify(value)));
  }
}

function event(id: string): EvidenceEventPayload {
  return {
    event_id: id,
    session_id: "session-recovery",
    repository_identifier: "acme/repo",
    event_type: "file_modified",
    relative_path: "src/app.ts",
    occurred_at: "2026-12-25T00:00:00.000Z",
    evidence_source: "vscode-extension",
  };
}

describe("EvidenceQueue recovery hardening", () => {
  it("drops malformed persisted records but restores valid pending events", async () => {
    const storage = new MemoryStorage();
    await storage.set("codePassport.evidenceQueue.v1", {
      items: [
        { event: event("valid"), attempts: 0 },
        { event: { event_id: "broken" }, attempts: 0 },
        { event: event("negative"), attempts: -1 },
      ],
      recentSyncedEventIds: ["already-synced"],
      syncedCount: 3,
      lastSyncAt: null,
    });
    const queue = new EvidenceQueue(storage);
    expect(queue.counts().total).toBe(1);
    expect(queue.isPending("valid")).toBe(true);
    expect(queue.hasEvent("already-synced")).toBe(true);
  });

  it("does not delete a batch when the backend acknowledgement is inconsistent", async () => {
    const queue = new EvidenceQueue(new MemoryStorage());
    await queue.enqueue([event("one"), event("two")]);
    const result = await queue.sync(async () => ({
      accepted: 1,
      duplicates: 0,
      total_events: 1,
    }));
    expect(result.ok).toBe(false);
    expect(queue.counts().total).toBe(2);
    expect(queue.getState().items.every((item) => item.attempts === 1)).toBe(true);
  });

  it("prevents overlapping sync attempts from sending the same pending batch", async () => {
    const queue = new EvidenceQueue(new MemoryStorage());
    await queue.enqueue([event("one")]);
    let release: ((value: EvidenceSubmitResult) => void) | undefined;
    const sender = () =>
      new Promise<EvidenceSubmitResult>((resolve) => {
        release = resolve;
      });
    const first = queue.sync(sender);
    await Promise.resolve();
    const second = await queue.sync(async () => ({
      accepted: 1,
      duplicates: 0,
      total_events: 1,
    }));
    expect(second.ok).toBe(false);
    expect(second.error).toContain("already in progress");
    release?.({ accepted: 1, duplicates: 0, total_events: 1 });
    expect((await first).ok).toBe(true);
    expect(queue.counts().total).toBe(0);
  });

  it("keeps persisted evidence available after a simulated restart", async () => {
    const storage = new MemoryStorage();
    const beforeRestart = new EvidenceQueue(storage);
    await beforeRestart.enqueue([event("offline-event")]);
    const afterRestart = new EvidenceQueue(storage);
    expect(afterRestart.isPending("offline-event")).toBe(true);
    const result = await afterRestart.sync(async (events) => ({
      accepted: events.length,
      duplicates: 0,
      total_events: events.length,
    }));
    expect(result.ok).toBe(true);
    expect(afterRestart.hasEvent("offline-event")).toBe(true);
  });
});
