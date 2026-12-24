import { EvidenceEventPayload, EvidenceSubmitResult } from "./types";

export interface QueueStorage {
  get<T>(key: string, defaultValue: T): T;
  set(key: string, value: unknown): Promise<void>;
}

export interface QueuedEvidence {
  event: EvidenceEventPayload;
  attempts: number;
  lastError?: string;
  nextAttemptAt?: string;
}

export interface EvidenceQueueState {
  items: QueuedEvidence[];
  recentSyncedEventIds: string[];
  syncedCount: number;
  lastSyncAt: string | null;
}

export interface SyncResult {
  ok: boolean;
  accepted: number;
  duplicates: number;
  syncedEvents: number;
  pending: number;
  failed: number;
  error?: string;
}

export type EvidenceBatchSender = (
  events: EvidenceEventPayload[],
) => Promise<EvidenceSubmitResult>;

export const MAX_BATCH_SIZE = 100;
const MAX_RECENT_SYNCED_IDS = 1000;

export function backoffSeconds(attempts: number): number {
  return Math.min(30 * 2 ** Math.max(0, attempts - 1), 900);
}

function emptyState(): EvidenceQueueState {
  return {
    items: [],
    recentSyncedEventIds: [],
    syncedCount: 0,
    lastSyncAt: null,
  };
}

function isEvidenceEvent(value: unknown): value is EvidenceEventPayload {
  if (!value || typeof value !== "object") return false;
  const event = value as Partial<EvidenceEventPayload>;
  return (
    typeof event.event_id === "string" &&
    event.event_id.length > 0 &&
    typeof event.session_id === "string" &&
    event.session_id.length > 0 &&
    typeof event.repository_identifier === "string" &&
    typeof event.event_type === "string" &&
    typeof event.occurred_at === "string" &&
    typeof event.evidence_source === "string"
  );
}

function normalizeState(value: unknown): EvidenceQueueState {
  if (!value || typeof value !== "object") return emptyState();
  const stored = value as Partial<EvidenceQueueState>;
  const items = Array.isArray(stored.items)
    ? stored.items.filter(
        (item): item is QueuedEvidence =>
          Boolean(item) &&
          typeof item === "object" &&
          isEvidenceEvent(item.event) &&
          Number.isInteger(item.attempts) &&
          item.attempts >= 0,
      )
    : [];
  const recentSyncedEventIds = Array.isArray(stored.recentSyncedEventIds)
    ? stored.recentSyncedEventIds.filter(
        (id): id is string => typeof id === "string",
      ).slice(-MAX_RECENT_SYNCED_IDS)
    : [];
  return {
    items,
    recentSyncedEventIds,
    syncedCount:
      typeof stored.syncedCount === "number" && Number.isFinite(stored.syncedCount)
        ? Math.max(0, stored.syncedCount)
        : 0,
    lastSyncAt:
      typeof stored.lastSyncAt === "string" ? stored.lastSyncAt : null,
  };
}

export class EvidenceQueue {
  private state: EvidenceQueueState;
  private changeListener?: () => void;
  private syncInProgress = false;

  constructor(
    private readonly storage: QueueStorage,
    private readonly storageKey = "codePassport.evidenceQueue.v1",
  ) {
    this.state = this.readState();
  }

  private readState(): EvidenceQueueState {
    try {
      return normalizeState(
        this.storage.get<EvidenceQueueState | undefined>(
          this.storageKey,
          undefined,
        ),
      );
    } catch {
      // Corrupted workspace storage must not prevent extension activation.
      return emptyState();
    }
  }

  onChange(listener: () => void): void {
    this.changeListener = listener;
  }

  private async persist(): Promise<void> {
    await this.storage.set(this.storageKey, this.state);
    this.changeListener?.();
  }

  reload(): void {
    this.state = this.readState();
    this.changeListener?.();
  }

  getState(): EvidenceQueueState {
    return {
      items: this.state.items.map((item) => ({ ...item, event: { ...item.event } })),
      recentSyncedEventIds: [...this.state.recentSyncedEventIds],
      syncedCount: this.state.syncedCount,
      lastSyncAt: this.state.lastSyncAt,
    };
  }

  hasEvent(eventId: string): boolean {
    return (
      this.state.items.some((item) => item.event.event_id === eventId) ||
      this.state.recentSyncedEventIds.includes(eventId)
    );
  }

  isPending(eventId: string): boolean {
    return this.state.items.some((item) => item.event.event_id === eventId);
  }

  async enqueue(events: EvidenceEventPayload[]): Promise<number> {
    let accepted = 0;
    const pendingIds = new Set(this.state.items.map((item) => item.event.event_id));
    const recentIds = new Set(this.state.recentSyncedEventIds);
    for (const event of events) {
      if (!isEvidenceEvent(event)) {
        continue;
      }
      if (pendingIds.has(event.event_id) || recentIds.has(event.event_id)) {
        continue;
      }
      pendingIds.add(event.event_id);
      this.state.items.push({ event: { ...event }, attempts: 0 });
      accepted += 1;
    }
    if (accepted > 0) await this.persist();
    return accepted;
  }

  counts(): { pending: number; failed: number; total: number } {
    let pending = 0;
    let failed = 0;
    for (const item of this.state.items) {
      if (item.attempts > 0) failed += 1;
      else pending += 1;
    }
    return { pending, failed, total: this.state.items.length };
  }

  hasDue(now: Date = new Date()): boolean {
    const nowMs = now.getTime();
    return this.state.items.some((item) => {
      if (!item.nextAttemptAt) return true;
      const dueAt = Date.parse(item.nextAttemptAt);
      return !Number.isFinite(dueAt) || dueAt <= nowMs;
    });
  }

  async sync(
    sendBatch: EvidenceBatchSender,
    options: { now?: Date; ignoreBackoff?: boolean } = {},
  ): Promise<SyncResult> {
    if (this.syncInProgress) {
      const counts = this.counts();
      return {
        ok: false,
        accepted: 0,
        duplicates: 0,
        syncedEvents: 0,
        pending: counts.pending,
        failed: counts.failed,
        error: "Evidence sync is already in progress",
      };
    }
    this.syncInProgress = true;
    try {
      return await this.performSync(sendBatch, options);
    } finally {
      this.syncInProgress = false;
    }
  }

  private async performSync(
    sendBatch: EvidenceBatchSender,
    options: { now?: Date; ignoreBackoff?: boolean },
  ): Promise<SyncResult> {
    const now = options.now ?? new Date();
    const nowMs = now.getTime();
    let accepted = 0;
    let duplicates = 0;
    let syncedEvents = 0;

    while (this.state.items.length > 0) {
      const eligible = this.state.items.filter((item) => {
        if (options.ignoreBackoff || !item.nextAttemptAt) return true;
        const dueAt = Date.parse(item.nextAttemptAt);
        return !Number.isFinite(dueAt) || dueAt <= nowMs;
      });
      if (eligible.length === 0) break;

      const batch = eligible.slice(0, MAX_BATCH_SIZE);
      const batchIds = new Set(batch.map((item) => item.event.event_id));
      try {
        const result = await sendBatch(batch.map((item) => item.event));
        if (
          !result ||
          !Number.isInteger(result.accepted) ||
          !Number.isInteger(result.duplicates) ||
          result.accepted < 0 ||
          result.duplicates < 0 ||
          result.accepted + result.duplicates !== batch.length
        ) {
          throw new Error("Backend returned an inconsistent evidence acknowledgement");
        }
        accepted += result.accepted;
        duplicates += result.duplicates;
        syncedEvents += batch.length;
        this.state.items = this.state.items.filter(
          (item) => !batchIds.has(item.event.event_id),
        );
        this.appendSyncedIds(batch.map((item) => item.event.event_id));
        this.state.syncedCount += batch.length;
        this.state.lastSyncAt = now.toISOString();
        await this.persist();
      } catch (error) {
        const message =
          error instanceof Error ? error.message : "Evidence sync failed";
        for (const item of this.state.items) {
          if (!batchIds.has(item.event.event_id)) continue;
          item.attempts += 1;
          item.lastError = message;
          item.nextAttemptAt = new Date(
            nowMs + backoffSeconds(item.attempts) * 1000,
          ).toISOString();
        }
        await this.persist();
        const counts = this.counts();
        return {
          ok: false,
          accepted,
          duplicates,
          syncedEvents,
          pending: counts.pending,
          failed: counts.failed,
          error: message,
        };
      }
    }
    const counts = this.counts();
    return {
      ok: true,
      accepted,
      duplicates,
      syncedEvents,
      pending: counts.pending,
      failed: counts.failed,
    };
  }

  private appendSyncedIds(ids: string[]): void {
    this.state.recentSyncedEventIds.push(...ids);
    if (this.state.recentSyncedEventIds.length > MAX_RECENT_SYNCED_IDS) {
      this.state.recentSyncedEventIds = this.state.recentSyncedEventIds.slice(
        -MAX_RECENT_SYNCED_IDS,
      );
    }
  }
}
