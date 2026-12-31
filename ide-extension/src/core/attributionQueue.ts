import type { AttributionRevisionPayload } from "./attribution";

/**
 * Durable queue for attribution revision submissions.
 *
 * The queue is processed only after the evidence it depends on has been
 * confirmed persisted (the controller flushes it after a successful evidence
 * sync), so a revision is never finalized against missing evidence. Entries
 * are scoped to the account that produced them and are never submitted under
 * another account. Retries are bounded with exponential backoff and jitter;
 * permanent validation/authorization failures are dropped, not retried.
 *
 * Only hashes are stored: no source content and never an authentication
 * secret.
 */

export interface AttributionQueueStorage {
  get<T>(key: string, defaultValue: T): T;
  set(key: string, value: unknown): Promise<void>;
}

export interface QueuedAttributionRevision {
  payload: AttributionRevisionPayload;
  accountKey: string;
  attempts: number;
  lastError?: string;
  nextAttemptAt?: string;
  createdAt: string;
}

interface AttributionQueueState {
  items: QueuedAttributionRevision[];
}

export interface AttributionSubmitOutcome {
  ok: boolean;
  retryable: boolean;
  deferred?: boolean;
  status?: number;
  revisionId?: string;
  error?: string;
}

export type AttributionSubmitter = (
  payload: AttributionRevisionPayload,
  accountKey: string,
) => Promise<AttributionSubmitOutcome>;

export interface AttributionFlushResult {
  submitted: number;
  remaining: number;
  skippedOtherAccount: number;
  deferred: number;
  dropped: number;
}

export type AttributionEnqueueResult =
  | {
      queued: true;
      updated: boolean;
      accountPending: number;
      accountCapacity: number;
    }
  | {
      queued: false;
      reason: "account_capacity_reached";
      accountPending: number;
      accountCapacity: number;
    };

export const MAX_ATTRIBUTION_ATTEMPTS = 5;
export const BASE_RETRY_DELAY_MS = 2000;
export const MAX_RETRY_DELAY_MS = 60_000;
export const MAX_ATTRIBUTION_ITEMS_PER_ACCOUNT = 200;
/** Backwards-compatible alias for the per-account queue bound. */
export const MAX_QUEUE_ITEMS = MAX_ATTRIBUTION_ITEMS_PER_ACCOUNT;

/** Bounded exponential backoff with jitter (50%–100% of the capped delay). */
export function attributionBackoffMs(
  attempts: number,
  jitter: number = Math.random(),
): number {
  const exponent = Math.max(0, attempts - 1);
  const capped = Math.min(BASE_RETRY_DELAY_MS * 2 ** exponent, MAX_RETRY_DELAY_MS);
  const boundedJitter = Math.min(1, Math.max(0, jitter));
  return Math.round(capped * (0.5 + 0.5 * boundedJitter));
}

/** HTTP statuses worth retrying: network, timeout, throttling, server errors. */
export function isRetryableAttributionStatus(status: number): boolean {
  return status === 0 || status === 408 || status === 429 || status >= 500;
}

/**
 * Stable identity of one snapshot submission, used to deduplicate work.
 * The account identity is part of the key: two accounts submitting an
 * identical snapshot are two separate pieces of evidence and must never share
 * or overwrite a queued entry.
 */
export function attributionIdentity(
  payload: AttributionRevisionPayload,
  accountKey: string,
): string {
  return [
    accountKey,
    payload.repository_identifier,
    payload.relative_path,
    payload.revision_label ?? payload.commit_sha ?? "worktree",
    payload.file_digest,
  ].join("|");
}

function isRevisionPayload(value: unknown): value is AttributionRevisionPayload {
  if (!value || typeof value !== "object") return false;
  const payload = value as Partial<AttributionRevisionPayload>;
  return (
    typeof payload.repository_identifier === "string" &&
    typeof payload.relative_path === "string" &&
    typeof payload.file_digest === "string" &&
    Array.isArray(payload.line_hashes)
  );
}

function normalizeState(value: unknown): AttributionQueueState {
  if (!value || typeof value !== "object") {
    return { items: [] };
  }
  const stored = value as Partial<AttributionQueueState>;
  const items = Array.isArray(stored.items)
    ? stored.items.filter(
        (item): item is QueuedAttributionRevision =>
          Boolean(item) &&
          typeof item === "object" &&
          isRevisionPayload(item.payload) &&
          typeof item.accountKey === "string" &&
          Number.isInteger(item.attempts) &&
          item.attempts >= 0,
      )
    : [];
  return { items };
}

export class AttributionQueue {
  private readonly state: AttributionQueueState;
  private accountKey: string | null = null;
  private processing = false;

  constructor(
    private readonly storage: AttributionQueueStorage,
    private readonly submitter: AttributionSubmitter,
    private readonly options: {
      storageKey?: string;
      now?: () => number;
      jitter?: () => number;
      maxItemsPerAccount?: number;
    } = {},
  ) {
    this.storageKey =
      options.storageKey ?? "codePassport.attributionQueue.v1";
    this.state = this.readState();
  }

  private readonly storageKey: string;

  private readState(): AttributionQueueState {
    try {
      return normalizeState(this.storage.get<AttributionQueueState | undefined>(
        this.storageKey,
        undefined,
      ));
    } catch {
      // Corrupted workspace storage must not prevent extension activation.
      return { items: [] };
    }
  }

  private async persist(): Promise<void> {
    await this.storage.set(this.storageKey, {
      items: this.state.items,
    });
  }

  private now(): number {
    return (this.options.now ?? Date.now)();
  }

  private jitter(): number {
    return (this.options.jitter ?? Math.random)();
  }

  /** Sets the account whose queued work may be submitted right now. */
  setAccount(accountKey: string | null): void {
    this.accountKey = accountKey;
  }

  getAccount(): string | null {
    return this.accountKey;
  }

  pendingCount(accountKey?: string): number {
    return this.state.items.filter(
      (item) => accountKey === undefined || item.accountKey === accountKey,
    ).length;
  }

  private capacityForAccount(): number {
    const configured = this.options.maxItemsPerAccount;
    if (configured === undefined) {
      return MAX_ATTRIBUTION_ITEMS_PER_ACCOUNT;
    }
    return Math.max(1, Math.floor(configured));
  }

  private pendingForAccount(accountKey: string): number {
    return this.state.items.filter(
      (item) => item.accountKey === accountKey,
    ).length;
  }

  /**
   * Queues a revision snapshot for one account. A pending entry for the same
   * snapshot *of the same account* is replaced (latest content wins) so
   * repeated saves do not pile up. An entry that belongs to another account is
   * never located, modified, reassigned or evicted: the queue capacity is
   * enforced independently per account. When the account is already at its
   * own capacity the new revision is rejected with an explicit
   * `account_capacity_reached` result, leaving every pending entry intact.
   */
  async enqueue(
    payload: AttributionRevisionPayload,
    accountKey: string,
  ): Promise<AttributionEnqueueResult> {
    if (!accountKey) {
      throw new Error("Attribution work must be scoped to an account");
    }
    const identity = attributionIdentity(payload, accountKey);
    const existing = this.state.items.find(
      (item) =>
        item.accountKey === accountKey &&
        attributionIdentity(item.payload, item.accountKey) === identity,
    );
    const accountCapacity = this.capacityForAccount();
    if (existing) {
      existing.payload = payload;
      existing.attempts = 0;
      existing.nextAttemptAt = undefined;
      existing.lastError = undefined;
      await this.persist();
      return {
        queued: true,
        updated: true,
        accountPending: this.pendingForAccount(accountKey),
        accountCapacity,
      };
    }
    const accountPending = this.pendingForAccount(accountKey);
    if (accountPending >= accountCapacity) {
      return {
        queued: false,
        reason: "account_capacity_reached",
        accountPending,
        accountCapacity,
      };
    }
    this.state.items.push({
      payload,
      accountKey,
      attempts: 0,
      createdAt: new Date(this.now()).toISOString(),
    });
    await this.persist();
    return {
      queued: true,
      updated: false,
      accountPending: accountPending + 1,
      accountCapacity,
    };
  }

  /**
   * Submits due entries for the active account in order. Entries belonging to
   * another account are left untouched — never submitted under this account.
   */
  async flush(): Promise<AttributionFlushResult> {
    const result: AttributionFlushResult = {
      submitted: 0,
      remaining: this.state.items.length,
      skippedOtherAccount: 0,
      deferred: 0,
      dropped: 0,
    };
    if (this.processing) {
      return result;
    }
    this.processing = true;
    try {
      const now = this.now();
      const remaining: QueuedAttributionRevision[] = [];
      let stopForDeferred = false;
      for (const item of this.state.items) {
        if (stopForDeferred) {
          remaining.push(item);
          continue;
        }
        if (!this.accountKey || item.accountKey !== this.accountKey) {
          result.skippedOtherAccount += 1;
          remaining.push(item);
          continue;
        }
        if (item.attempts >= MAX_ATTRIBUTION_ATTEMPTS) {
          result.dropped += 1;
          continue;
        }
        if (item.nextAttemptAt && Date.parse(item.nextAttemptAt) > now) {
          remaining.push(item);
          continue;
        }
        const outcome = await this.submitter(item.payload, item.accountKey);
        if (outcome.ok) {
          result.submitted += 1;
          continue;
        }
        if (outcome.deferred) {
          // The submission context changed before or during authentication
          // (for example the active account switched). Keep the entry
          // untouched — no attempt increment, no backoff/eviction — and stop
          // this flush pass so nothing else is attempted under a changed
          // account. The original account can submit it on its next flush.
          result.deferred += 1;
          remaining.push(item);
          stopForDeferred = true;
          continue;
        }
        if (!outcome.retryable) {
          // Validation or authorization failures are permanent: drop the
          // entry instead of retrying it indefinitely.
          result.dropped += 1;
          continue;
        }
        item.attempts += 1;
        item.lastError = outcome.error;
        if (item.attempts >= MAX_ATTRIBUTION_ATTEMPTS) {
          result.dropped += 1;
          continue;
        }
        item.nextAttemptAt = new Date(
          now + attributionBackoffMs(item.attempts, this.jitter()),
        ).toISOString();
        remaining.push(item);
      }
      this.state.items = remaining;
      await this.persist();
      result.remaining = remaining.length;
      return result;
    } finally {
      this.processing = false;
    }
  }
}
