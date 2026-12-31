import { describe, expect, it, vi } from "vitest";

import type { AttributionRevisionPayload } from "../src/core/attribution";
import { AttributionQueue, type AttributionSubmitter } from "../src/core/attributionQueue";
import {
  submitAttributionForAccount,
  type AttributionSubmissionApi,
  type AttributionSubmissionAuth,
} from "../src/controller";

class MemoryStorage {
  private data = new Map<string, unknown>();
  get<T>(key: string, defaultValue: T): T {
    return this.data.has(key) ? (this.data.get(key) as T) : defaultValue;
  }
  async set(key: string, value: unknown): Promise<void> {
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

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((resolver) => {
    resolve = resolver;
  });
  return { promise, resolve };
}

const ACCOUNT_A = "alice@example.com";
const ACCOUNT_B = "bob@example.com";

function fakeApi() {
  return {
    submitAttributionRevision: vi
      .fn<AttributionSubmissionApi["submitAttributionRevision"]>()
      .mockResolvedValue({ revision_id: "rev-1" }),
    getCurrentUser: vi
      .fn<
        NonNullable<AttributionSubmissionApi["getCurrentUser"]>
      >()
      .mockResolvedValue({ email: ACCOUNT_A, username: "alice" }),
  };
}

function fakeAuth(api = fakeApi()) {
  const state: {
    accountKey: string | null;
    token: string | null;
    pendingToken?: Promise<string | null>;
  } = { accountKey: ACCOUNT_A, token: "token-a" };
  const auth: AttributionSubmissionAuth = {
    getAccountKey: () => state.accountKey,
    getValidToken: () => state.pendingToken ?? Promise.resolve(state.token),
    createApiClient: () => api,
    handleUnauthorized: vi.fn(async () => undefined),
  };
  return { auth, api, state };
}

describe("account-bound attribution submission", () => {
  it("submits normally when the expected account stays active", async () => {
    const { auth, api } = fakeAuth();
    const result = await submitAttributionForAccount(payload(), ACCOUNT_A, auth);
    expect(result).toEqual({ ok: true, retryable: false, revisionId: "rev-1" });
    expect(api.getCurrentUser).toHaveBeenCalledWith("token-a");
    expect(api.submitAttributionRevision).toHaveBeenCalledWith("token-a", expect.objectContaining({ relative_path: "src/app.ts" }));
  });

  it("defers when the account switches during token resolution", async () => {
    const { auth, api, state } = fakeAuth();
    const pending = deferred<string | null>();
    state.pendingToken = pending.promise;

    const submission = submitAttributionForAccount(payload(), ACCOUNT_A, auth);
    await Promise.resolve();
    state.accountKey = ACCOUNT_B;
    state.token = "token-b";
    state.pendingToken = undefined;
    pending.resolve("token-b");

    const result = await submission;
    expect(result.ok).toBe(false);
    expect(result.deferred).toBe(true);
    expect(result.retryable).toBe(true);
    expect(api.getCurrentUser).not.toHaveBeenCalled();
    expect(api.submitAttributionRevision).not.toHaveBeenCalled();
  });

  it("defers when the resolved token belongs to another account", async () => {
    const { auth, api } = fakeAuth();
    api.getCurrentUser.mockResolvedValue({ email: "other@example.com", username: "other" });
    const result = await submitAttributionForAccount(payload(), ACCOUNT_A, auth);
    expect(result.deferred).toBe(true);
    expect(api.submitAttributionRevision).not.toHaveBeenCalled();
  });

  it("defers when the account switches while authenticated-user lookup is pending", async () => {
    const { auth, api, state } = fakeAuth();
    const pendingMe = deferred<{ email: string; username: string }>();
    api.getCurrentUser.mockReturnValue(pendingMe.promise);

    const submission = submitAttributionForAccount(payload(), ACCOUNT_A, auth);
    await Promise.resolve();
    state.accountKey = ACCOUNT_B;
    pendingMe.resolve({ email: ACCOUNT_A, username: "alice" });

    const result = await submission;
    expect(result.deferred).toBe(true);
    expect(api.submitAttributionRevision).not.toHaveBeenCalled();
  });

  it("keeps a queued entry for account A after switching to B, then submits it when A returns", async () => {
    const storage = new MemoryStorage();
    const { auth, api, state } = fakeAuth();
    const pending = deferred<string | null>();
    state.pendingToken = pending.promise;

    const submitter: AttributionSubmitter = (item, accountKey) =>
      submitAttributionForAccount(item, accountKey, auth);
    const queue = new AttributionQueue(storage, submitter);
    await queue.enqueue(payload(), ACCOUNT_A);
    queue.setAccount(ACCOUNT_A);

    const flushing = queue.flush();
    await Promise.resolve();
    state.accountKey = ACCOUNT_B;
    state.token = "token-b";
    state.pendingToken = undefined;
    pending.resolve("token-b");

    const first = await flushing;
    expect(first.submitted).toBe(0);
    expect(first.deferred).toBe(1);
    expect(first.dropped).toBe(0);
    expect(queue.pendingCount(ACCOUNT_A)).toBe(1);
    expect(api.submitAttributionRevision).not.toHaveBeenCalled();
    const stored = storage.get<{ items: Array<{ attempts: number }> }>(
      "codePassport.attributionQueue.v1",
      { items: [] },
    );
    expect(stored.items[0].attempts).toBe(0);

    // Switching back to A lets the same queued revision be submitted with A's
    // authenticated context and removed only after success.
    state.accountKey = ACCOUNT_A;
    state.token = "token-a";
    queue.setAccount(ACCOUNT_A);
    const second = await queue.flush();
    expect(second.submitted).toBe(1);
    expect(queue.pendingCount(ACCOUNT_A)).toBe(0);
    expect(api.submitAttributionRevision).toHaveBeenCalledWith(
      "token-a",
      expect.objectContaining({ relative_path: "src/app.ts" }),
    );
  });

  it("never submits an entry queued for account A when account B is active", async () => {
    const storage = new MemoryStorage();
    const { auth, api, state } = fakeAuth();
    const submitter: AttributionSubmitter = (item, accountKey) =>
      submitAttributionForAccount(item, accountKey, auth);
    const queue = new AttributionQueue(storage, submitter);
    await queue.enqueue(payload(), ACCOUNT_A);
    state.accountKey = ACCOUNT_B;
    state.token = "token-b";
    queue.setAccount(ACCOUNT_B);

    const result = await queue.flush();
    expect(result.submitted).toBe(0);
    expect(result.skippedOtherAccount).toBe(1);
    expect(queue.pendingCount(ACCOUNT_A)).toBe(1);
    expect(api.submitAttributionRevision).not.toHaveBeenCalled();
  });
});
