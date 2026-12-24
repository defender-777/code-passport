# Phase 5 — IDE-to-Backend Evidence Integration

## Objective

Prove that evidence emitted by the VS Code extension reaches the authenticated FastAPI session APIs, survives offline retries without duplication, is validated into the session timeline/hash chain, and is consumed by the Phase 3 verification report.

## Existing integration surface (main)

The repository already contains the core integration pieces:

- VS Code session lifecycle and repository detection in `ide-extension/src/controller.ts`.
- Metadata-only file activity and Git commit collection in `ide-extension/src/core`.
- Persistent local queue with batching, idempotent event IDs, and exponential retry in `ide-extension/src/core/evidenceQueue.ts`.
- Authenticated session/evidence/timeline API client in `ide-extension/src/core/apiClient.ts`.
- Owner-scoped backend session/evidence endpoints and server-computed per-session event hash chain.
- Phase 3 read-only verification endpoint and Phase 4 verification dashboard.

Phase 5 therefore focuses first on proving the complete integration contract and hardening failure/recovery behavior rather than duplicating the existing collectors or creating a second event pipeline.

## First implementation slice

1. Add a backend integration test that follows the extension's real lifecycle:
   - authenticate;
   - create a repository session;
   - submit a batch containing session-start, file-change, and commit metadata;
   - retry the same batch and verify deduplication;
   - inspect timeline and hash-chain integrity;
   - fetch the Phase 3 verification report;
   - complete the session and confirm late evidence is rejected.
2. Keep authorship inconclusive. IDE events and commit metadata are supporting evidence, not proof of who authored code.
3. Keep all event data metadata-only. Never send source text, diffs, terminal output, credentials, or environment variables.
4. Keep signing gated by the existing human-review and approval flow.

## Acceptance criteria

- A VS Code-shaped evidence batch is accepted by the backend without schema translation.
- Replaying a batch is idempotent.
- Accepted events appear in the timeline with a valid server-computed chain.
- Verification remains `INCONCLUSIVE`, `review_required=true`, and `signing_allowed=false`.
- Completed sessions reject late evidence.
- The test is part of the backend suite and runs in CI.

## Lifecycle recovery hardening (Phase 5 continuation)

The extension queue now validates persisted records before restoring them, serializes sync attempts within an extension host, validates the backend acknowledgement before deleting a batch, and retains the complete batch with retry metadata whenever delivery or acknowledgement validation fails. This protects against malformed local state and overlapping timer/manual sync attempts. Server-side event IDs remain the final idempotency boundary.

Pending session completion is now treated as outstanding work during activation and periodic sync, even when no active session remains in local state. A completion saved before shutdown is retried after reconnect/restart rather than waiting for a user to start another session. A 401 continues to expire and clear the rejected access token; queued evidence and pending completion remain locally persisted until the user reconnects.

### Workspace isolation boundary

VS Code `workspaceState` is scoped to the opened workspace, while credentials remain in `globalState`/SecretStorage. This separates each opened workspace's active-session marker, queue, and pending completion across separate VS Code windows. The current controller still exposes one active session per extension host; simultaneous independent sessions for multiple roots inside a single multi-root workspace are not yet supported and must not be described as implemented.

### Remaining validation work

- Add a VS Code Extension Host integration suite (using the real extension activation/runtime) that launches the FastAPI test app and drives session start, file activity, disconnect, reconnect, and stop.
- Exercise token expiry at the backend boundary, network interruption during a batch, and a server response lost after acceptance; verify retry is idempotent.
- Exercise two independent VS Code workspace windows and confirm their queues/session markers never cross.
- Add diagnostics for evidence rejected because its server session is already complete or no longer exists.
- Validate graceful shutdown and restart with pending queue data and a pending completion record.

## Security invariants

- The backend remains authoritative for ownership, validation, event sequencing, and event hashes.
- Client timestamps, paths, hashes, and Git metadata are claims supplied by the client and must not be represented as trusted identity.
- No extension path may mark attribution verified or bypass reviewer approval/signing policy.

## Security invariants

- The backend remains authoritative for ownership, validation, event sequencing, and event hashes.
- Client timestamps, paths, hashes, and Git metadata are claims supplied by the client and must not be represented as trusted identity.
- No extension path may mark attribution verified or bypass reviewer approval/signing policy.
