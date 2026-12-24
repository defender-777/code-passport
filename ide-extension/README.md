# Code Passport — VS Code Extension (Automatic Evidence Engine)

Connects VS Code to your Code Passport FastAPI backend, tracks local development sessions, and syncs **supporting evidence** from file activity, Git commits, and explicitly requested test/build runs (metadata and hashes only). Evidence never establishes or claims human or AI authorship, and the backend signature only proves integrity and signing identity.

## Features

- **Connection**: connect/disconnect your Code Passport account using the existing `/api/auth/login` and `/api/auth/me` endpoints. The access token is stored only in VS Code SecretStorage; no credentials or API keys are stored in the extension or repository.
- **Repository awareness**: detects the active Git repository from the open workspace, showing repository name/identifier, branch, HEAD commit, and working-tree summary.
- **Development sessions**: start and stop named server-side sessions recording session ID, repository identifier, branch, start/end timestamps, starting/ending commit SHA, modified-file metadata, and development activity events.
- **File activity evidence**: detects create, modify, delete, and rename events from the Git working tree plus filesystem watchers, attaches SHA-256 hashes of changed files (up to 2 MB) where hashing is enabled, and queues events locally.
- **Git commit evidence**: detects commits created during an active session and records commit SHA, parent SHA, branch, timestamp, changed file paths with change types, and diff stats — never commit messages, diffs, or file contents. Commits are deduplicated by SHA locally and on the server; branch switches and repository changes are recorded; detached HEAD and missing Git are handled gracefully.
- **Test/build execution evidence**: records operation type, a sanitized command/task label without arguments or secrets, start/completion timestamps, exit status, success/failure, repository and commit SHA, and source. Collection happens only when you run **Code Passport: Record Test Run** / **Record Build Run** (or when you explicitly run a VS Code task whose name indicates test/build). Terminal output is discarded (`stdio: "ignore"`) and never captured; success is reported only with an observed exit status of 0.
- **Offline queue and retry**: evidence is stored in VS Code workspace state, deduplicated by event ID locally and on the server, retried automatically with backoff while a session is active, and retried on `Code Passport: Sync Evidence`.
- **Sidebar view**: connection status, repository/branch info, active session, evidence timeline, session commit history, file activity summary, test/build evidence status, validation and hash-chain integrity status, sync status with clear error messages, and action buttons (Connect, Disconnect, Start/Stop Session, Sync Evidence, Record Test/ Build Run, View Development Activity).
- **Status bar**: current connection/tracking state; click to open the Code Passport sidebar.
- **Development Activity panel**: shows the latest server session evidence timeline with validation status, session activity with per-event validation, and local workspace activity.
- **Logging and error handling**: all diagnostics go to the **Code Passport** Output channel.

## Requirements

- VS Code 1.85 or newer
- Git on `PATH`
- A running Code Passport backend (see `backend/README.md`) with migrations through `0006_automatic_evidence_engine` applied
- Node.js 20+ for building the extension

## Install and development setup

```bash
cd ide-extension
npm install
npm run compile      # TypeScript -> out/
npm run lint         # ESLint (flat config, TypeScript)
npm test             # Vitest unit tests (compiles first via pretest)
```

Run all checks:

```bash
npm run compile && npm run lint && npm test
```

### Run in the Extension Development Host

1. Open the repository root (or `ide-extension/`) in VS Code.
2. Open `ide-extension/package.json` and press **F5** (or run **Debug: Start Debugging**).
3. In the Extension Development Host window, open a Git repository folder.
4. Open the **Code Passport** activity bar view (shield icon) or run commands from the Command Palette.

### Package (optional)

Use `npx @vscode/vsce package` in `ide-extension/` after `npm run compile` to produce a `.vsix` for local installation. The `.vscodeignore` file excludes sources and tests; only `out/`, `media/`, `package.json`, and `README.md` are needed at runtime.

## Backend setup

The extension talks to the existing FastAPI backend in `backend/`. Start it per `backend/README.md`, then apply the migrations that add development sessions, evidence events, and the automatic evidence engine:

```bash
cd backend
alembic upgrade head
```

New authenticated, owner-scoped endpoints (all require `Authorization: Bearer <token>`):

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/development-sessions` | Create a development session (one active session per user + repository) |
| `GET` | `/api/development-sessions` | List your sessions (`status`, `limit`, `offset` filters) |
| `GET` | `/api/development-sessions/{id}` | Retrieve one owned session |
| `POST` | `/api/development-sessions/{id}/complete` | Complete a session (idempotent; records end commit/end time) |
| `POST` | `/api/development-sessions/{id}/evidence` | Submit up to 200 evidence events, deduplicated per session by `event_id` |
| `GET` | `/api/development-sessions/{id}/activity` | Retrieve session activity, event counts, and paginated events (with validation) |
| `GET` | `/api/development-sessions/{id}/evidence` | Paginated evidence retrieval with validation status (`event_type`, `commit_sha`, `limit`, `offset` filters) |
| `GET` | `/api/development-sessions/{id}/timeline` | Coherent session timeline: entries, commits, file activity summary, test/build operations, linked artifacts, validation summary, and hash-chain integrity |
| `GET` | `/api/development-sessions/{id}/integrity` | Verify the per-session hash chain and report tampered/missing/unverifiable evidence |

Evidence events carry: `event_id`, `session_id`, repository identifier, `event_type`, relative path (and previous path for renames), optional SHA-256 content hash, git branch, commit SHA, parent SHA (commits), timestamp, and `evidence_source` (`vscode-extension`). Event types are metadata only: `file_created`, `file_modified`, `file_deleted`, `file_renamed`, `session_started`, `session_stopped`, `branch_changed`, `repository_changed`, `commit_created`, `test_run`, and `build_run`. Commit events carry changed-path metadata and diff stats; test/build events carry sanitized labels and exit status. Unknown fields such as `source_code`, diffs, or terminal output are rejected by validation; no source content is accepted or stored. Completed sessions reject new evidence (`409`).

## Evidence collection process

1. **Session start**: captures repository identity, branch, starting HEAD SHA, and start timestamp; records `session_started`.
2. **While active**: filesystem watchers and the periodic Git snapshot capture file create/modify/delete/rename events with optional local SHA-256 hashes; branch switches emit `branch_changed`; commit detection emits `commit_created`; repository identity changes emit `repository_changed` and pause file/commit capture for the original session so evidence is not attributed to the wrong repository.
3. **Test/build runs**: only on explicit user action (record commands or a user-started matching VS Code task); the command runs with all output discarded, and only the sanitized label, timestamps, and real exit status are recorded.
4. **Session stop**: flushes queued evidence before completing the session on the server with ending commit SHA and timestamp; offline completions retry after reconnect.

## Git integration

- Commit metadata is read with `git rev-parse`, `git rev-list`, `git show -s --format=...`, and `git diff-tree --name-status/--numstat` (metadata only, no patches).
- Commit detection starts from the session's starting HEAD, handles multiple commits, deduplicates by commit SHA across polls and restarts, adapts safely when commit history is rewritten (baseline reset with a clear error), and tolerates detached HEAD (branch shown as `detached`) and missing Git (no crash; clear sidebar error).
- Excluded paths and secret patterns are filtered from commit changed-path lists just like working-tree activity. Path lists are capped at 200 entries per commit with a truncation flag.

## Evidence integrity

- The extension only hashes file bytes locally (SHA-256) when `codePassport.hashFileContents` is enabled; hashes and metadata are uploaded, never file contents or diffs.
- The backend computes a per-session SHA-256 hash chain over canonical JSON of each accepted event and verifies it on retrieval. Tampered fields are flagged as `hash_mismatch`, deleted events as sequence gaps/missing evidence, and legacy events without chain fields as `unverifiable` rather than dropped.
- Signing stays on the backend attestation service; the extension never holds private keys and no second signing system is introduced.

## How to verify evidence

1. Connect and run a session with a commit and a test/build run.
2. Open the sidebar or **Code Passport: View Development Activity**. Each timeline entry shows its validation status and explanation; the **Validation & integrity** section shows counts and hash-chain status.
3. Or query the API directly with your bearer token: `GET /api/development-sessions/{id}/timeline`, `GET .../evidence`, and `GET .../integrity`. A `valid` chain means stored fields match their recorded hashes; `unverifiable` means a legacy record predates chaining; `tampered`/`broken` means modified or missing evidence.
4. Validation warnings such as `missing_commit_reference`, `duplicate_event`, `inconsistent_repository_identifier`, or `evidence_after_completion` preserve the record and explain the concern.

## Authentication

Run **Code Passport: Connect** (or click **Connect** in the sidebar). You will be asked for:

1. Backend base URL (defaults to `codePassport.apiBaseUrl`, e.g. `http://localhost:8000`). Remote backends must use `https://`; `http://` is accepted only for `localhost`/loopback addresses, and URLs containing embedded credentials are rejected.
2. Email and password for your existing Code Passport account

The password is only used for the login request and is never stored. The returned access token is stored in VS Code **SecretStorage** (`codePassport.accessToken`); non-secret session metadata (email, username, base URL, expiry) is stored in VS Code global state. Account registration is done through the backend or the existing frontend; the extension only signs in to existing accounts.

**Expired sessions**: when the token expires (backend default 30 minutes) or the backend answers `401`, the stored token is removed, the sidebar/status bar show *Session expired*, and queued evidence and pending session completion are retried after you reconnect. `Code Passport: Disconnect` removes the stored token and pauses sync; an active session stays open on the server.

## Development sessions

- **Start Development Session** requires a Git repository and a connected account. It creates the session on the backend, captures the starting branch/HEAD commit, records a `session_started` activity event, and resets the file-activity baseline. If the backend reports an active session already exists for the repository, you can resume tracking it.
- While active, the extension watches filesystem changes, refreshes the Git working-tree snapshot (debounced), detects branch changes, commit creation, and repository changes, and queues evidence events. Evidence is synced automatically when connected.
- **Stop Development Session** captures remaining changes, records `session_stopped`, completes the session on the backend with the ending commit SHA and timestamp, and clears the local active session. If the backend is unreachable, the completion is stored locally and retried on the next sync.

## Evidence sync

- Events are queued in workspace state under `codePassport.evidenceQueue.v1`, deduplicated by `event_id`, and sent in batches of up to 100.
- Failed batches are kept with attempt count and exponential backoff (30 s doubling up to 15 min). Manual **Sync Evidence** ignores backoff.
- The server deduplicates by `(session_id, event_id)` and returns `accepted`, `duplicates`, and `total_events`.
- Evidence is supporting context only: it records observable file activity, commits, and explicitly triggered test/build outcomes, not authorship, intent, or code quality. A passing test/build record only reflects the recorded exit status for that command at that commit.

## Configuration

| Setting | Default | Description |
| --- | --- | --- |
| `codePassport.apiBaseUrl` | `http://localhost:8000` | Base URL of the Code Passport backend |
| `codePassport.excludedPaths` | `[]` | Additional glob patterns relative to the repository root to exclude (e.g. `fixtures/**`, `*.generated.ts`) |
| `codePassport.syncIntervalSeconds` | `60` | Retry interval for queued evidence while a session is active (minimum 10) |
| `codePassport.hashFileContents` | `true` | Compute local SHA-256 hashes of changed files (≤ 2 MB) as evidence metadata; file contents are never stored or uploaded |
| `codePassport.captureSourceContent` | `false` | Reserved opt-in. Source-content capture is disabled by default and this extension never captures or uploads source content even if enabled |
| `codePassport.testCommand` | `""` | Optional command for **Code Passport: Record Test Run**. If empty, you are prompted each time. Only the sanitized label and exit status are recorded |
| `codePassport.buildCommand` | `""` | Optional command for **Code Passport: Record Build Run**. If empty, you are prompted each time. Only the sanitized label and exit status are recorded |

Built-in exclusions (always applied, in addition to `codePassport.excludedPaths`):

- Secret/credential files: `.env*`, `*.env`, `.envrc`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.ppk`, `*.kdbx`, `*.gpg`, `*.asc`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `id_dsa*`, `.npmrc`, `.netrc`, `.git-credentials`, `.htpasswd`, `credentials*`, `secrets*`, `*.secret`, `*.secrets`, `*.token`, `service-account*.json`
- Sensitive directories: `.git`, `.ssh`, `.aws`, `.kube`, `.gnupg`, `credentials`, `secrets`
- Dependencies and build/cache output: `node_modules`, `dist`, `build`, `out`, `coverage`, `.next`, `.nuxt`, `target`, `vendor`, `__pycache__`, `.venv`, `venv`, `.cache`, `.gradle`, `.terraform`, and related caches

Excluded files are never hashed, queued, or uploaded.

## Privacy

- Tracking is visible and manual: nothing is recorded unless you explicitly start a development session (and the extension only activates its watchers on session start).
- No keystroke logging, screenshots, terminal contents, covert monitoring, credential collection, or silent upload. Uploads happen only for evidence of an active or recently completed session, through the authenticated sync command/timer.
- Only metadata is collected: relative path, event type, timestamp, git branch, commit SHA, parent SHA, changed-path lists, diff stats, sanitized command/task labels, exit status, and optional file SHA-256 hashes. Full source files, diffs, commit messages, terminal output, environment variables, and secrets are never uploaded or stored in evidence; file bytes are hashed locally only when hashing is enabled.
- Test/build commands run with output redirected to nowhere; arguments are never recorded, and labels strip flags, URLs, env assignments, and secret-looking tokens.
- Tokens live in VS Code SecretStorage; secrets never appear in logs or workspace state.

## Known limitations

- Session creation and completion require the backend to be reachable at that moment; offline operation covers evidence queuing and deferred completion retries.
- File activity is derived from the Git working tree (`git status`); ignored directories and excluded files are intentionally invisible. Commits are detected from the session baseline onward, not replayed before the session.
- Commit changed-path lists are capped at 200 paths per commit; larger commits carry a truncation flag and stats for the whole commit.
- Rewritten history (rebase/force-push/reset) resets the commit detection baseline with a visible error and cannot recover skipped commits that were not referenced by the new history.
- Test/build capture covers explicitly recorded commands and user-started VS Code tasks whose names indicate test/build; other terminal commands are not detected. Only exit status is observed, not test counts.
- If the workspace repository changes during a session, the extension records `repository_changed` and pauses file/commit capture for that session rather than attributing unrelated repository activity to it.
- The Development Activity panel and sidebar show the active session or latest server session; full session browsing stays on the backend/frontend for now.
- Validation warnings or `unverifiable` legacy events are preserved with explanations and do not block retrieval.
