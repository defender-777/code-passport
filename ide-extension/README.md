# Code Passport — VS Code Extension (MVP)

Connects VS Code to your Code Passport FastAPI backend, tracks local development sessions, and syncs **supporting file-activity evidence** (metadata and hashes only). Evidence never establishes or claims human or AI authorship.

## Features

- **Connection**: connect/disconnect your Code Passport account using the existing `/api/auth/login` and `/api/auth/me` endpoints. The access token is stored only in VS Code SecretStorage; no credentials or API keys are stored in the extension or repository.
- **Repository awareness**: detects the active Git repository from the open workspace, showing repository name/identifier, branch, HEAD commit, and working-tree summary.
- **Development sessions**: start and stop named server-side sessions recording session ID, repository identifier, branch, start/end timestamps, starting/ending commit SHA, modified-file metadata, and development activity events.
- **File activity evidence**: detects create, modify, delete, and rename events from the Git working tree plus filesystem watchers, attaches SHA-256 hashes of changed files (up to 2 MB) where hashing is enabled, and queues events locally.
- **Offline queue and retry**: evidence is stored in VS Code workspace state, deduplicated by event ID locally and on the server, retried automatically with backoff while a session is active, and retried on `Code Passport: Sync Evidence`.
- **Sidebar view**: connection status, repository/branch info, active session, recent file activity, evidence counts, sync status, and action buttons (Connect, Disconnect, Start/Stop Session, Sync Evidence, View Development Activity).
- **Status bar**: current connection/tracking state; click to open the Code Passport sidebar.
- **Development Activity panel**: shows the latest server session activity and local workspace activity.
- **Logging and error handling**: all diagnostics go to the **Code Passport** Output channel.

## Requirements

- VS Code 1.85 or newer
- Git on `PATH`
- A running Code Passport backend (see `backend/README.md`) with migration `0004_development_sessions` applied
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

The extension talks to the existing FastAPI backend in `backend/`. Start it per `backend/README.md`, then apply the migration that adds development sessions and evidence events:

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
| `GET` | `/api/development-sessions/{id}/activity` | Retrieve session activity, event counts, and paginated events |

Evidence events carry: `event_id`, `session_id`, repository identifier, `event_type` (`file_created`, `file_modified`, `file_deleted`, `file_renamed`, `session_started`, `session_stopped`, `branch_changed`), relative path (and previous path for renames), optional SHA-256 content hash, git branch, commit SHA, timestamp, and `evidence_source` (`vscode-extension`). Unknown fields such as `source_code` are rejected by validation; no source content is accepted or stored.

## Authentication

Run **Code Passport: Connect** (or click **Connect** in the sidebar). You will be asked for:

1. Backend base URL (defaults to `codePassport.apiBaseUrl`, e.g. `http://localhost:8000`). Remote backends must use `https://`; `http://` is accepted only for `localhost`/loopback addresses, and URLs containing embedded credentials are rejected.
2. Email and password for your existing Code Passport account

The password is only used for the login request and is never stored. The returned access token is stored in VS Code **SecretStorage** (`codePassport.accessToken`); non-secret session metadata (email, username, base URL, expiry) is stored in VS Code global state. Account registration is done through the backend or the existing frontend; the extension only signs in to existing accounts.

**Expired sessions**: when the token expires (backend default 30 minutes) or the backend answers `401`, the stored token is removed, the sidebar/status bar show *Session expired*, and queued evidence and pending session completion are retried after you reconnect. `Code Passport: Disconnect` removes the stored token and pauses sync; an active session stays open on the server.

## Development sessions

- **Start Development Session** requires a Git repository and a connected account. It creates the session on the backend, captures the starting branch/HEAD commit, records a `session_started` activity event, and resets the file-activity baseline. If the backend reports an active session already exists for the repository, you can resume tracking it.
- While active, the extension watches filesystem changes, refreshes the Git working-tree snapshot (debounced), detects branch changes, and queues evidence events. Evidence is synced automatically when connected.
- **Stop Development Session** captures remaining changes, records `session_stopped`, completes the session on the backend with the ending commit SHA and timestamp, and clears the local active session. If the backend is unreachable, the completion is stored locally and retried on the next sync.

## Evidence sync

- Events are queued in workspace state under `codePassport.evidenceQueue.v1`, deduplicated by `event_id`, and sent in batches of up to 100.
- Failed batches are kept with attempt count and exponential backoff (30 s doubling up to 15 min). Manual **Sync Evidence** ignores backoff.
- The server deduplicates by `(session_id, event_id)` and returns `accepted`, `duplicates`, and `total_events`.
- Evidence is supporting context only: it records observable file activity, not authorship, intent, or code quality.

## Configuration

| Setting | Default | Description |
| --- | --- | --- |
| `codePassport.apiBaseUrl` | `http://localhost:8000` | Base URL of the Code Passport backend |
| `codePassport.excludedPaths` | `[]` | Additional glob patterns relative to the repository root to exclude (e.g. `fixtures/**`, `*.generated.ts`) |
| `codePassport.syncIntervalSeconds` | `60` | Retry interval for queued evidence while a session is active (minimum 10) |
| `codePassport.hashFileContents` | `true` | Compute local SHA-256 hashes of changed files (≤ 2 MB) as evidence metadata; file contents are never stored or uploaded |
| `codePassport.captureSourceContent` | `false` | Reserved opt-in. Source-content capture is disabled by default and this MVP never captures or uploads source content even if enabled |

Built-in exclusions (always applied, in addition to `codePassport.excludedPaths`):

- Secret/credential files: `.env*`, `*.env`, `.envrc`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.ppk`, `*.kdbx`, `*.gpg`, `*.asc`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `id_dsa*`, `.npmrc`, `.netrc`, `.git-credentials`, `.htpasswd`, `credentials*`, `secrets*`, `*.secret`, `*.secrets`, `*.token`, `service-account*.json`
- Sensitive directories: `.git`, `.ssh`, `.aws`, `.kube`, `.gnupg`, `credentials`, `secrets`
- Dependencies and build/cache output: `node_modules`, `dist`, `build`, `out`, `coverage`, `.next`, `.nuxt`, `target`, `vendor`, `__pycache__`, `.venv`, `venv`, `.cache`, `.gradle`, `.terraform`, and related caches

Excluded files are never hashed, queued, or uploaded.

## Privacy

- Tracking is visible and manual: nothing is recorded unless you explicitly start a development session (and the extension only activates its watchers on session start).
- No keystroke logging, screenshots, covert monitoring, credential collection, or silent upload. Uploads happen only for evidence of an active or recently completed session, through the authenticated sync command/timer.
- Only metadata is collected: relative path, event type, timestamp, git branch, commit SHA, and optional SHA-256 hash. Full source files are never read for upload or stored in evidence; file bytes are hashed locally only when hashing is enabled.
- Tokens live in VS Code SecretStorage; secrets never appear in logs or workspace state.

## Known limitations (MVP)

- Session creation and completion require the backend to be reachable at that moment; offline operation covers evidence queuing and deferred completion retries.
- File activity is derived from the Git working tree (`git status`), so ignored/untracked-build directories and excluded files are intentionally invisible; commit history is not replayed.
- `codePassport.captureSourceContent` is reserved and has no capture implementation by design.
- The Development Activity panel shows the latest server session for the account or the active session; full session browsing stays on the backend/frontend for now.
