# Code Passport API

FastAPI backend for authenticated code-artifact records, evidence-first provenance, reviewer approvals, Ed25519/DSSE attestations, and Sigstore Rekor evidence. The browser UI is not an authorization boundary; every protected operation is checked by the API.

## Local setup

From the repository root:

```bash
cd backend
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
cp .env.example .env
# Set a unique AUTH_SECRET_KEY before using the service beyond local tests.
alembic upgrade head
uvicorn app.main:app --reload
```

The default database is local SQLite. For shared/deployed environments, use a managed database and run Alembic migrations as a deployment step. Never commit `.env`, API keys, passwords, private signing keys, or production credentials. `APP_ENV=test` is intended for tests; when no key is configured in development/test, the process generates an ephemeral secret that invalidates tokens after restart. Staging/production require an explicit `AUTH_SECRET_KEY` of at least 32 characters.

## Authentication and roles

- `POST /api/auth/register` creates only the standard `user` role; any client-supplied role is ignored.
- `POST /api/auth/login` returns an HS256 bearer token with a 30-minute default lifetime. Send it as `Authorization: Bearer <access_token>`.
- `GET /api/auth/me` returns the current account. Protected requests load the current role and active status from the database; role claims in tokens do not grant privileges. Inactive accounts are rejected.
- Passwords use PBKDF2-HMAC-SHA256 with 600,000 iterations and a random per-password salt. Login errors do not disclose whether an account exists.
- Supported roles are `user`, `reviewer`, and `admin`. Do not provide privileged self-registration. Provision privileged accounts only from a trusted operator shell, for example:

  ```bash
  cd backend
  .venv/bin/python -m app.security_cli --email reviewer@example.com --username reviewer --role reviewer
  ```

  The password is prompted interactively, not passed on the command line. Restrict shell access and database access to trusted operators.

The frontend keeps the access token in JavaScript module memory rather than local storage or a cookie. This avoids persistence across reloads but is still exposed to same-origin script execution (for example, an XSS compromise); use HTTPS, a strict content-security policy, safe dependency practices, and short token lifetimes. Reloading or closing the tab ends the browser session. Refresh-token rotation, server-side token revocation, account recovery, and rate limiting are not implemented here. CORS is restricted by `CORS_ORIGINS` and credentials are disabled; CORS is not authentication.

## Authorization and review policy

- Artifact creation, listing, retrieval, code generation, provenance analysis, passport retrieval, attestation, and audit access require authentication except public registration/login/health and offline bundle verification.
- Users can read only their own artifacts/passports; reviewers/admins can inspect artifacts. Unauthorized owner-scoped lookups return not found.
- New artifacts are assigned `INCONCLUSIVE` authorship, a server-computed SHA-256 content digest, medium risk, and pending approval. Client `verified`, authorship, author, model, and prompt claims are not trusted evidence.
- Provenance analysis (`POST /api/provenance/analyze`) treats client-provided evidence as unverified. It does not infer authorship from code style. A future trusted-evidence verifier must be implemented server-side before any non-inconclusive attribution is used.
- Only reviewers/admins can approve or reject. Self-review and ownerless legacy-artifact review are rejected. The reviewer, decision, optional reason, and timestamp are recorded; one decision is allowed per artifact, and the API exposes no audit update/delete operation.
- `POST /api/artifacts/{id}/attest` checks both the approved artifact state and the independent approval audit record before signing. Signing is rejected if ownership or reviewer approval cannot be verified.
- Reviewer endpoints: `GET /api/review/queue`, `POST /api/artifacts/{id}/approve`, `POST /api/artifacts/{id}/reject`, and `GET /api/audit-logs`.

## OpenRouter generation

Set these values in `backend/.env` or the deployment secret/configuration store:

```dotenv
OPENROUTER_API_KEY=
OPENROUTER_BASE_URL=https://openrouter.ai/api/v1
OPENROUTER_MODEL=openrouter/free
```

The key is backend-only; never put it in a `NEXT_PUBLIC_*` variable or browser request. Model selection is server-configured and is never accepted from the browser.

**Free-tier demo configuration (recommended):**

```dotenv
OPENROUTER_API_KEY=your_openrouter_key
OPENROUTER_BASE_URL=https://openrouter.ai/api/v1
OPENROUTER_MODEL=openrouter/free
```

`openrouter/free` lets OpenRouter select an eligible free model for each request, so the application does not depend on one vendor or a model that may later leave the free catalogue. This is suitable for the hackathon/demo workload. If you want to pin a particular free chat model instead, set `OPENROUTER_MODEL` to that model's current OpenRouter model ID, normally ending in `:free` (for example, an eligible NVIDIA Nemotron, Google Gemma, or Recursive Flint chat model). Check the live OpenRouter catalogue before pinning a model; availability, names, context windows, and provider capacity can change.

The backend uses the OpenAI-compatible `/chat/completions` endpoint and accepts either a plain text message response or typed text content parts. It records the model actually reported by OpenRouter, rather than assuming the configured router name is the model that answered. No vendor-specific model features are required. Keep prompts reasonably sized because free models can have different context limits and response behavior.

Free model availability is rate-limited and can be shared across users of the same API key. OpenRouter currently documents a default free-model limit of 20 requests per minute and 50 requests per day (with a higher daily limit for accounts that meet its credit-purchase threshold); model/provider-specific limits may also apply. Failed attempts may count toward the daily allowance, so this service deliberately does not blindly retry failed generation requests. For a demo, keep generation calls intentional and show a graceful unavailable message if the free pool is busy or rate-limited.

`POST /api/generate` returns a generation ID and server-computed SHA-256 prompt/output hashes. The backend stores the hashes and provider-reported model in an owner-bound generation record. An artifact can reference only a matching record belonging to its owner, and the record can be used once. A client-supplied model/hash is ignored. This metadata records what the configured provider reported; it is not independent proof of authorship, so generated artifacts remain `INCONCLUSIVE` and pending approval.

If no API key is configured, generation is truthfully unavailable (HTTP 503). Provider failures, malformed responses, and timeouts return a generic unavailable error and do not return credentials or fabricate a result. Review OpenRouter's current pricing, rate limits, model capabilities, and privacy terms before sending prompts or source to a hosted provider.

## Automatic evidence engine (development sessions)

IDE sessions and their evidence are supporting records only: they never assert human or AI authorship. A backend signature proves integrity and signing identity only.

All endpoints below require `Authorization: Bearer <token>` and are owner-scoped (other users receive `404`).

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/development-sessions` | Create a session (one active session per user + repository) |
| `GET` | `/api/development-sessions` | List your sessions (`status`, `limit`, `offset`) |
| `GET` | `/api/development-sessions/{id}` | Retrieve one owned session |
| `POST` | `/api/development-sessions/{id}/complete` | Complete a session (idempotent; records end commit and time) |
| `POST` | `/api/development-sessions/{id}/evidence` | Submit up to 200 metadata-only evidence events; deduplicated by `event_id` and (for commits) by `commit_sha` per session |
| `GET` | `/api/development-sessions/{id}/activity` | Session activity, event counts, and paginated events with validation |
| `GET` | `/api/development-sessions/{id}/evidence` | Paginated evidence retrieval with validation (`event_type`, `commit_sha`, `limit`, `offset`) |
| `GET` | `/api/development-sessions/{id}/timeline` | Correlated session timeline: entries, commits, file activity summary, test/build operations, linked artifacts, validation summary, integrity |
| `GET` | `/api/development-sessions/{id}/integrity` | Verify the per-session hash chain; report tampered, missing, and unverifiable evidence |

Evidence types (`event_type`): `file_created`, `file_modified`, `file_deleted`, `file_renamed`, `session_started`, `session_stopped`, `branch_changed`, `repository_changed`, `commit_created`, `test_run`, `build_run`.

- **Metadata only**: events carry `event_id`, repository identifier, relative path (and previous path for renames), optional SHA-256 content hash, branch, commit SHA, parent SHA, and `evidence_source`. `commit_created` requires commit details (`changed_paths` with change types, diff stats, truncation flag, merge flag); `test_run`/`build_run` require operation details (operation type, sanitized command label, optional task ID, start/completion timestamps, exit status, success flag, source). `repository_changed` requires previous/current repository identifiers. Unknown fields such as source code, diffs, terminal output, or commit messages are rejected by validation (HTTP 422).
- **Never claim unexplained success**: test/build evidence with `success: true` is rejected unless `exit_status` is an actual `0`.
- **Completed session restriction**: completed sessions reject all new evidence with `409 Conflict`; `session_stopped` should be submitted before completion.
- **Ownership**: session, artifact (`artifact_id`), and repository checks are enforced; optional `artifact_id` must reference an artifact owned by the caller.
- **Correlation engine** (`app/services/evidence_correlation.py`): links evidence by session ID, repository identifier, commit SHA, artifact ID, event ID, and timestamp. It preserves every record with a validation status and explanation instead of dropping suspicious evidence, flagging `missing_commit_reference`, `duplicate_event`, `duplicate_commit`, `invalid_hash`, `inconsistent_repository_identifier`, `evidence_after_completion`, `evidence_before_session_start`, `missing_evidence`, `hash_mismatch`, `hash_chain_break`, `unverifiable_evidence`, and `operation_result_unverifiable`. Linked artifacts are matched by explicit `artifact_id` or by content-hash equality (explicitly noted as not establishing authorship).
- **Evidence integrity**: new events are appended with a per-session SHA-256 hash chain over canonical JSON (`crypto.hashing.canonical_json`): `sequence`, `prev_hash`, and `event_hash` computed server-side. Retrieval verifies each stored event; modified fields are reported as `hash_mismatch` (`tampered`), deleted events as sequence gaps (`broken`), and legacy events without chain fields as `unverifiable` (status `partial`). Signing remains exclusively in the backend attestation service; no extension-held private keys or second signing system are introduced.
- **Timeline & pagination**: `/timeline` returns ordered entries with pagination (`limit`, `offset`, `total_entries`) plus complete commits, operations, file activity summary, validation summary, and integrity summary; `/evidence` supports filters and pagination.
- **Collection process**: the VS Code extension records metadata during an explicitly started session — file create/modify/delete/rename events with optional SHA-256 hashes, branch changes, commits detected from the session baseline (`git show -s`, `git diff-tree --name-status/--numstat`), repository changes, and test/build runs explicitly triggered by the user (exit status only; output discarded). The backend accepts only validated metadata and computes integrity fields.
- **Privacy boundaries**: no source content, full diffs, commit messages, terminal output, keystrokes, screenshots, environment variables, or secrets are accepted or stored. The extension holds no signing keys; signing stays in the backend attestation service (signature proves integrity/signing identity only, never authorship).
- **Known limitations**: commit evidence is detected only from the session baseline onward; changed-path lists are capped at 500 per commit in validation (extension caps at 200 with a truncation flag); legacy events created before hash chaining are reported `unverifiable` rather than rewritten; hash-chain gaps indicate missing rows and are not auto-repaired; validation warnings do not block retrieval; evidence never establishes human or AI authorship.
- **How to verify evidence**: retrieve `/api/development-sessions/{id}/timeline` or `/evidence` and inspect each event's `validation.status`/`issues`, plus `/integrity` for hash-chain status (`valid`, `partial`, `broken`, `tampered`, `empty`, `verified_events`, `tampered_events`, `missing_sequences`). A `valid` chain means stored event fields match the server-computed SHA-256 chain; it does not prove authorship or external facts beyond the recorded metadata.

## Migrations

The migration chain is linear:

```text
0001_initial -> 0002_rekor_evidence -> 0003_auth_approval_security
-> 0004_development_sessions -> 0005_active_session_uniqueness
-> 0006_automatic_evidence_engine (head)
```

The existing Rekor migration `0002_rekor_evidence.py` is preserved. `0003_auth_approval_security` adds auth/role fields, ownership and reviewer audit records, plus server-owned generation hashes and their artifact link. `0004` adds development sessions and evidence events, `0005` enforces one active session per owner/repository, and `0006` adds git/test/build evidence metadata (repository identifier, parent SHA, artifact link, JSON details), per-session hash-chain fields, the extra event-type CHECK values, and a partial unique index for commit evidence per session. `0006` downgrade deletes rows using the new event types before restoring the old constraint; back up first.

```bash
cd backend
alembic heads
alembic upgrade head
alembic current
```

For an existing database already at `0002_rekor_evidence`, run `alembic upgrade head`. A downgrade from 0003 to 0002 is supported, but removes auth fields, generation records, ownership links, and approval audit data; back up first and do not use as a routine rollback. Test migrations against a copy before deployment.

## Signing, Rekor, and offline verification

The signing service builds an in-toto provenance statement and DSSE envelope, then signs with the configured Ed25519 identity. Private-key settings (`PASSPORT_PRIVATE_KEY`, `PASSPORT_PRIVATE_KEY_PATH`) must remain server-side. If local development auto-generates keys, securely preserve the private key and distribute the matching public key through a trusted channel; a public key embedded in a bundle is not a trust anchor.

Rekor is optional. Configure `REKOR_ENABLED`, `REKOR_URL`, and, when verifying inclusion, the trusted `REKOR_PUBLIC_KEY` and expected `REKOR_ORIGIN`. Rekor UUID, log index, integrated time, log ID, entry URL, and inclusion proof are retained when returned. Publication is not represented as successful when the service fails, and a proof is marked verified only when a trusted checkpoint key validates it.

- Export an owner/reviewer-authorized bundle with `GET /api/passports/{passport_id}/bundle`.
- Verify a bundle with `POST /api/passports/verify`, providing `bundle` and a separately trusted `trusted_public_key_pem`; optionally provide `trusted_rekor_public_key_pem` and `expected_rekor_origin` to verify Rekor inclusion.
- The offline verifier checks the DSSE signature and in-toto statement, and can compare supplied source bytes with the signed content hash. Embedded bundle keys are never elevated to trust anchors. Without trusted Rekor key material, Rekor inclusion remains unverified.
- Online stored-entry verification is available at `GET /api/passports/{passport_id}/rekor/verify` and requires a configured trusted Rekor checkpoint key.

## Configuration reference

See [`backend/.env.example`](.env.example). `CORS_ORIGINS` should contain only the deployed frontend origins. Use TLS, restricted database/network access, secret management, and backups in production. Public deployment should additionally add rate limits, monitoring, incident response, and an operational reviewer-provisioning process.

## Tests and quality checks

From the repository root, with dependencies installed in `backend/.venv`:

```bash
APP_ENV=test AUTH_SECRET_KEY=local-test-secret-do-not-use-in-production \
PYTHONPATH=backend:. backend/.venv/bin/pytest -q tests backend/tests
backend/.venv/bin/ruff check agent crypto tests backend/app backend/migrations backend/tests
```

The tests cover auth and role enforcement, inactive accounts and JWT validation, ownership, independent audited approval, inconclusive attribution, server-owned OpenRouter generation hashes, safe provider failures, Ed25519/DSSE signing, Rekor behavior, bundle export, offline verification, development sessions, git commit evidence and deduplication, branch/repository change evidence, test/build evidence validation, hash-chain integrity (tampering and missing events), legacy evidence compatibility, correlation warnings, timeline pagination, linked artifacts, ownership checks, and completed-session restrictions. OpenRouter tests use a mocked provider; they do not require a live key or make paid calls.
