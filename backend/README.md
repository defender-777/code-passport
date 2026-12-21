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

## Migrations

The migration chain is linear:

```text
0001_initial -> 0002_rekor_evidence -> 0003_auth_approval_security (head)
```

The existing Rekor migration `0002_rekor_evidence.py` is preserved. The 0003 migration adds auth/role fields, ownership and reviewer audit records, plus server-owned generation hashes and their artifact link.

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

The tests cover auth and role enforcement, inactive accounts and JWT validation, ownership, independent audited approval, inconclusive attribution, server-owned OpenRouter generation hashes, safe provider failures, Ed25519/DSSE signing, Rekor behavior, bundle export, and offline verification. OpenRouter tests use a mocked provider; they do not require a live key or make paid calls.
