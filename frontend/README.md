# Code Passport Frontend

Next.js 15 / React / TypeScript web client for the authenticated Code Passport API. The UI supports registration/login, an evidence-first code workspace, owner-scoped artifact dashboard, reviewer queue and audit history, and passport inspection. All authorization is enforced by the backend; frontend guards and role-aware navigation are usability controls only.

## Requirements and installation

Use Node.js 18.18 or later (Node.js 20 LTS or later recommended) and npm:

```bash
cd frontend
npm ci
cp .env.example .env.local
```

Set `NEXT_PUBLIC_API_URL=http://localhost:8000` in `.env.local` for local development, then run `npm run dev`. `NEXT_PUBLIC_API_URL` is a public API origin, not a secret. Never put API keys, JWT signing secrets, passwords, or private signing keys in a `NEXT_PUBLIC_*` variable.

## Start the backend

In a separate terminal:

```bash
cd backend
python -m pip install -r requirements-dev.txt
cp .env.example .env
# Set a unique AUTH_SECRET_KEY; configure OPENROUTER_API_KEY only on the server if generation is wanted.
alembic upgrade head
uvicorn app.main:app --reload
```

See [`backend/README.md`](../backend/README.md) for reviewer provisioning, OpenRouter settings, migrations, signing/Rekor configuration, and security limitations.

## Authentication and session handling

- `/auth` provides registration and login. Registration creates a standard user and then authenticates that account.
- The bearer access token is kept in JavaScript module memory only. It is not written to `localStorage`, `sessionStorage`, or a cookie. The session is intentionally lost on reload/close and expires at the server-issued lifetime (30 minutes by default); logout, expiry, or a 401 clears it.
- This is a browser bearer-token architecture, not an HttpOnly-cookie/BFF design. In-memory storage reduces persistence but does not protect against same-origin script execution or XSS. Deploy over HTTPS, use a strict content-security policy, keep dependencies current, and avoid unsafe HTML/script injection. Refresh-token rotation and server-side revocation are not implemented.
- Workspace and dashboard require a client session; review navigation is shown for reviewer/admin roles. These route guards do not secure API data. The backend fetches current account status/role from the database and enforces ownership and reviewer permissions on every request.

## Workspace and evidence model

The `/workspace` flow supports:

1. Generate code through authenticated `POST /api/generate` (only when the backend is configured with an OpenRouter key) or import/paste existing source.
2. Request `POST /api/provenance/analyze`; compare the backend content digest with the exact source before continuing.
3. Create an owned artifact record. The server computes SHA-256 and assigns `INCONCLUSIVE`, medium risk, and pending approval by default.
4. Inspect the passport ID, saved status, digest, and any generated prompt/model metadata.

OpenRouter key/model configuration stays on the backend. Generated prompt/output hashes are computed and persisted server-side; the returned generation ID is owner-bound and single-use when attached to an artifact. Provider-reported model metadata is not independent authorship proof. Client-supplied `verified`, authorship, author, model, prompt, or evidence claims are not trusted. Code style is not used to infer authorship. Artifacts remain inconclusive until a trusted evidence-verification process exists, and they require independent review before attestation.

The dashboard lists only the signed-in standard user's artifacts; reviewer/admin accounts see all artifacts returned to their privileged account. Artifact results are paginated, and pending/reviewed dashboard counts are explicitly limited to the current page. The `/review` page provides reviewer/admin queue inspection, approve/reject actions with an optional reason, and audit history. A standard user cannot perform reviewer actions; backend authorization remains authoritative. Attestation is server-gated by an independent approval record.

## Passport bundles and verification

Authorized users can retrieve passport details and export bundles from the API. Offline bundle verification is available via `POST /api/passports/verify`; provide a separately trusted Ed25519 public key, and optionally a trusted Rekor checkpoint key and expected Rekor origin. Never trust a key merely because it is embedded in a bundle. See the backend README for the API request contract and caveats.

## Development and validation

```bash
npm ci --ignore-scripts
npm run lint
npx tsc --noEmit
npm run build
npm audit
```

The repository currently has no dedicated frontend unit/browser-test runner. Manually verify registration, login/logout, reload/session expiry, protected routes, authenticated API calls, owner isolation, generation/import, source-change hash invalidation, reviewer queue decisions, audit display, and narrow/mobile layouts against a test backend.


## Code Passport workspace lifecycle

The workspace supports two server-recorded intake paths:

- **Generate with server**: the backend calls the configured OpenRouter provider and stores a generation record with server-computed prompt and output SHA-256 digests and provider-reported model metadata.
- **Submit existing source**: the user supplies source code; the artifact is marked `user_submitted`.

The `source_origin` field is an intake-path record, not proof of human or AI authorship. Authorship remains `INCONCLUSIVE` unless independent origin evidence is available. Both paths require independent reviewer approval before an attestation can be created.

After approval, the artifact owner can create a DSSE/in-toto attestation from the workspace. If Rekor publication is configured, the workspace can request a fresh inclusion-proof verification against the backend's configured Rekor trust anchor. A signed local attestation and a verified transparency-log inclusion proof are displayed as separate states.
