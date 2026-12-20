# Code Passport Backend

FastAPI service for storing code artifacts, their authorship metadata, approval state, and associated attestations. The AI generation and cryptographic provenance operations are explicit service integration points; the backend does not claim that an artifact is signed or logged until those services are integrated.

## Requirements

- Python 3.11+
- PostgreSQL (for shared or production deployments); SQLite is used by default for local development and tests

## Setup

From `backend/`:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

Set `DATABASE_URL` in `.env` to your PostgreSQL URL, for example:

```text
DATABASE_URL=postgresql+psycopg://postgres:postgres@localhost:5432/code_passport
```

Without a `.env` override, the service uses `sqlite:///./code_passport.db` so it can run locally without cloud credentials or a PostgreSQL server. Set `CORS_ORIGINS` to a comma-separated list of trusted frontend origins.

## Migrations and running

```powershell
alembic upgrade head
uvicorn app.main:app --reload
```

The API is available at `http://localhost:8000`; OpenAPI documentation is at `/docs`. `GET /health` checks database connectivity, so run migrations before expecting a healthy response.

## API

All successful responses use a `data` envelope. Errors use:

```json
{"error":{"code":"validation_error","message":"Request validation failed","details":[]}}
```

- `POST /api/artifacts` — submit source code, language, authorship type (`human_only`, `ai_assisted`, or `ai_autonomous`), and optional author/model/prompt metadata. The service hashes the source and prompt with SHA-256. AI-assisted artifacts are medium risk and AI-autonomous artifacts high risk; both require approval. Human-only artifacts are low risk and do not require approval.
- `GET /api/artifacts?limit=20&offset=0` — list artifacts.
- `GET /api/artifacts/{id}` — retrieve artifact details.
- `POST /api/artifacts/{id}/approve` and `/reject` — record a decision for a pending artifact. Repeated decisions return `409`.
- `POST /api/artifacts/{id}/attest` — after required approval, call the injected provenance service and persist its in-toto/DSSE/Rekor result. It returns `503` until a signing service is integrated.
- `GET /api/passports/{passport_id}` — retrieve the artifact and any persisted attestations.
- `POST /api/generate` — accepts `prompt`, `language`, and optional `ai_model`. It returns `503` until an AI agent implementation is injected as a `GenerationService`.
- `GET /health` — database-backed health check.

The `ProvenanceService` protocol in `app/services/provenance.py` is the integration boundary for the agent/crypto modules to create in-toto statements, DSSE signatures, and Rekor entries. No placeholder signatures or Rekor results are produced.

## Tests

```powershell
pytest
```

Tests use an isolated in-memory SQLite database and do not require PostgreSQL or external services.
