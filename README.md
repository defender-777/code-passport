# Code Passport — AI Provenance & Cryptographic Attestation Modules

[![CI](https://github.com/defender-777/code-passport/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/defender-777/code-passport/actions/workflows/ci.yml)

Reusable Python modules that turn an artifact into a verifiable **Code Passport**:

1. **AI Provenance Officer** (`agent/`) — declared authorship scenario, static (and optional LLM) security risk analysis, risk classification (LOW/MEDIUM/HIGH), model metadata processing, policy-based human-approval decisions, structured JSON.
2. **OpenRouter integration** (`agent/openrouter.py`) — env-var API key, configurable model, prompt submission, code generation, response parsing, token usage metadata, structured errors.
3. **Cryptographic engine** (`crypto/`) — SHA-256 content/metadata hashing and tamper detection; Ed25519 key generation, loading, signing and verification. Private keys are never returned in API results.
4. **in-toto Statement v1 + DSSE** (`crypto/intoto.py`, `crypto/dsse.py`) — real in-toto Statement v1 (`https://in-toto.io/Statement/v1`) wrapped in a DSSE envelope signed with Ed25519 over the DSSE PAE encoding.
5. **FastMCP server** (`mcp-server/server.py`) — seven independently callable tools with typed input/output schemas.
6. **Sigstore Rekor** (`crypto/rekor.py`) — configurable endpoint, DSSE attestation submission, entry retrieval, published-record verification, graceful failure when Rekor is unavailable.

The repository includes the reusable library/MCP wrapper described above and an integrated FastAPI application (`backend/`) with a Next.js client (`frontend/`). For authentication, reviewer approvals, OpenRouter generation, migrations, and application security boundaries, see [`backend/README.md`](backend/README.md) and [`frontend/README.md`](frontend/README.md).

## Repository layout

```
agent/
  config.py             Environment settings
  openrouter.py         OpenRouter API client
  risk_analyzer.py      Static security rules (LOW/MEDIUM/HIGH)
  provenance.py         AI Provenance Officer + approval policies
  passport_service.py   Reusable service interface (FastAPI-ready)
crypto/
  hashing.py            SHA-256 content/metadata hashes, tamper detection
  keys.py               Ed25519 keypair generation/loading/signing/verifying
  intoto.py             in-toto Statement v1 build + validation
  dsse.py               DSSE PAE, envelope signing and verification
  rekor.py              Sigstore Rekor client
mcp-server/
  server.py             FastMCP server exposing the seven tools
examples/
  local_workflow.py     End-to-end local analyze → attest → verify → Rekor
  generate_and_attest.py  OpenRouter code generation → attestation
  verify_attestation.py Verify a saved envelope + artifact file
tests/                  pytest suite (mocked OpenRouter/Rekor + live-ready Rekor client)
requirements.txt        Runtime dependencies
requirements-dev.txt    Test dependencies
.env.example            Configuration template
```

## Setup

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt -r backend/requirements-dev.txt
cp .env.example .env                     # fill in OPENROUTER_API_KEY if using generation
PYTHONPATH=backend python -m pytest -q tests backend/tests
```

Python 3.10+ recommended (tested on 3.12).

## Configuration (`.env`)

| Variable | Purpose | Default |
|---|---|---|
| `OPENROUTER_API_KEY` | OpenRouter API key | — |
| `OPENROUTER_MODEL` | Default model (swap anytime) | `openai/gpt-4o-mini` |
| `OPENROUTER_BASE_URL` | OpenRouter-compatible API base | `https://openrouter.ai/api/v1` |
| `OPENROUTER_TIMEOUT` | Request timeout (seconds) | `60` |
| `PASSPORT_PRIVATE_KEY_PATH` / `PASSPORT_PUBLIC_KEY_PATH` | Ed25519 key files | `keys/private_key.pem`, `keys/public_key.pem` |
| `PASSPORT_PRIVATE_KEY` / `PASSPORT_PUBLIC_KEY` | Inline PEM or base64 PEM | — |
| `PASSPORT_AUTO_GENERATE_KEYS` | Create key files on first use if missing | `true` |
| `REKOR_URL` | Rekor endpoint | `https://rekor.sigstore.dev` |
| `REKOR_TIMEOUT` | Rekor request timeout (seconds) | `15` |
| `REKOR_ENABLED` | Disable Rekor calls entirely | `true` |
| `MCP_TRANSPORT` / `MCP_HOST` / `MCP_PORT` | MCP server transport settings | `stdio` / `127.0.0.1` / `8765` |

Private key files are written with `0600` permissions. Inline keys take precedence over files; if only a private key is configured, the public key is derived from it.

## Authorship model (important)

Authorship is **never inferred from code style**. The standalone library can record a declared scenario and supplied generation events as declarations, not independent proof:

- the declared scenario (`HUMAN_ONLY`, `AI_ASSISTED`, `AI_AUTONOMOUS`), and
- recorded generation events / model metadata supplied by the workflow.

Every standalone analysis result and in-toto predicate identifies its basis. The optional LLM review (`use_llm=True`) only contributes additional **security** findings; it is explicitly prompted not to judge authorship. The integrated HTTP API is stricter: it ignores client authorship and `verified` claims, defaults to `INCONCLUSIVE`, and requires server-verified evidence before using a different attribution. Generated prompt/output hashes are server-computed and do not independently prove human or machine authorship.

## Approval policy

Defaults (`default` policy):

| Scenario | Human approval required when |
|---|---|
| `HUMAN_ONLY` | Never |
| `AI_ASSISTED` | Risk is `MEDIUM` or `HIGH` |
| `AI_AUTONOMOUS` | Always |

Policies `strict` and `permissive` are also provided, or pass a dict of `{scenario: "NEVER"|"ALWAYS"|"LOW"|"MEDIUM"|"HIGH"}`.

Risk levels are derived from static findings (`HIGH` finding or score ≥ 60 → HIGH; any `MEDIUM` finding or score ≥ 15 → MEDIUM; otherwise LOW). Rules cover hardcoded secrets, `eval`/`exec`, shell execution, unsafe deserialization, SQL interpolation, weak hashes, disabled TLS verification, insecure randomness, template autoescape off, path traversal and debug mode.

## Attestation format

**in-toto Statement v1** (`predicateType = https://code-passport.dev/attestation/provenance/v1`):

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [{"name": "artifact.py", "digest": {"sha256": "<hex>"}}],
  "predicateType": "https://code-passport.dev/attestation/provenance/v1",
  "predicate": {
    "artifactId": "artifact.py",
    "contentHash": {"algorithm": "sha256", "value": "<hex>"},
    "authorship": {"type": "AI_ASSISTED", "declared": true, "humanAuthor": "...", "generationEvents": []},
    "aiModel": {"model": "...", "provider": "..."},
    "promptHash": "<sha256 hex or null>",
    "approval": {"required": true, "status": "PENDING_HUMAN_APPROVAL", ...},
    "risk": {"level": "MEDIUM", "findings": []},
    "timestamp": "2026-12-15T15:31:26Z"
  }
}
```

**DSSE envelope** (`payloadType = application/vnd.in-toto+json`): payload is the canonical JSON bytes of the statement, base64-encoded; each signature is Ed25519 over `DSSEv1 <len(type)> <type> <len(payload)> <payload>` (`crypto/dsse.py::pae`). Signatures include `keyid` = SHA-256 fingerprint of the raw Ed25519 public key. Verification re-computes PAE and validates the statement.

## Service interfaces (callable from FastAPI)

Import from `agent.passport_service`. All inputs/outputs are plain JSON-compatible dicts; no exceptions escape for expected failures (structured `{"ok": false, "error": ..., "code": ...}` instead).

| Function | Purpose | Key inputs | Result |
|---|---|---|---|
| `analyze_code(...)` | Provenance Officer risk/approval analysis | `code`, `artifact_metadata`, `authorship_scenario`, `model_metadata`, `generation_events`, `filename`, `use_llm`, `policy` | `{ok, timestamp, artifact, authorship, model_metadata, risk, approval}` |
| `generate_code(prompt, ...)` | OpenRouter code generation | `prompt`, `language`, `model`, `system_prompt`, `temperature`, `max_tokens` | `{ok, code, language, model, usage, finish_reason, response_id, prompt}` or error dict |
| `calculate_hash(content, metadata=None)` | SHA-256 hashes | `content`, `metadata` | `{ok, algorithm, content_hash, metadata_hash}` |
| `verify_hash(content, expected_hash)` | Detect content modification | `content`, `expected_hash` | `{ok, valid, tampered, expected_hash, actual_hash}` |
| `create_passport_data(code, artifact_name, ...)` | Hashes + analysis + approval + unsigned statement | `code`, `artifact_name`, `authorship_scenario`, `human_author`, `model_metadata`, `prompt`, `generation_events`, `approval`, ... | `{ok, artifact, hashes, analysis, statement, approval}` |
| `create_attestation(code, artifact_name, ...)` | End-to-end: passport data + signed DSSE envelope | same as `create_passport_data` | `{ok, passport_data, statement, envelope, key_id, algorithm, public_key_pem}` |
| `sign_attestation(statement, private_key_pem=None)` | Validate statement and sign DSSE envelope | `statement` | `{ok, envelope, payloadType, key_id, algorithm, public_key_pem}` |
| `verify_attestation(envelope, public_key_pem=None, verify_statement=True)` | Verify DSSE signature + statement | `envelope` | `{ok, valid, signer_key_id, statement, artifact_name, content_hash, content_hash_matches, error?}` |
| `publish_to_rekor(envelope, public_key_pem=None, rekor_url=None)` | Submit signed attestation to Rekor | `envelope` | `{ok, uuid, log_index, integrated_time, log_id, entry_url, rekor_available}` or structured error |
| `verify_rekor_entry(uuid, envelope, ...)` | Verify published record against local envelope | `uuid`, `envelope` | `{ok, verified, signature_valid, hash_match, ...}` |
| `retrieve_rekor_entry(uuid, ...)` | Fetch + decode a Rekor entry | `uuid` | `{ok, uuid, body, log_index, integrated_time}` |
| `get_public_key_info()` / `ensure_keypair()` | Load/create configured identity; public info only | — | `{key_id, algorithm, public_key_pem, public_key_b64, source}` |

Example FastAPI handler:

```python
from fastapi import FastAPI
from agent import passport_service as passport

app = FastAPI()

@app.post("/attest")
def attest(payload: dict):
    result = passport.create_attestation(
        payload["code"],
        artifact_name=payload["artifact_name"],
        authorship_scenario=payload.get("authorship_scenario", "HUMAN_ONLY"),
        human_author=payload.get("human_author"),
        model_metadata=payload.get("model_metadata"),
        prompt=payload.get("prompt"),
    )
    if not result.get("ok"):
        return {"ok": False, "error": result.get("error")}
    return {
        "statement": result["statement"],
        "envelope": result["envelope"],
        "key_id": result["key_id"],
        "risk": result["passport_data"]["analysis"]["risk"]["level"],
        "approval_required": result["passport_data"]["approval"]["required"],
    }
```

## FastMCP server

```bash
python mcp-server/server.py                       # stdio (default for MCP clients)
python mcp-server/server.py --transport sse --port 8765
```

Seven tools, each independently callable with typed schemas:

| Tool | Input schema (fields) | Output |
|---|---|---|
| `analyze_code` | `code`, `artifact_name?`, `authorship_scenario?`, `artifact_metadata?`, `model_metadata?`, `generation_events?`, `filename?`, `use_llm?` | Provenance Officer JSON |
| `generate_code` | `prompt`, `language?`, `model?`, `system_prompt?`, `temperature?`, `max_tokens?` | Generated code + usage JSON |
| `calculate_hash` | `content`, `metadata?` | SHA-256 hashes |
| `sign_attestation` | `statement`, `private_key_pem?` | Signed DSSE envelope + public key info |
| `verify_attestation` | `envelope`, `public_key_pem?`, `verify_statement?` | Verification JSON |
| `create_passport_data` | `code`, `artifact_name`, `authorship_scenario?`, `human_author?`, `artifact_metadata?`, `model_metadata?`, `prompt?`, `prompt_hash?`, `generation_events?`, `filename?`, `use_llm?`, `approval?` | Passport data incl. unsigned statement |
| `publish_to_rekor` | `envelope`, `public_key_pem?`, `rekor_url?` | Rekor entry reference or graceful error |

## Rekor behavior

- Uses `POST /api/v1/log/entries` with a `dsse` v`0.0.1` entry (`proposedContent.envelope` + base64 PEM verifier).
- Returns the log UUID, index, integrated time and entry URL.
- `verify_rekor_entry` retrieves the entry, verifies the local Ed25519 DSSE signature, and compares Rekor's recorded payload/envelope hash against the local envelope.
- If Rekor is unreachable, times out, returns HTTP errors, is disabled, or is not configured, results come back as `{"ok": false, "rekor_available": false, "error": ..., "code": ...}` — local signing/verification keeps working.
- Live verification: `python examples/local_workflow.py --rekor` successfully submitted to `https://rekor.sigstore.dev` and verified the returned record locally.

## Examples

```bash
# Full local workflow (temp keys, analysis, statement, DSSE sign/verify, tamper detection)
python examples/local_workflow.py
# Also publish + verify on Rekor
python examples/local_workflow.py --rekor

# OpenRouter code generation + signed attestation (needs OPENROUTER_API_KEY)
python examples/generate_and_attest.py \
  --prompt "Write a Python function that reverses a string" \
  --scenario AI_AUTONOMOUS --out ./out

# Verify saved outputs
python examples/verify_attestation.py \
  --envelope out/envelope.dsse.json --public-key out/public_key.pem \
  --artifact out/generated_code.py
```

## Tests

From the repository root, `PYTHONPATH=backend python -m pytest -q tests backend/tests` runs the complete root and backend suites. The root tests cover:

- SHA-256 vectors, metadata canonical hashing, modification/tamper detection.
- Ed25519 generation, 0600 key files, env/base64 key loading, private-key non-exposure.
- DSSE PAE spec vector, sign/verify, tamper and wrong-key detection, malformed envelopes.
- in-toto Statement v1 shape and validation.
- Provenance Officer risk levels, redaction, approval policies, scenario validation, optional LLM review and error handling.
- OpenRouter request/response parsing, model swapping, auth, HTTP/timeout/network error handling (mocked transport).
- Rekor submission, retrieval, verification, tamper detection, graceful unavailability (mocked transport).
- Service end-to-end flow and FastAPI-facing JSON outputs.
- FastMCP tool registration (all seven tools + schemas) and individual tool calls.

OpenRouter live calls are not part of the test suite (no key required); Rekor tests use a mocked transport, while the example script supports a real Rekor run.

## Security notes & limitations

- Never commit `keys/` or `.env` (see `.gitignore`).
- The static analyzer is heuristic and intentionally explainable; it is not a replacement for a full SAST/security review. LLM review is optional and additive.
- Rekor inclusion verification requires a separately trusted Rekor checkpoint key and expected origin; bundle-embedded keys are not trust anchors. Online and offline inclusion-proof verification are implemented. Do not treat an inclusion proof as verified when trust material is absent or validation fails.
- Authorship is not proven by a declaration, source style, or provider model name. The integrated API persists `INCONCLUSIVE` unless a trusted server-side verification process establishes otherwise; review/approval records who made a decision but do not themselves prove authorship.


## CI and development workflow

GitHub Actions runs the Python test suite, import/startup checks, Ruff linting and changed-file formatting checks, dependency auditing, Bandit, Gitleaks, and CodeQL on branch pushes and pull requests targeting `main`. Actions are pinned to full commit SHAs, and Python CI dependencies are installed from a hash-locked Python 3.11 file. The Next.js frontend also receives lint, TypeScript, production-build, and full npm dependency-audit checks; lifecycle scripts are disabled during installation. See [`docs/CI_CD_GUIDE.md`](docs/CI_CD_GUIDE.md) for scan behavior, lock maintenance, failure triage, and recommended branch protection. No Docker image is built because this repository does not currently define a Dockerfile.

From the repository root, use Python 3.11+ to install both development dependency sets and run the full test suite:

```bash
python -m pip install -r requirements-dev.txt -r backend/requirements-dev.txt
PYTHONPATH=backend python -m pytest -q tests backend/tests
ruff check .
```

For the frontend checks, run `npm ci --ignore-scripts`, `npm run lint`, `npx tsc --noEmit`, `npm run build`, and `npm audit` from `frontend/`. For the exact Python versions used in CI, install `requirements-ci.lock` as shown in the CI guide.

Before opening a pull request, run the dependency and Bandit scans documented in the CI guide; resolve failures and avoid committing credentials or unrelated formatting changes.
