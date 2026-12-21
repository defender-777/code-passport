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
verification/
  bundle.py             Portable verification bundle export (directory + ZIP)
  validator.py          Offline/online bundle verification engine + safe loader
  trust.py              Trusted-signer and trusted-Rekor-log policies
  report.py             Structured reports (PASS/FAIL/NOT CHECKED, VALID/INVALID/INCOMPLETE)
  cli.py                `python -m verification.cli verify|inspect`
examples/
  local_workflow.py     End-to-end local analyze → attest → verify → Rekor
  generate_and_attest.py  OpenRouter code generation → attestation
  verify_attestation.py Verify a saved envelope + artifact file
  export_and_verify_bundle.py  Export a bundle, verify it, and run tamper scenarios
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

## Portable verification bundles

Any third party with the bundle and Python can verify a Code Passport without
the developer's machine, signing key or application environment.

```bash
# Create, export and verify locally (generated test keys, no network)
python examples/export_and_verify_bundle.py ./out

# CLI: offline is the default
python -m verification.cli verify ./out/verification-bundle.zip --offline
python -m verification.cli verify ./out/verification-bundle.zip --json
python -m verification.cli inspect ./out/verification-bundle.zip
```

### Bundle format

```
verification-bundle/
  passport.json                       passport_id, artifact identity + SHA-256, signer, transparency links
  artifact/<name>                     the exact artifact bytes
  attestation/envelope.json           signed DSSE envelope
  attestation/statement.json          in-toto Statement v1 (must match the signed payload)
  keys/public_key.pem                 Ed25519 public key used for the signature
  verification/manifest.json          every file's role, size, SHA-256, required flag + self-digest
  transparency/rekor_entry.json       optional Rekor entry evidence
  transparency/inclusion_proof.json   optional Merkle inclusion proof (RFC 6962 hashes)
  transparency/signed_checkpoint.json optional signed tree-head checkpoint note
```

Mandatory files are listed in `manifest.json` (`required_files`) and marked
`required: true`; `transparency/` files are optional. The exporter is
deterministic (sorted JSON keys, fixed ZIP timestamps, stable manifest
self-digest) and refuses to write private keys or detected API keys/tokens
into the bundle.

### Verification checks

`validate_bundle` / the CLI report each check separately as PASS, FAIL or NOT
CHECKED, and compute an overall **VALID / INVALID / INCOMPLETE** status:

| Check | What it verifies |
|---|---|
| Artifact digest | SHA-256 of `artifact/<name>` matches `passport.json` |
| DSSE signature | Ed25519 signature over the DSSE PAE bytes with the bundle's public key |
| in-toto statement | Statement v1 structure and equality with the signed payload |
| Subject binding | `subject[0]` name and digest match the actual artifact bytes |
| Bundle integrity | manifest self-digest, every file digest/size, required files, no unlisted files, valid Ed25519 key, passport key id consistency |
| Rekor inclusion | entry binds the envelope, Merkle inclusion proof verifies, signed checkpoint verified with a trusted Rekor key |

A valid signature proves only that the envelope was signed by the key in the
bundle; it does not prove the signer is trustworthy. Signer trust is a
separate check driven by a trust policy. `INCOMPLETE` means no check failed
but some evidence could not be checked (e.g. Rekor evidence without a trusted
Rekor public key); it is never reported as `VALID`.

### Trust policy

Pass a JSON file with `--trust-policy` (or build `TrustPolicy.from_dict`):

```json
{
  "trusted_key_ids": ["<sha256 key id>"],
  "require_trusted_signer": true,
  "trusted_rekor_public_keys": ["-----BEGIN PUBLIC KEY-----\n..."],
  "trusted_rekor_origins": ["rekor.sigstore.dev"],
  "allowed_rekor_log_ids": ["<rekor log id>"],
  "require_rekor_checkpoint": true
}
```

CLI shorthands: `--trusted-key-id`, `--trusted-key-pem`, `--require-trusted-signer`,
`--trusted-rekor-key`, `--trusted-rekor-origin`, `--allowed-rekor-log-id`,
`--no-require-rekor-checkpoint`.

### Rekor transparency evidence

- Offline mode reads `transparency/` files only and never makes network calls.
  It checks the entry-to-envelope binding, the RFC 6962 Merkle inclusion proof
  and the signed checkpoint note. The tree head is only reported PASS when a
  configured trusted Rekor public key verifies the checkpoint signature.
- WITHOUT trusted Rekor keys, present evidence is reported NOT CHECKED
  (`INCOMPLETE`); fetched entries alone are never treated as proof of inclusion.
  There is no fake proof data: missing proof or checkpoint is reported as
  incomplete evidence.
- `--online` fetches the recorded entry by UUID from the Rekor endpoint
  (`--rekor-url`, default `https://rekor.sigstore.dev`) and applies the same
  binding/proof/checkpoint checks. A Rekor outage is reported as
  `rekor_available: false` / NOT CHECKED (INCOMPLETE), not as a failed
  attestation.

### Reuse from FastAPI

All verification functions are plain JSON-in/JSON-out Python:

```python
from verification import TrustPolicy, create_bundle_from_attestation, validate_bundle

created = create_bundle_from_attestation(out_dir, attestation_result, code, zip_path=zip_path)
report = validate_bundle(zip_path, mode="offline", trust_policy=TrustPolicy.from_dict({...}))
# report["status"] is "VALID" | "INVALID" | "INCOMPLETE"; report["checks"] holds each check
```

`verification` depends only on the existing `crypto` package and `httpx` for the
optional online Rekor call; it makes no assumptions about the backend.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | VALID |
| 1 | INVALID (a check failed or the bundle is malformed/unsafe) |
| 2 | INCOMPLETE (no failure, some evidence not checked) |
| 3 | Execution/usage error (missing path, bad trust policy, bad arguments) |

### Security limits on untrusted bundles

The loader never extracts archives blindly: ZIP entries with absolute paths,
`..` components, backslashes, colons, duplicate entries, symlinks, encrypted
entries, control characters or nesting beyond the limit are rejected. Archive
size, total decompressed size, per-file size, file count and depth are bounded
by `BundleLimits`. JSON is size-limited and must be an object; bundle files
are never executed. Hostile keys (non-Ed25519, private-key PEM) are rejected
with safe messages, and reports never echo key material.

### Example output

```
CODE PASSPORT VERIFICATION REPORT
Status: VALID (mode: offline)
Artifact: greeting.py
Artifact SHA-256: 7d180e1afb7777ad22495996b5c0d3fa3cf8df9e420f400e2dc7782dcfaec91b
Passport ID: 61aa01dc13162c4a76dc6aebed33c022dd5a5db3b5ea699555a7975eacb448b2
Signer key id: <example-sha256-key-id>
Attestation Type: AI_ASSISTED
Checks:
[PASS] Artifact digest
[PASS] DSSE signature
[PASS] in-toto statement
[PASS] Subject binding
[PASS] Bundle integrity
[NOT CHECKED] Rekor inclusion — no Rekor transparency evidence is included in this bundle
Trust: NOT CHECKED — no trusted-signer policy configured; signature validity does not establish that the signer is trusted
Final Status: VALID
```

Changing one byte of the artifact makes verification fail:

```
[FAIL] Artifact digest — artifact bytes do not match the SHA-256 recorded in passport.json [artifact_digest_mismatch]
[FAIL] Subject binding — attestation subject digest does not match the artifact bytes [subject_digest_mismatch]
[FAIL] Bundle integrity — bundle integrity check failed: manifest_digest_mismatch: artifact/greeting.py
Final Status: INVALID
```

Changing a signature byte fails `DSSE signature` (`invalid_signature`) and
sets `Final Status: INVALID`. `examples/export_and_verify_bundle.py` runs both
scenarios end to end and prints the CLI exit codes.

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

# Export a portable verification bundle, verify it and run tamper scenarios
python examples/export_and_verify_bundle.py ./out
python -m verification.cli verify ./out/verification-bundle.zip --offline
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
- Portable verification: bundle export/layout/determinism/secrets, valid offline
  verification from directory and ZIP, artifact/envelope/signature/public-key/
  subject-digest/manifest tampering, missing files, corrupted ZIP, path
  traversal, symlink/duplicate entries, size/file/depth limits, malformed JSON,
  trusted-signer policies, Rekor evidence (valid, tampered, incomplete, missing),
  online Rekor checks with mocked HTTP transport, offline-no-network guarantee,
  and CLI exit codes/JSON/inspect.

OpenRouter live calls are not part of the test suite (no key required); Rekor tests use a mocked transport, while the example script supports a real Rekor run.

## Security notes & limitations

- Never commit `keys/` or `.env` (see `.gitignore`).
- The static analyzer is heuristic and intentionally explainable; it is not a replacement for a full SAST/security review. LLM review is optional and additive.
- The Rekor client (§ Rekor behavior) verifies that an entry exists, matches the local payload/envelope hash and that the local signature verifies. The portable verifier additionally verifies RFC 6962 Merkle inclusion proofs and signed checkpoint notes when a trusted Rekor public key is configured. Rekor Signed Entry Timestamp (SET) verification is not implemented; the online check still verifies entry binding, inclusion proof and checkpoint.
- The bundle manifest is not separately signed; its integrity comes from the manifest self-digest, full file digest checks and cross-checks against the signed attestation and artifact bytes.
- Bundles include the public key but not an identity certificate. A bundle signature verifies self-consistently; proving the signer is trusted requires a configured trust policy (trusted key id/PEM or trusted Rekor log).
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
