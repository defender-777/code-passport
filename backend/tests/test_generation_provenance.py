"""Signed AI generation provenance: capture, persistence, DSSE, export, verify.

Covers G1 (server-owned metadata survives INCONCLUSIVE), G3 (requested vs
actual model, provider response ID, usage/timestamp), G2 (exported bundle),
and G4 (offline verification incl. tamper + legacy behavior).
"""

from __future__ import annotations

import base64
import hashlib
import json

import pytest
from sqlalchemy import select

from app.models import CodeArtifact, GenerationRecord, User
from app.schemas import GenerationRequest
from app.services.generation import OpenRouterGenerationService
from app.services.provenance import Ed25519RekorProvenanceService

PROMPT = "write a greeting function"
SOURCE = "def greet():\n    return 'hello'\n"


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def create_account(client, email="owner@example.com", username="owner", role="user"):
    response = client.post(
        "/api/auth/register",
        json={
            "email": email,
            "username": username,
            "password": "correct-horse-battery-staple",
        },
    )
    assert response.status_code == 201
    if role != "user":
        with client.app.state.test_session() as db:
            user = db.scalar(select(User).where(User.email == email))
            user.role = role
            db.commit()
    login = client.post(
        "/api/auth/login",
        json={"email": email, "password": "correct-horse-battery-staple"},
    )
    assert login.status_code == 200
    return login.json()["data"]["access_token"]


def install_fake_generation(client, *, model="particle-ai/particle-1:free"):
    from app.services.generation import GeneratedCode

    class FakeGenerationService:
        async def generate(self, request):
            return GeneratedCode(
                source_code=SOURCE,
                language=request.language,
                ai_model=model,
                prompt_hash="ignored",
                content_hash="ignored",
                requested_model="openrouter/free",
                provider="particle-ai",
                provider_response_id="gen-abc123",
                temperature=0.2,
                usage={"total_tokens": 42},
                finish_reason="stop",
                generation_timestamp="2026-12-27T10:00:00Z",
            )

    client.app.state.generation_service = FakeGenerationService()


def install_real_signer(client, monkeypatch, *, session_factory=None):
    from crypto.keys import generate_keypair

    pair = generate_keypair()
    monkeypatch.setenv("PASSPORT_PRIVATE_KEY", pair["private_key_pem"])
    monkeypatch.setenv("PASSPORT_PUBLIC_KEY", pair["public_key_pem"])
    client.app.state.provenance_service = Ed25519RekorProvenanceService(
        session_factory=session_factory, rekor_enabled=False
    )
    return pair


def generate_and_create(client, token):
    generated = client.post(
        "/api/generate",
        headers=auth(token),
        json={"prompt": PROMPT, "language": "python"},
    )
    assert generated.status_code == 200
    gen = generated.json()["data"]
    created = client.post(
        "/api/artifacts",
        headers=auth(token),
        json={
            "source_code": gen["source_code"],
            "language": "python",
            "generation_id": gen["generation_id"],
        },
    )
    assert created.status_code == 201
    return gen, created.json()["data"]


def approve(client, artifact_id, reviewer_token):
    response = client.post(
        f"/api/artifacts/{artifact_id}/approve", headers=auth(reviewer_token)
    )
    assert response.status_code == 200


def decode_payload(envelope):
    return json.loads(base64.b64decode(envelope["payload"]).decode("utf-8"))


# ---------------------------------------------------------------- OpenRouter


def test_openrouter_captures_requested_actual_provider_and_response_id(monkeypatch):
    import asyncio
    import httpx

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {
                "id": "gen-xyz789",
                "model": "particle-ai/particle-1:free",
                "choices": [
                    {
                        "message": {"content": "def greet():\n    return 'hi'\n"},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": 10,
                    "completion_tokens": 5,
                    "total_tokens": 15,
                },
            }

    class FakeAsyncClient:
        def __init__(self, timeout):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def post(self, url, headers, json):
            return FakeResponse()

    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)
    service = OpenRouterGenerationService(api_key="server-secret")
    result = asyncio.run(
        service.generate(GenerationRequest(prompt="greet", language="python"))
    )
    assert result.requested_model == "openrouter/free"
    assert result.ai_model == "particle-ai/particle-1:free"
    assert result.provider == "particle-ai"
    assert result.provider_response_id == "gen-xyz789"
    assert result.temperature == 0.2
    assert result.usage == {
        "prompt_tokens": 10,
        "completion_tokens": 5,
        "total_tokens": 15,
    }
    assert result.finish_reason == "stop"
    assert result.generation_timestamp.endswith("Z")


def test_openrouter_missing_response_model_is_unavailable_not_requested(monkeypatch):
    import asyncio
    import httpx

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"choices": [{"message": {"content": "x = 1\n"}}]}

    class FakeAsyncClient:
        def __init__(self, timeout):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def post(self, url, headers, json):
            return FakeResponse()

    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)
    service = OpenRouterGenerationService(api_key="server-secret")
    result = asyncio.run(
        service.generate(GenerationRequest(prompt="x", language="python"))
    )
    assert result.requested_model == "openrouter/free"
    assert result.ai_model is None
    assert result.provider is None


# ------------------------------------------------------------------ Database


def test_generation_metadata_persisted_and_survives_restart(client):
    install_fake_generation(client)
    token = create_account(client)
    gen, artifact = generate_and_create(client, token)

    assert gen["requested_model"] == "openrouter/free"
    assert gen["ai_model"] == "particle-ai/particle-1:free"
    assert gen["provider"] == "particle-ai"
    assert gen["provider_response_id"] == "gen-abc123"

    with client.app.state.test_session() as db:
        record = db.get(GenerationRecord, __import__("uuid").UUID(gen["generation_id"]))
        assert record.requested_model == "openrouter/free"
        assert record.provider == "particle-ai"
        assert record.provider_response_id == "gen-abc123"
        assert record.temperature == 0.2
        assert record.usage == {"total_tokens": 42}
        assert record.finish_reason == "stop"
        assert record.generation_timestamp == "2026-12-27T10:00:00Z"
        row = db.get(CodeArtifact, __import__("uuid").UUID(artifact["id"]))
        assert row.generation_record_id == record.id
        assert row.ai_model == "particle-ai/particle-1:free"


def test_distinct_generations_keep_distinct_models(client):
    install_fake_generation(client, model="recursive/flint-v1.1:free")
    token = create_account(client)
    gen1, art1 = generate_and_create(client, token)

    install_fake_generation(client, model="particle-ai/particle-1:free")
    gen2, art2 = generate_and_create(client, token)

    assert gen1["generation_id"] != gen2["generation_id"]
    with client.app.state.test_session() as db:
        row1 = db.get(CodeArtifact, __import__("uuid").UUID(art1["id"]))
        row2 = db.get(CodeArtifact, __import__("uuid").UUID(art2["id"]))
        assert row1.ai_model == "recursive/flint-v1.1:free"
        assert row2.ai_model == "particle-ai/particle-1:free"
        assert row1.generation_record_id != row2.generation_record_id


# --------------------------------------------------- Provenance / DSSE / export


def test_signed_payload_contains_actual_model_for_inconclusive(client, monkeypatch):
    from crypto.dsse import verify_envelope
    from crypto.keys import load_public_key

    install_fake_generation(client)
    pair = install_real_signer(
        client, monkeypatch, session_factory=client.app.state.test_session
    )
    owner = create_account(client)
    reviewer = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    gen, artifact = generate_and_create(client, owner)
    approve(client, artifact["id"], reviewer)

    attested = client.post(
        f"/api/artifacts/{artifact['id']}/attest", headers=auth(owner)
    )
    assert attested.status_code == 201
    envelope = attested.json()["data"]["dsse_envelope"]

    statement = decode_payload(envelope)
    predicate = statement["predicate"]
    assert predicate["authorship"]["type"] == "INCONCLUSIVE"
    ai_model = predicate["aiModel"]
    assert ai_model["model"] == "particle-ai/particle-1:free"
    assert ai_model["requestedModel"] == "openrouter/free"
    assert ai_model["provider"] == "particle-ai"
    assert ai_model["generationId"] == gen["generation_id"]
    assert ai_model["providerResponseId"] == "gen-abc123"
    assert ai_model["attributionType"] == "provider_reported"
    assert ai_model["used"] is True
    assert ai_model["promptHash"] == hashlib.sha256(PROMPT.encode()).hexdigest()
    assert predicate["promptHash"] == ai_model["promptHash"]
    assert (
        statement["subject"][0]["digest"]["sha256"]
        == hashlib.sha256(SOURCE.encode()).hexdigest()
    )

    assert (
        verify_envelope(envelope, load_public_key(pair["public_key_pem"]))["valid"]
        is True
    )

    bundle_response = client.get(
        f"/api/passports/{artifact['passport_id']}/bundle", headers=auth(owner)
    )
    assert bundle_response.status_code == 200
    bundle = bundle_response.json()
    provenance = bundle["ai_generation_provenance"]
    assert provenance["actual_model"] == "particle-ai/particle-1:free"
    assert provenance["requested_model"] == "openrouter/free"
    assert provenance["generation_id"] == gen["generation_id"]
    assert provenance["attribution_type"] == "provider_reported"

    from crypto.offline import verify_offline_passport

    result = verify_offline_passport(
        {
            "dsse_envelope": bundle["attestation"]["dsse_envelope"],
            "ai_generation_provenance": bundle["ai_generation_provenance"],
            "rekor": bundle["attestation"]["rekor"],
        },
        trusted_public_key_pem=pair["public_key_pem"],
        source_code=bundle["artifact"]["source_code"],
    )
    assert result["valid"] is True
    assert result["ai_generation_provenance"]["model"] == (
        "particle-ai/particle-1:free"
    )
    assert result["ai_generation_provenance"]["metadata_consistent"] is True


def test_user_submitted_artifact_model_stays_unavailable(client, monkeypatch):
    pair = install_real_signer(
        client, monkeypatch, session_factory=client.app.state.test_session
    )
    owner = create_account(client)
    reviewer = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    created = client.post(
        "/api/artifacts",
        headers=auth(owner),
        json={
            "source_code": "print('mine')\n",
            "language": "python",
            "ai_model": "client-forged-model",
        },
    )
    assert created.status_code == 201
    artifact = created.json()["data"]
    approve(client, artifact["id"], reviewer)
    attested = client.post(
        f"/api/artifacts/{artifact['id']}/attest", headers=auth(owner)
    )
    assert attested.status_code == 201
    statement = decode_payload(attested.json()["data"]["dsse_envelope"])
    ai_model = statement["predicate"]["aiModel"]
    assert ai_model["model"] is None
    assert ai_model["used"] is None


# ------------------------------------------------------------- Tamper / legacy


def _bundle_with_provenance(client, monkeypatch):
    install_fake_generation(client)
    pair = install_real_signer(
        client, monkeypatch, session_factory=client.app.state.test_session
    )
    owner = create_account(client)
    reviewer = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    _gen, artifact = generate_and_create(client, owner)
    approve(client, artifact["id"], reviewer)
    attested = client.post(
        f"/api/artifacts/{artifact['id']}/attest", headers=auth(owner)
    )
    assert attested.status_code == 201
    bundle = client.get(
        f"/api/passports/{artifact['passport_id']}/bundle", headers=auth(owner)
    ).json()
    return pair, bundle


def test_offline_tamper_detection(client, monkeypatch):
    from crypto.offline import verify_offline_passport

    pair, bundle = _bundle_with_provenance(client, monkeypatch)
    key = pair["public_key_pem"]
    source = bundle["artifact"]["source_code"]

    def verify(candidate, candidate_source=source):
        return verify_offline_passport(
            {
                "dsse_envelope": candidate["attestation"]["dsse_envelope"],
                "ai_generation_provenance": candidate.get("ai_generation_provenance"),
                "rekor": candidate["attestation"]["rekor"],
            },
            trusted_public_key_pem=key,
            source_code=candidate_source,
        )

    # Valid original passes.
    assert verify(bundle)["valid"] is True

    # Outer-only model tamper: signature still valid, consistency fails.
    import copy

    outer_tampered = copy.deepcopy(bundle)
    outer_tampered["ai_generation_provenance"]["actual_model"] = "evil/model"
    result = verify(outer_tampered)
    assert result["signature_valid"] is True
    assert result["valid"] is False
    assert result["ai_generation_provenance"]["metadata_consistent"] is False

    # Content tamper: digest fails.
    assert (
        verify(bundle, candidate_source="def greet():\n    return 'pwned'\n")["valid"]
        is False
    )

    # Signed-payload model tamper: signature fails.
    envelope = bundle["attestation"]["dsse_envelope"]
    statement = decode_payload(envelope)
    statement["predicate"]["aiModel"]["model"] = "evil/model"
    payload = base64.b64encode(
        json.dumps(statement, sort_keys=True, separators=(",", ":")).encode()
    ).decode()
    signed_tampered = copy.deepcopy(bundle)
    signed_tampered["attestation"]["dsse_envelope"] = {
        **envelope,
        "payload": payload,
    }
    result = verify(signed_tampered)
    assert result["valid"] is False
    assert result["signature_valid"] is False


def test_legacy_passport_without_provenance_still_verifies(client, monkeypatch):
    from crypto.dsse import sign_envelope
    from crypto.intoto import build_statement
    from crypto.keys import generate_keypair, load_private_key
    from crypto.offline import verify_offline_passport

    pair = generate_keypair()
    source = "print('legacy')\n"
    statement = build_statement(
        artifact_name="CP-legacy",
        content_hash=hashlib.sha256(source.encode()).hexdigest(),
        authorship_type="INCONCLUSIVE",
        human_author=None,
        ai_model={
            "used": None,
            "model": None,
            "provider": None,
            "requestedModel": None,
            "generationId": None,
            "providerResponseId": None,
            "promptHash": None,
            "generationTimestamp": None,
            "temperature": None,
            "usage": None,
            "attributionType": None,
            "raw": {},
        },
        prompt_hash=None,
        approval={"required": True, "approved": True, "status": "APPROVED"},
        risk={"level": "MEDIUM"},
    )
    envelope = sign_envelope(statement, load_private_key(pair["private_key_pem"]))
    result = verify_offline_passport(
        {"dsse_envelope": envelope},
        trusted_public_key_pem=pair["public_key_pem"],
        source_code=source,
    )
    assert result["valid"] is True
    provenance = result["ai_generation_provenance"]
    assert provenance["present"] is False
    assert provenance["status"] == "unavailable_or_legacy"
    assert provenance["model"] is None
