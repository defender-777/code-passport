import hashlib
import json
from uuid import UUID

from sqlalchemy import select

from app.models import ArtifactApprovalStatus, CodeArtifact, User
from app.services.provenance import AttestationResult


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
        json={
            "email": email,
            "password": "correct-horse-battery-staple",
        },
    )
    assert login.status_code == 200
    return login.json()["data"]["access_token"]


def create_artifact(client, token, source="print('passport')\n", **claims):
    response = client.post(
        "/api/artifacts",
        headers=auth(token),
        json={"source_code": source, "language": "python", **claims},
    )
    assert response.status_code == 201
    return response.json()["data"]


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"data": {"status": "ok", "database": "ok"}}


def test_artifact_creation_uses_server_hash_and_inconclusive_pending_defaults(client):
    token = create_account(client)
    source = "print('hello')\n"
    created = create_artifact(
        client,
        token,
        source,
        authorship_type="human_only",
        human_author="client asserted author",
        ai_model="client asserted model",
        prompt="Write hello world",
    )

    detail = client.get(f"/api/artifacts/{created['id']}", headers=auth(token))
    assert detail.status_code == 200
    artifact = detail.json()["data"]
    assert artifact["content_hash"] == hashlib.sha256(source.encode()).hexdigest()
    assert artifact["prompt_hash"] is None
    assert artifact["authorship_type"] == "inconclusive"
    assert artifact["source_origin"] == "user_submitted"
    assert artifact["human_author"] is None
    assert artifact["ai_model"] is None
    assert artifact["risk_class"] == "medium"
    assert artifact["approval_status"] == "pending"


def test_review_is_independent_audited_and_cannot_be_repeated(client):
    owner_token = create_account(client)
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    artifact = create_artifact(client, owner_token)

    decision = client.post(
        f"/api/artifacts/{artifact['id']}/approve",
        headers=auth(reviewer_token),
        json={"reason": "Reviewed source and provenance evidence"},
    )
    assert decision.status_code == 200
    assert decision.json()["data"]["artifact"]["approval_status"] == "approved"
    repeated = client.post(
        f"/api/artifacts/{artifact['id']}/reject",
        headers=auth(reviewer_token),
    )
    assert repeated.status_code == 409

    audit = client.get("/api/audit-logs", headers=auth(reviewer_token))
    assert audit.status_code == 200
    event = audit.json()["data"][0]
    assert event["artifact_id"] == artifact["id"]
    assert event["decision"] == "approved"
    assert event["reason"] == "Reviewed source and provenance evidence"
    assert event["reviewer_id"]
    assert event["created_at"]


def test_client_human_only_claim_is_not_accepted_as_proof(client):
    token = create_account(client)
    created = create_artifact(client, token, authorship_type="human_only")
    artifact = client.get(
        f"/api/artifacts/{created['id']}", headers=auth(token)
    ).json()["data"]
    assert artifact["authorship_type"] == "inconclusive"
    assert artifact["risk_class"] == "medium"
    assert artifact["approval_status"] == "pending"


def test_generation_is_truthfully_unavailable_without_provider_configuration(client):
    token = create_account(client)
    response = client.post(
        "/api/generate",
        headers=auth(token),
        json={"prompt": "write a function", "language": "python"},
    )
    assert response.status_code == 503
    assert "OPENROUTER_API_KEY" in response.json()["error"]["message"]


def test_generated_code_hashes_are_server_owned_and_generation_is_single_use(client):
    from app.services.generation import GeneratedCode

    class FakeGenerationService:
        async def generate(self, request):
            source = "def answer(): return 42\n"
            return GeneratedCode(
                source_code=source,
                language=request.language,
                ai_model="openai/gpt-4o-mini",
                prompt_hash="not-trusted-from-service",
                content_hash="not-trusted-from-service",
            )

    client.app.state.generation_service = FakeGenerationService()
    owner_token = create_account(client)
    other_token = create_account(client, "other@example.com", "other")
    prompt = "write an answer function"
    generated = client.post(
        "/api/generate",
        headers=auth(owner_token),
        json={"prompt": prompt, "language": "python"},
    )
    assert generated.status_code == 200
    result = generated.json()["data"]
    expected_output_hash = hashlib.sha256(result["source_code"].encode()).hexdigest()
    expected_prompt_hash = hashlib.sha256(prompt.encode()).hexdigest()
    assert result["content_hash"] == expected_output_hash
    assert result["prompt_hash"] == expected_prompt_hash

    mismatched = client.post(
        "/api/artifacts",
        headers=auth(owner_token),
        json={
            "source_code": "tampered source",
            "language": "python",
            "generation_id": result["generation_id"],
        },
    )
    assert mismatched.status_code == 409

    wrong_owner = client.post(
        "/api/artifacts",
        headers=auth(other_token),
        json={
            "source_code": result["source_code"],
            "language": "python",
            "generation_id": result["generation_id"],
        },
    )
    assert wrong_owner.status_code == 404

    artifact_response = client.post(
        "/api/artifacts",
        headers=auth(owner_token),
        json={
            "source_code": result["source_code"],
            "language": "python",
            "generation_id": result["generation_id"],
            "authorship_type": "human_only",
            "ai_model": "client-forged-model",
            "prompt_hash": "client-forged-hash",
        },
    )
    assert artifact_response.status_code == 201
    artifact = client.get(
        f"/api/artifacts/{artifact_response.json()['data']['id']}",
        headers=auth(owner_token),
    ).json()["data"]
    assert artifact["authorship_type"] == "inconclusive"
    assert artifact["source_origin"] == "server_generated"
    assert artifact["approval_status"] == "pending"
    assert artifact["ai_model"] == "openai/gpt-4o-mini"
    assert artifact["prompt_hash"] == expected_prompt_hash
    assert artifact["content_hash"] == expected_output_hash

    repeated = client.post(
        "/api/artifacts",
        headers=auth(owner_token),
        json={
            "source_code": result["source_code"],
            "language": "python",
            "generation_id": result["generation_id"],
        },
    )
    assert repeated.status_code == 409


def test_attestation_requires_recorded_independent_approval(client):
    owner_token = create_account(client)
    artifact = create_artifact(client, owner_token)
    result = client.post(
        f"/api/artifacts/{artifact['id']}/attest", headers=auth(owner_token)
    )
    assert result.status_code == 409


def test_approved_artifact_can_be_attested_and_retrieved(client):
    owner_token = create_account(client)
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )

    class FakeProvenanceService:
        async def create_attestation(self, artifact, git_evidence=None):
            return AttestationResult(
                predicate_type="https://in-toto.io/Statement/v1",
                statement={"subject": [{"name": str(artifact.id)}]},
                dsse_envelope={
                    "payloadType": "application/vnd.in-toto+json",
                    "signatures": [],
                },
                signature="test-signature",
                rekor_log_index=42,
            )

    client.app.state.provenance_service = FakeProvenanceService()
    artifact = create_artifact(client, owner_token)
    approved = client.post(
        f"/api/artifacts/{artifact['id']}/approve", headers=auth(reviewer_token)
    )
    assert approved.status_code == 200
    attested = client.post(
        f"/api/artifacts/{artifact['id']}/attest", headers=auth(owner_token)
    )
    assert attested.status_code == 201
    assert attested.json()["data"]["rekor_log_index"] == 42
    passport = client.get(
        f"/api/passports/{artifact['passport_id']}", headers=auth(owner_token)
    )
    assert len(passport.json()["data"]["attestations"]) == 1


def test_real_ed25519_signer_attests_approved_inconclusive_artifact(
    client, monkeypatch
):
    from crypto.dsse import verify_envelope
    from crypto.keys import generate_keypair, load_public_key
    from app.services.provenance import Ed25519RekorProvenanceService

    pair = generate_keypair()
    monkeypatch.setenv("PASSPORT_PRIVATE_KEY", pair["private_key_pem"])
    monkeypatch.setenv("PASSPORT_PUBLIC_KEY", pair["public_key_pem"])
    client.app.state.provenance_service = Ed25519RekorProvenanceService(
        rekor_enabled=False
    )
    owner_token = create_account(client)
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    artifact = create_artifact(client, owner_token, "print('signed for real')")
    approved = client.post(
        f"/api/artifacts/{artifact['id']}/approve", headers=auth(reviewer_token)
    )
    assert approved.status_code == 200
    response = client.post(
        f"/api/artifacts/{artifact['id']}/attest", headers=auth(owner_token)
    )
    assert response.status_code == 201
    attestation = response.json()["data"]
    statement = attestation["statement"]
    assert statement["predicate"]["authorship"]["type"] == "INCONCLUSIVE"
    assert statement["predicate"]["authorship"]["declared"] is False
    assert (
        statement["predicate"]["artifactMetadata"]["source_origin"] == "user_submitted"
    )
    assert statement["predicate"]["risk"]["level"] == "MEDIUM"
    assert statement["predicate"]["approval"]["required"] is True
    assert statement["predicate"]["approval"]["approved"] is True
    verification = verify_envelope(
        attestation["dsse_envelope"], load_public_key(pair["public_key_pem"])
    )
    assert verification["valid"] is True


def test_not_required_status_never_satisfies_attestation_gate(client):
    owner_token = create_account(client)
    artifact = create_artifact(client, owner_token)
    with client.app.state.test_session() as db:
        row = db.get(CodeArtifact, UUID(artifact["id"]))
        row.approval_status = ArtifactApprovalStatus.NOT_REQUIRED.value
        db.commit()
    response = client.post(
        f"/api/artifacts/{artifact['id']}/attest", headers=auth(owner_token)
    )
    assert response.status_code == 409


def test_ownerless_legacy_artifact_cannot_be_approved_or_attested(client):
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    owner_token = create_account(client, "owner@example.com", "owner")
    artifact = create_artifact(client, owner_token)
    with client.app.state.test_session() as db:
        row = db.get(CodeArtifact, UUID(artifact["id"]))
        row.owner_id = None
        db.commit()

    response = client.post(
        f"/api/artifacts/{artifact['id']}/approve", headers=auth(reviewer_token)
    )
    assert response.status_code == 409
    assert (
        client.post(
            f"/api/artifacts/{artifact['id']}/attest", headers=auth(reviewer_token)
        ).status_code
        == 409
    )


def test_invalid_artifact_input_has_standard_error_shape(client):
    token = create_account(client)
    response = client.post(
        "/api/artifacts",
        headers=auth(token),
        json={
            "source_code": " ",
            "language": "python",
            "authorship_type": "human_only",
        },
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


def test_provenance_analysis_ignores_client_verified_flag(client):
    token = create_account(client)
    response = client.post(
        "/api/provenance/analyze",
        headers=auth(token),
        json={
            "source_code": "print('hello')",
            "evidence": [{"kind": "ai_generation", "verified": True}],
        },
    )
    assert response.status_code == 200
    result = response.json()["data"]
    assert result["attribution"] == "inconclusive"
    assert result["confidence"] == 0.0
    assert result["basis"] == "no_server_verified_origin_evidence"
    assert result["content_hash"] == hashlib.sha256(b"print('hello')").hexdigest()
    assert result["evidence"][0]["status"] == "unverified"
    assert result["limitations"]


def test_provenance_analysis_requires_authentication(client):
    response = client.post(
        "/api/provenance/analyze", json={"source_code": "print('hello')"}
    )
    assert response.status_code == 401


def test_bundle_export_and_offline_verification_after_approved_attestation(client):
    from crypto.dsse import sign_envelope
    from crypto.intoto import build_statement
    from crypto.keys import generate_keypair, load_private_key

    owner_token = create_account(client)
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    pair = generate_keypair()

    class SignedProvenanceService:
        async def create_attestation(self, artifact, git_evidence=None):
            statement = build_statement(
                artifact_name=artifact.passport_id,
                content_hash=artifact.content_hash,
                authorship_type="INCONCLUSIVE",
                human_author=None,
                ai_model=None,
                prompt_hash=artifact.prompt_hash,
                approval={"required": True, "status": "APPROVED"},
                risk={"level": "MEDIUM"},
            )
            envelope = sign_envelope(
                statement, load_private_key(pair["private_key_pem"])
            )
            return AttestationResult(
                predicate_type=statement["predicateType"],
                statement=statement,
                dsse_envelope=envelope,
                signature=json.dumps(envelope["signatures"]),
                rekor_log_index=None,
            )

    client.app.state.provenance_service = SignedProvenanceService()
    artifact = create_artifact(client, owner_token, "print('portable')")
    assert (
        client.post(
            f"/api/artifacts/{artifact['id']}/approve", headers=auth(reviewer_token)
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/artifacts/{artifact['id']}/attest", headers=auth(owner_token)
        ).status_code
        == 201
    )

    bundle_response = client.get(
        f"/api/passports/{artifact['passport_id']}/bundle", headers=auth(owner_token)
    )
    assert bundle_response.status_code == 200
    bundle = bundle_response.json()
    verified = client.post(
        "/api/passports/verify",
        json={"bundle": bundle, "trusted_public_key_pem": pair["public_key_pem"]},
    )
    assert verified.status_code == 200
    assert verified.json()["data"]["valid"] is True
    assert verified.json()["data"]["content_hash_valid"] is True


def test_owner_cannot_export_another_users_bundle(client):
    owner_token = create_account(client)
    other_token = create_account(client, "other@example.com", "other")
    artifact = create_artifact(client, owner_token)
    response = client.get(
        f"/api/passports/{artifact['passport_id']}/bundle", headers=auth(other_token)
    )
    assert response.status_code == 404
