import hashlib

from app.services.provenance import AttestationResult


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"data": {"status": "ok", "database": "ok"}}


def test_artifact_lifecycle_and_passport(client):
    payload = {
        "source_code": "print('hello')\n",
        "language": "python",
        "authorship_type": "ai_assisted",
        "ai_model": "openrouter/test-model",
        "prompt": "Write hello world",
    }
    created = client.post("/api/artifacts", json=payload)
    assert created.status_code == 201
    ids = created.json()["data"]

    detail = client.get(f"/api/artifacts/{ids['id']}")
    assert detail.status_code == 200
    artifact = detail.json()["data"]
    assert (
        artifact["content_hash"]
        == hashlib.sha256(payload["source_code"].encode()).hexdigest()
    )
    assert (
        artifact["prompt_hash"]
        == hashlib.sha256(payload["prompt"].encode()).hexdigest()
    )
    assert artifact["risk_class"] == "medium"
    assert artifact["approval_status"] == "pending"

    approved = client.post(f"/api/artifacts/{ids['id']}/approve")
    assert approved.status_code == 200
    assert approved.json()["data"]["artifact"]["approval_status"] == "approved"
    assert client.post(f"/api/artifacts/{ids['id']}/reject").status_code == 409

    passport = client.get(f"/api/passports/{ids['passport_id']}")
    assert passport.status_code == 200
    assert passport.json()["data"]["attestations"] == []

    listing = client.get("/api/artifacts?limit=10&offset=0")
    assert listing.status_code == 200
    assert listing.json()["data"]["total"] == 1
    assert listing.json()["data"]["items"][0]["id"] == ids["id"]


def test_client_human_only_claim_is_not_accepted_as_proof(client):
    response = client.post(
        "/api/artifacts",
        json={
            "source_code": "x = 1",
            "language": "python",
            "authorship_type": "human_only",
        },
    )
    assert response.status_code == 201
    artifact = client.get(f"/api/artifacts/{response.json()['data']['id']}").json()[
        "data"
    ]
    assert artifact["authorship_type"] == "inconclusive"
    assert artifact["risk_class"] == "medium"
    assert artifact["approval_status"] == "pending"


def test_generation_is_explicitly_unavailable_until_integrated(client):
    response = client.post(
        "/api/generate",
        json={"prompt": "write a function", "language": "python"},
    )
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "http_error"


def test_configured_provenance_service_creates_passport_attestation(client):
    class FakeProvenanceService:
        async def create_attestation(self, artifact):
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
    created = client.post(
        "/api/artifacts",
        json={
            "source_code": "print('signed')",
            "language": "python",
            "authorship_type": "human_only",
        },
    ).json()["data"]

    approved = client.post(f"/api/artifacts/{created['id']}/approve")
    assert approved.status_code == 200
    attested = client.post(f"/api/artifacts/{created['id']}/attest")
    assert attested.status_code == 201
    assert attested.json()["data"]["rekor_log_index"] == 42
    passport = client.get(f"/api/passports/{created['passport_id']}")
    assert len(passport.json()["data"]["attestations"]) == 1


def test_pending_artifact_cannot_be_attested(client):
    created = client.post(
        "/api/artifacts",
        json={
            "source_code": "print('pending')",
            "language": "python",
            "authorship_type": "ai_assisted",
        },
    ).json()["data"]
    response = client.post(f"/api/artifacts/{created['id']}/attest")
    assert response.status_code == 409


def test_invalid_artifact_input_has_standard_error_shape(client):
    response = client.post(
        "/api/artifacts",
        json={
            "source_code": " ",
            "language": "python",
            "authorship_type": "human_only",
        },
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


def test_portable_bundle_export_and_offline_verification(client):
    import json

    from crypto.dsse import sign_envelope
    from crypto.intoto import build_statement
    from crypto.keys import generate_keypair, load_private_key

    pair = generate_keypair()

    class SignedProvenanceService:
        async def create_attestation(self, artifact):
            statement = build_statement(
                artifact_name=artifact.passport_id,
                content_hash=artifact.content_hash,
                authorship_type=artifact.authorship_type.upper(),
                human_author=artifact.human_author,
                ai_model=None,
                prompt_hash=artifact.prompt_hash,
                approval={"required": False, "status": "NOT_REQUIRED"},
                risk={"level": "LOW"},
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
    created = client.post(
        "/api/artifacts",
        json={
            "source_code": "print('portable')",
            "language": "python",
            "authorship_type": "human_only",
        },
    ).json()["data"]
    attested = client.post(f"/api/artifacts/{created['id']}/attest")
    assert attested.status_code == 201

    bundle_response = client.get(f"/api/passports/{created['passport_id']}/bundle")
    assert bundle_response.status_code == 200
    bundle = bundle_response.json()
    verified = client.post(
        "/api/passports/verify",
        json={"bundle": bundle, "trusted_public_key_pem": pair["public_key_pem"]},
    )
    assert verified.status_code == 200
    assert verified.json()["data"]["valid"] is True
    assert verified.json()["data"]["content_hash_valid"] is True


def test_provenance_analysis_never_guesses_from_source_style(client):
    response = client.post(
        "/api/provenance/analyze",
        json={"source_code": "def calculate_total(items):\n    return sum(items)"},
    )
    assert response.status_code == 200
    result = response.json()["data"]
    assert result["attribution"] == "inconclusive"
    assert result["confidence"] == 0.0
    assert result["basis"] == "no_server_verified_origin_evidence"
    assert len(result["content_hash"]) == 64
    assert result["limitations"]


def test_client_supplied_verified_claim_is_not_trusted(client):
    response = client.post(
        "/api/provenance/analyze",
        json={
            "source_code": "print('hello')",
            "evidence": [{"kind": "ai_generation", "verified": True}],
        },
    )
    assert response.status_code == 200
    evidence = response.json()["data"]["evidence"]
    assert evidence[0]["status"] == "unverified"


def test_artifact_creation_defaults_to_inconclusive_attribution(client):
    response = client.post(
        "/api/artifacts",
        json={"source_code": "print('unknown origin')", "language": "python"},
    )
    assert response.status_code == 201
    artifact = client.get(f"/api/artifacts/{response.json()['data']['id']}").json()[
        "data"
    ]
    assert artifact["authorship_type"] == "inconclusive"
    assert artifact["approval_status"] == "pending"
