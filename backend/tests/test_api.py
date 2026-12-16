import hashlib
from sqlalchemy import select

from app.models import User
from app.services.provenance import AttestationResult


def create_account(client, email="owner@example.com", username="owner", role="user"):
    response = client.post("/api/auth/register", json={
        "email": email,
        "username": username,
        "password": "correct-horse-battery-staple",
    })
    assert response.status_code == 201
    if role != "user":
        with client.app.state.test_session() as db:
            user = db.scalar(select(User).where(User.email == email))
            user.role = role
            db.commit()
    login = client.post("/api/auth/login", json={
        "email": email,
        "password": "correct-horse-battery-staple",
    })
    assert login.status_code == 200
    return login.json()["data"]["access_token"]


def headers(token):
    return {"Authorization": f"Bearer {token}"}


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"data": {"status": "ok", "database": "ok"}}


def test_artifact_lifecycle_and_passport(client):
    token = create_account(client)
    payload = {
        "source_code": "print('hello')\n",
        "language": "python",
        "authorship_type": "ai_assisted",
        "ai_model": "openrouter/test-model",
        "prompt": "Write hello world",
    }
    created = client.post("/api/artifacts", headers=headers(token), json=payload)
    assert created.status_code == 201
    ids = created.json()["data"]

    detail = client.get(f"/api/artifacts/{ids['id']}", headers=headers(token))
    assert detail.status_code == 200
    artifact = detail.json()["data"]
    assert artifact["content_hash"] == hashlib.sha256(payload["source_code"].encode()).hexdigest()
    assert artifact["prompt_hash"] == hashlib.sha256(payload["prompt"].encode()).hexdigest()
    assert artifact["risk_class"] == "medium"
    assert artifact["approval_status"] == "pending"

    reviewer_token = create_account(client, "reviewer@example.com", "reviewer", "reviewer")
    approved = client.post(f"/api/artifacts/{ids['id']}/approve", headers=headers(reviewer_token), json={"reason": "Reviewed"})
    assert approved.status_code == 200
    assert approved.json()["data"]["artifact"]["approval_status"] == "approved"
    assert client.post(f"/api/artifacts/{ids['id']}/reject", headers=headers(reviewer_token)).status_code == 409

    passport = client.get(f"/api/passports/{ids['passport_id']}", headers=headers(token))
    assert passport.status_code == 200
    assert passport.json()["data"]["attestations"] == []

    listing = client.get("/api/artifacts?limit=10&offset=0", headers=headers(token))
    assert listing.status_code == 200
    assert listing.json()["data"]["total"] == 1
    assert listing.json()["data"]["items"][0]["id"] == ids["id"]


def test_human_only_needs_no_approval(client):
    token = create_account(client)
    response = client.post(
        "/api/artifacts",
        headers=headers(token),
        json={"source_code": "x = 1", "language": "python", "authorship_type": "human_only"},
    )
    assert response.status_code == 201
    artifact = client.get(f"/api/artifacts/{response.json()['data']['id']}", headers=headers(token)).json()["data"]
    assert artifact["risk_class"] == "low"
    assert artifact["approval_status"] == "not_required"


def test_generation_is_explicitly_unavailable_until_integrated(client):
    token = create_account(client)
    response = client.post(
        "/api/generate",
        headers=headers(token),
        json={"prompt": "write a function", "language": "python"},
    )
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "http_error"


def test_configured_provenance_service_creates_passport_attestation(client):
    token = create_account(client)

    class FakeProvenanceService:
        async def create_attestation(self, artifact):
            return AttestationResult(
                predicate_type="https://in-toto.io/Statement/v1",
                statement={"subject": [{"name": str(artifact.id)}]},
                dsse_envelope={"payloadType": "application/vnd.in-toto+json", "signatures": []},
                signature="test-signature",
                rekor_log_index=42,
            )

    client.app.state.provenance_service = FakeProvenanceService()
    created = client.post(
        "/api/artifacts",
        headers=headers(token),
        json={"source_code": "print('signed')", "language": "python", "authorship_type": "human_only"},
    ).json()["data"]

    attested = client.post(f"/api/artifacts/{created['id']}/attest", headers=headers(token))
    assert attested.status_code == 201
    assert attested.json()["data"]["rekor_log_index"] == 42
    passport = client.get(f"/api/passports/{created['passport_id']}", headers=headers(token))
    assert len(passport.json()["data"]["attestations"]) == 1


def test_pending_artifact_cannot_be_attested(client):
    token = create_account(client)
    created = client.post(
        "/api/artifacts",
        headers=headers(token),
        json={"source_code": "print('pending')", "language": "python", "authorship_type": "ai_assisted"},
    ).json()["data"]
    response = client.post(f"/api/artifacts/{created['id']}/attest", headers=headers(token))
    assert response.status_code == 409


def test_invalid_artifact_input_has_standard_error_shape(client):
    token = create_account(client)
    response = client.post(
        "/api/artifacts",
        headers=headers(token),
        json={"source_code": " ", "language": "python", "authorship_type": "human_only"},
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"
