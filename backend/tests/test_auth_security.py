import pytest
from sqlalchemy import select

from app.models import User


def register(client, email="author@example.com", username="author"):
    response = client.post(
        "/api/auth/register",
        json={
            "email": email,
            "username": username,
            "password": "correct-horse-battery-staple",
        },
    )
    assert response.status_code == 201
    return response.json()["data"]


def login(client, email="author@example.com"):
    response = client.post(
        "/api/auth/login",
        json={
            "email": email,
            "password": "correct-horse-battery-staple",
        },
    )
    assert response.status_code == 200
    return response.json()["data"]["access_token"]


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def make_reviewer(client, email="reviewer@example.com", username="reviewer"):
    register(client, email, username)
    with client.app.state.test_session() as db:
        reviewer = db.scalar(select(User).where(User.email == email))
        reviewer.role = "reviewer"
        db.commit()
    return login(client, email)


def create_pending_artifact(client, token):
    response = client.post(
        "/api/artifacts",
        headers=auth(token),
        json={
            "source_code": "print('review me')",
            "language": "python",
            "authorship_type": "ai_assisted",
        },
    )
    assert response.status_code == 201
    return response.json()["data"]


def test_artifact_and_passport_endpoints_require_authentication(client):
    assert client.get("/api/artifacts").status_code == 401
    assert (
        client.post(
            "/api/artifacts",
            json={
                "source_code": "x=1",
                "language": "python",
                "authorship_type": "human_only",
            },
        ).status_code
        == 401
    )
    assert client.get("/api/passports/CP-not-a-real-id").status_code == 401


def test_registration_never_accepts_privileged_role(client):
    response = client.post(
        "/api/auth/register",
        json={
            "email": "attacker@example.com",
            "username": "attacker",
            "password": "correct-horse-battery-staple",
            "role": "admin",
        },
    )
    assert response.status_code == 201
    assert response.json()["data"]["role"] == "user"


def test_user_can_only_read_own_artifacts(client):
    register(client)
    author_token = login(client)
    register(client, "other@example.com", "other")
    other_token = login(client, "other@example.com")
    artifact = create_pending_artifact(client, author_token)
    assert (
        client.get(
            f"/api/passports/{artifact['passport_id']}", headers=auth(author_token)
        ).status_code
        == 200
    )
    assert (
        client.get(
            f"/api/passports/{artifact['passport_id']}", headers=auth(other_token)
        ).status_code
        == 404
    )
    reviewer_token = make_reviewer(client, "reviewer@example.com", "reviewer")
    assert (
        client.get(
            f"/api/passports/{artifact['passport_id']}", headers=auth(reviewer_token)
        ).status_code
        == 200
    )


def test_reviewer_can_approve_and_decision_is_audited(client):
    register(client)
    author_token = login(client)
    reviewer_token = make_reviewer(client)
    artifact = create_pending_artifact(client, author_token)
    response = client.post(
        f"/api/artifacts/{artifact['id']}/approve",
        headers=auth(reviewer_token),
        json={"reason": "Reviewed"},
    )
    assert response.status_code == 200
    assert response.json()["data"]["artifact"]["approval_status"] == "approved"
    audit = client.get("/api/audit-logs", headers=auth(reviewer_token))
    assert audit.status_code == 200
    assert audit.json()["data"][0]["decision"] == "approved"
    assert audit.json()["data"][0]["reason"] == "Reviewed"


def test_user_cannot_approve_and_reviewer_cannot_approve_own_artifact(client):
    register(client)
    author_token = login(client)
    artifact = create_pending_artifact(client, author_token)
    assert (
        client.post(
            f"/api/artifacts/{artifact['id']}/approve", headers=auth(author_token)
        ).status_code
        == 403
    )

    reviewer_token = make_reviewer(client)
    reviewer_artifact = create_pending_artifact(client, reviewer_token)
    self_approval = client.post(
        f"/api/artifacts/{reviewer_artifact['id']}/approve",
        headers=auth(reviewer_token),
    )
    assert self_approval.status_code == 403


def test_reviewer_role_is_required_for_audit_logs(client):
    register(client)
    token = login(client)
    assert client.get("/api/audit-logs", headers=auth(token)).status_code == 403


def test_invalid_login_does_not_reveal_account_existence(client):
    response = client.post(
        "/api/auth/login",
        json={
            "email": "nobody@example.com",
            "password": "not-the-password",
        },
    )
    assert response.status_code == 401
    assert response.json()["error"]["message"] == "Invalid email or password"


@pytest.mark.parametrize(
    "token",
    [
        "not-a-jwt",
        "a.!!!!.b",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJub3QtdXVpZCIsImV4cCI6OTk5OTk5OTk5OSwiaXNzIjoiY29kZS1wYXNzcG9ydC1hcGkifQ.!!!!",
    ],
)
def test_malformed_access_tokens_are_rejected_without_server_errors(token):
    from app.security import _decode_access_token

    with pytest.raises(ValueError, match="Invalid access token"):
        _decode_access_token(token)


def test_password_hashing_uses_unique_salts_and_required_work_factor():
    from app.security import hash_password, verify_password

    first = hash_password("correct-horse-battery-staple")
    second = hash_password("correct-horse-battery-staple")
    first_parts = first.split("$")
    second_parts = second.split("$")
    assert first_parts[:2] == ["pbkdf2_sha256", "600000"]
    assert second_parts[:2] == ["pbkdf2_sha256", "600000"]
    assert first_parts[2] != second_parts[2]
    assert verify_password("correct-horse-battery-staple", first)


def test_expired_future_and_malformed_jwt_time_claims_are_rejected():
    import base64
    import hashlib
    import hmac
    import json
    import time

    from app.config import get_settings
    from app.security import _decode_access_token

    def encode(value):
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")

    def token(payload):
        header = encode(b'{"alg":"HS256","typ":"JWT"}')
        body = encode(json.dumps(payload, separators=(",", ":")).encode())
        signing_input = f"{header}.{body}"
        signature = hmac.new(
            get_settings().auth_secret_key.encode(),
            signing_input.encode(),
            hashlib.sha256,
        ).digest()
        return f"{signing_input}.{encode(signature)}"

    now = int(time.time())
    valid = {
        "sub": "00000000-0000-0000-0000-000000000001",
        "iat": now - 10,
        "exp": now + 100,
        "iss": "code-passport-api",
    }
    for payload in (
        {**valid, "exp": now - 1},
        {**valid, "iat": now + 120, "exp": now + 1800},
        {**valid, "nbf": now + 120},
        {**valid, "nbf": "later"},
    ):
        with pytest.raises(ValueError, match="Invalid access token"):
            _decode_access_token(token(payload))


def test_authorization_uses_current_database_role_and_rejects_inactive_user(client):
    register(client)
    token = login(client)
    with client.app.state.test_session() as db:
        user = db.scalar(select(User).where(User.email == "author@example.com"))
        user.role = "reviewer"
        db.commit()
    assert client.get("/api/review/queue", headers=auth(token)).status_code == 200

    with client.app.state.test_session() as db:
        user = db.scalar(select(User).where(User.email == "author@example.com"))
        user.role = "user"
        user.is_active = False
        db.commit()
    assert client.get("/api/artifacts", headers=auth(token)).status_code == 401


@pytest.mark.parametrize(
    "secret",
    [
        "replace-with-a-unique-random-secret-at-least-32-characters",
        "change-me-this-is-a-long-but-not-a-real-secret-value",
    ],
)
def test_production_settings_reject_long_placeholder_secrets(monkeypatch, secret):
    from app.config import get_settings

    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("AUTH_SECRET_KEY", secret)
    get_settings.cache_clear()
    try:
        with pytest.raises(RuntimeError, match="non-placeholder secret"):
            get_settings()
    finally:
        get_settings.cache_clear()


def test_jwt_lifetime_defaults_to_and_cannot_exceed_30_minutes():
    from pydantic import ValidationError

    from app.config import Settings

    assert Settings(_env_file=None).access_token_expire_minutes == 30
    with pytest.raises(ValidationError):
        Settings(_env_file=None, access_token_expire_minutes=31)
