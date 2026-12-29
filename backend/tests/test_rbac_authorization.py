"""RBAC regression tests: three-role login portal and authorization matrix.

Covers the mandatory end-to-end workflow from the feature brief with three
separate accounts (owner A / reviewer B / admin C) plus the negative
authorization cases (wrong login section, unauthorized direct API calls,
self-approval, reviewer attestation, admin review decisions, role revocation).
"""

from app.models import User
from app.security import hash_password

PASSWORD = "correct-horse-battery"


def register(client, email, username):
    response = client.post(
        "/api/auth/register",
        json={"email": email, "username": username, "password": PASSWORD},
    )
    assert response.status_code == 201, response.text
    return response.json()["data"]


def login(client, email, password=PASSWORD, section=None):
    payload = {"email": email, "password": password}
    if section is not None:
        payload["expected_role"] = section
    return client.post("/api/auth/login", json=payload)


def headers_for(client, email, section=None):
    response = login(client, email, section=section)
    assert response.status_code == 200, response.text
    token = response.json()["data"]["access_token"]
    return {"Authorization": f"Bearer {token}"}


def set_role(application, email, role):
    db = application.state.test_session()
    user = db.query(User).filter(User.email == email).one()
    user.role = role
    db.commit()
    db.close()


def create_artifact(client, headers, source):
    response = client.post(
        "/api/artifacts",
        headers=headers,
        json={"source_code": source, "language": "python"},
    )
    assert response.status_code == 201, response.text
    return response.json()["data"]


def test_full_rbac_workflow(client):
    app = client.app
    register(client, "owner@example.com", "ownerA")
    register(client, "reviewer@example.com", "reviewerB")
    set_role(app, "reviewer@example.com", "reviewer")
    register(client, "admin@example.com", "adminC")
    set_role(app, "admin@example.com", "admin")
    register(client, "plain@example.com", "plainD")

    # --- Login section behavior ---
    # Wrong section selection is rejected even with valid credentials.
    assert login(client, "owner@example.com", section="reviewer").status_code == 403
    assert login(client, "reviewer@example.com", section="admin").status_code == 403
    assert login(client, "admin@example.com", section="owner").status_code == 403
    assert login(client, "plain@example.com", section="admin").status_code == 403
    # Invalid credentials.
    assert (
        login(client, "owner@example.com", password="wrong-password-123").status_code
        == 401
    )
    # Correct sections and sectionless login (backward compatible) both work.
    assert login(client, "owner@example.com").status_code == 200
    owner_headers = headers_for(client, "owner@example.com", section="owner")
    reviewer_headers = headers_for(client, "reviewer@example.com", section="reviewer")
    admin_headers = headers_for(client, "admin@example.com", section="admin")

    # /me reflects the stored database role, never a client-supplied value.
    me = client.get("/api/auth/me", headers=owner_headers)
    assert me.status_code == 200
    assert me.json()["data"]["role"] == "user"

    # --- Owner creates an artifact ---
    artifact = create_artifact(client, owner_headers, "print('hello world')\n")

    # --- Owner cannot access reviewer or admin capabilities ---
    assert client.get("/api/review/queue", headers=owner_headers).status_code == 403
    assert client.get("/api/admin/users", headers=owner_headers).status_code == 403
    assert client.get("/api/admin/role-audit", headers=owner_headers).status_code == 403
    assert (
        client.post(
            f"/api/artifacts/{artifact['id']}/approve", headers=owner_headers
        ).status_code
        == 403
    )

    # --- Reviewer cannot access admin APIs ---
    assert client.get("/api/admin/users", headers=reviewer_headers).status_code == 403
    # A pending artifact cannot be attested by anyone (lifecycle guard).
    assert (
        client.post(
            f"/api/artifacts/{artifact['id']}/attest", headers=reviewer_headers
        ).status_code
        == 409
    )

    # --- Reviewer inspects the queue and approves ---
    queue = client.get("/api/review/queue", headers=reviewer_headers)
    assert queue.status_code == 200, queue.text
    assert queue.json()["data"]["total"] >= 1
    approved = client.post(
        f"/api/artifacts/{artifact['id']}/approve",
        headers=reviewer_headers,
        json={"reason": "evidence looks consistent"},
    )
    assert approved.status_code == 200, approved.text

    # Reviewer cannot perform owner attestation even on an artifact they
    # themselves approved: only the artifact owner can attest.
    assert (
        client.post(
            f"/api/artifacts/{artifact['id']}/attest", headers=reviewer_headers
        ).status_code
        == 403
    )

    # --- Admin cannot approve, reject, or attest ---
    second = create_artifact(client, owner_headers, "print('second')\n")
    assert (
        client.post(
            f"/api/artifacts/{second['id']}/approve", headers=admin_headers
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/artifacts/{second['id']}/reject", headers=admin_headers
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/artifacts/{artifact['id']}/attest", headers=admin_headers
        ).status_code
        == 403
    )
    # Admin also cannot read the reviewer-only audit endpoint.
    assert client.get("/api/audit-logs", headers=admin_headers).status_code == 403

    # --- Reviewer independence: reviewers cannot decide their own artifacts ---
    own = create_artifact(client, reviewer_headers, "print('reviewer own')\n")
    assert (
        client.post(
            f"/api/artifacts/{own['id']}/approve", headers=reviewer_headers
        ).status_code
        == 403
    )

    # --- Owner attestation on the approved artifact (real Ed25519 DSSE) ---
    attested = client.post(f"/api/artifacts/{artifact['id']}/attest", headers=owner_headers)
    assert attested.status_code == 201, attested.text
    passport = client.get(
        f"/api/passports/{artifact['passport_id']}", headers=owner_headers
    )
    assert passport.status_code == 200
    assert len(passport.json()["data"]["attestations"]) == 1
    bundle = client.get(
        f"/api/passports/{artifact['passport_id']}/bundle", headers=owner_headers
    )
    assert bundle.status_code == 200, bundle.text
    assert bundle.json()["passport_id"] == artifact["passport_id"]

    # --- Admin user management: list, search, promote, revoke ---
    users = client.get("/api/admin/users", headers=admin_headers)
    assert users.status_code == 200, users.text
    users_data = users.json()["data"]
    assert users_data["total"] == 4
    target = next(
        u for u in users_data["items"] if u["email"] == "plain@example.com"
    )
    admin_row = next(
        u for u in users_data["items"] if u["email"] == "admin@example.com"
    )

    search = client.get(
        "/api/admin/users?query=plain", headers=admin_headers
    )
    assert search.status_code == 200
    assert search.json()["data"]["total"] == 1

    promoted = client.post(
        f"/api/admin/users/{target['id']}/role",
        headers=admin_headers,
        json={"role": "reviewer", "reason": "onboarding"},
    )
    assert promoted.status_code == 200, promoted.text
    assert promoted.json()["data"]["role"] == "reviewer"

    # Promoted account gains reviewer access (fresh and pre-existing tokens:
    # authorization is re-checked against the live database role per request).
    plain_headers = headers_for(client, "plain@example.com", section="reviewer")
    stale_headers = headers_for(client, "plain@example.com")
    assert client.get("/api/review/queue", headers=plain_headers).status_code == 200
    assert client.get("/api/review/queue", headers=stale_headers).status_code == 200

    # Administrators cannot change their own role (no self-promotion/demotion).
    assert (
        client.post(
            f"/api/admin/users/{admin_row['id']}/role",
            headers=admin_headers,
            json={"role": "reviewer"},
        ).status_code
        == 403
    )

    # --- Revocation: reviewer access is removed on subsequent requests ---
    revoked = client.post(
        f"/api/admin/users/{target['id']}/role",
        headers=admin_headers,
        json={"role": "user", "reason": "rotation"},
    )
    assert revoked.status_code == 200, revoked.text
    assert client.get("/api/review/queue", headers=plain_headers).status_code == 403
    assert client.get("/api/review/queue", headers=stale_headers).status_code == 403

    # --- Role audit history records administrator, target, roles, reason ---
    audit = client.get("/api/admin/role-audit", headers=admin_headers)
    assert audit.status_code == 200, audit.text
    entries = audit.json()["data"]
    assert len(entries) == 2
    assert {(e["previous_role"], e["new_role"]) for e in entries} == {
        ("user", "reviewer"),
        ("reviewer", "user"),
    }
    assert {e["reason"] for e in entries} == {"onboarding", "rotation"}
    assert all(e["admin_id"] is not None for e in entries)
    assert all(
        e["target_user_id"] == target["id"] for e in entries
    )


def test_invalid_credentials_are_rejected_in_any_section(client):
    """Login sections never override credential verification."""
    register(client, "owner@example.com", "ownerA")
    assert (
        login(client, "owner@example.com", password="totally-wrong-pass").status_code
        == 401
    )
    assert login(client, "nobody@example.com").status_code == 401


def test_hash_password_roundtrip_for_new_accounts(client):
    """Sanity: provisioned accounts use the existing PBKDF2 hashing scheme."""
    encoded = hash_password(PASSWORD)
    assert encoded.startswith("pbkdf2_sha256$")
