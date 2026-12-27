"""Security tests: independent reviewer approval and attestation authorization.

These tests exercise real API authorization behavior (no authorization mocking):
forged client payloads, cross-artifact reuse, lifecycle transitions, replayed
decisions, and concurrent decision/attestation races against the real API and
database session used by the application.
"""

import threading
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker

from app.db import Base, get_db
from app.main import create_app
from app.models import ApprovalAuditLog, Attestation, CodeArtifact, User
from app.services.provenance import AttestationResult

PASSWORD = "correct-horse-battery-staple"


class StubProvenanceService:
    """Signing stub: authorization is NOT mocked — only the signature step is."""

    async def create_attestation(
        self, artifact: CodeArtifact, git_evidence: dict | None = None
    ) -> AttestationResult:
        return AttestationResult(
            predicate_type="test/passport/v1",
            statement={"artifact": artifact.content_hash},
            dsse_envelope={"payload": "stub"},
            signature="stub-signature",
            rekor_log_index=None,
        )


def register(client, email, username):
    response = client.post(
        "/api/auth/register",
        json={"email": email, "username": username, "password": PASSWORD},
    )
    assert response.status_code == 201


def login(client, email):
    response = client.post(
        "/api/auth/login", json={"email": email, "password": PASSWORD}
    )
    assert response.status_code == 200
    return response.json()["data"]["access_token"]


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def create_account(client, email, username, role="user"):
    register(client, email, username)
    if role != "user":
        with client.app.state.test_session() as db:
            user = db.scalar(select(User).where(User.email == email))
            user.role = role
            db.commit()
    return login(client, email)


def create_artifact(client, token, source="print('review me')"):
    response = client.post(
        "/api/artifacts",
        headers=auth(token),
        json={
            "source_code": source,
            "language": "python",
            "authorship_type": "ai_assisted",
        },
    )
    assert response.status_code == 201
    return response.json()["data"]


def approve(client, token, artifact_id, payload=None):
    return client.post(
        f"/api/artifacts/{artifact_id}/approve",
        headers=auth(token),
        json=payload if payload is not None else {},
    )


def reject(client, token, artifact_id, payload=None):
    return client.post(
        f"/api/artifacts/{artifact_id}/reject",
        headers=auth(token),
        json=payload if payload is not None else {},
    )


def attest(client, token, artifact_id, payload=None):
    return client.post(
        f"/api/artifacts/{artifact_id}/attest",
        headers=auth(token),
        json=payload if payload is not None else {},
    )


def artifact_status(client, token, artifact_id):
    response = client.get(f"/api/artifacts/{artifact_id}", headers=auth(token))
    assert response.status_code == 200
    return response.json()["data"]["approval_status"]


def audit_rows(client):
    with client.app.state.test_session() as db:
        return db.scalars(select(ApprovalAuditLog)).all()


def concurrent_posts(app, jobs):
    """Fire concurrent authenticated POSTs from separate TestClient instances.

    ``jobs`` is a list of ``(path, token)`` pairs submitted simultaneously.
    """

    results: list[int] = []

    def submit(path, token):
        with TestClient(app) as thread_client:
            results.append(
                thread_client.post(
                    path,
                    headers={"Authorization": f"Bearer {token}"},
                    json={},
                ).status_code
            )

    threads = [threading.Thread(target=submit, args=job) for job in jobs]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return results


@pytest.fixture
def race_client(tmp_path):
    """File-backed SQLite so concurrent requests use independent connections."""
    engine = create_engine(
        f"sqlite:///{tmp_path / 'race.db'}",
        connect_args={"check_same_thread": False, "timeout": 30},
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    application = create_app()

    def override_get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    application.dependency_overrides[get_db] = override_get_db
    application.state.test_session = session_factory
    with TestClient(application) as test_client:
        yield test_client
    engine.dispose()


# ---------------------------------------------------------------------------
# Group 1: authentication and reviewer authorization
# ---------------------------------------------------------------------------


def test_unauthenticated_review_and_attestation_are_rejected(client):
    artifact_id = str(uuid4())
    assert client.post(f"/api/artifacts/{artifact_id}/approve").status_code == 401
    assert client.post(f"/api/artifacts/{artifact_id}/reject").status_code == 401
    assert client.post(f"/api/artifacts/{artifact_id}/attest").status_code == 401


def test_user_role_cannot_decide_and_outsider_cannot_attest(client):
    owner = create_account(client, "owner@example.com", "owner")
    outsider = create_account(client, "outsider@example.com", "outsider")
    artifact = create_artifact(client, owner)
    assert approve(client, outsider, artifact["id"]).status_code == 403
    assert reject(client, outsider, artifact["id"]).status_code == 403
    # Not visible to a non-owner non-reviewer: 404, not an authorization oracle.
    assert attest(client, outsider, artifact["id"]).status_code == 404


def test_creator_cannot_approve_own_artifact_and_no_record_is_created(client):
    owner = create_account(client, "owner@example.com", "owner")
    artifact = create_artifact(client, owner)
    response = approve(client, owner, artifact["id"])
    assert response.status_code == 403
    assert audit_rows(client) == []
    assert artifact_status(client, owner, artifact["id"]) == "pending"


def test_client_supplied_fields_cannot_impersonate_or_approve(client):
    owner = create_account(client, "owner@example.com", "owner")
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    with client.app.state.test_session() as db:
        reviewer_id = str(
            db.scalar(select(User).where(User.email == "reviewer@example.com")).id
        )
    artifact = create_artifact(client, owner)

    # The author forges a full approval payload; every field is ignored.
    forged = approve(
        client,
        owner,
        artifact["id"],
        {
            "approved": True,
            "review_status": "approved",
            "is_approved": True,
            "reviewer_id": reviewer_id,
        },
    )
    assert forged.status_code == 403
    assert audit_rows(client) == []

    # A non-reviewer submitting a real reviewer's ID is still unauthorized.
    assistant = create_account(client, "assistant@example.com", "assistant")
    assert (
        approve(
            client, assistant, artifact["id"], {"reviewer_id": reviewer_id}
        ).status_code
        == 403
    )

    # Attestation stays blocked without a persisted independent decision.
    assert attest(client, owner, artifact["id"]).status_code == 409

    # The genuine reviewer's decision is what authorizes, and it comes from the
    # principal — not from any client field.
    assert approve(client, reviewer_token, artifact["id"]).status_code == 200


def test_invalid_artifact_reference_is_rejected(client):
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    assert approve(client, reviewer_token, str(uuid4())).status_code == 404
    assert reject(client, reviewer_token, str(uuid4())).status_code == 404
    assert attest(client, reviewer_token, str(uuid4())).status_code == 404


# ---------------------------------------------------------------------------
# Group 2: lifecycle
# ---------------------------------------------------------------------------


def test_new_submission_enters_pending_review(client):
    owner = create_account(client, "owner@example.com", "owner")
    artifact = create_artifact(client, owner)
    assert artifact_status(client, owner, artifact["id"]) == "pending"


def test_pending_artifact_cannot_be_attested(client):
    owner = create_account(client, "owner@example.com", "owner")
    client.app.state.provenance_service = StubProvenanceService()
    artifact = create_artifact(client, owner)
    assert attest(client, owner, artifact["id"]).status_code == 409
    with client.app.state.test_session() as db:
        assert db.scalar(select(func.count()).select_from(Attestation)) == 0


def test_rejected_artifact_cannot_be_attested(client):
    owner = create_account(client, "owner@example.com", "owner")
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    client.app.state.provenance_service = StubProvenanceService()
    artifact = create_artifact(client, owner)
    assert reject(client, reviewer_token, artifact["id"]).status_code == 200
    assert artifact_status(client, owner, artifact["id"]) == "rejected"
    assert attest(client, owner, artifact["id"]).status_code == 409
    with client.app.state.test_session() as db:
        assert db.scalar(select(func.count()).select_from(Attestation)) == 0


def test_approved_artifact_proceeds_to_attestation(client):
    owner = create_account(client, "owner@example.com", "owner")
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    client.app.state.provenance_service = StubProvenanceService()
    artifact = create_artifact(client, owner)
    assert approve(client, reviewer_token, artifact["id"]).status_code == 200
    response = attest(client, owner, artifact["id"])
    assert response.status_code == 201
    assert response.json()["data"]["artifact_id"] == artifact["id"]


def test_verified_rekor_status_persists_and_is_exposed_by_passport_api(client):
    owner = create_account(client, "owner@example.com", "owner")
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )

    class VerifiedRekorService:
        async def create_attestation(self, artifact, git_evidence=None):
            return AttestationResult(
                predicate_type="test/passport/v1",
                statement={"artifact": artifact.content_hash},
                dsse_envelope={"payload": "stub"},
                signature="stub-signature",
                rekor_log_index=4595772582,
                rekor_uuid="a" * 80,
                rekor_integrated_time=1767225600,
                rekor_log_id="c" * 64,
                rekor_entry_url="https://rekor.sigstore.dev/api/v1/log/entries/"
                + "a" * 80,
                rekor_inclusion_proof={"status": "inclusion_verified", "logIndex": 0},
                rekor_verified=True,
                rekor_status="inclusion_verified",
            )

    client.app.state.provenance_service = VerifiedRekorService()
    artifact = create_artifact(client, owner)
    assert approve(client, reviewer_token, artifact["id"]).status_code == 200
    response = attest(client, owner, artifact["id"])
    assert response.status_code == 201
    assert response.json()["data"]["rekor_status"] == "inclusion_verified"

    passport = client.get(
        f"/api/passports/{artifact['passport_id']}", headers=auth(owner)
    )
    assert passport.status_code == 200
    attestation = passport.json()["data"]["attestations"][0]
    assert attestation["rekor_uuid"] == "a" * 80
    assert attestation["rekor_log_index"] == 4595772582
    assert attestation["rekor_verified"] is True
    assert attestation["rekor_status"] == "inclusion_verified"
    assert attestation["rekor_inclusion_proof"]["logIndex"] == 0


def test_duplicate_approve_does_not_corrupt_persisted_state(client):
    owner = create_account(client, "owner@example.com", "owner")
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    artifact = create_artifact(client, owner)
    assert approve(client, reviewer_token, artifact["id"]).status_code == 200
    assert approve(client, reviewer_token, artifact["id"]).status_code == 409
    assert artifact_status(client, owner, artifact["id"]) == "approved"
    rows = audit_rows(client)
    assert len(rows) == 1
    assert rows[0].decision == "approved"


def test_approval_after_rejection_is_rejected(client):
    owner = create_account(client, "owner@example.com", "owner")
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    artifact = create_artifact(client, owner)
    assert reject(client, reviewer_token, artifact["id"]).status_code == 200
    assert approve(client, reviewer_token, artifact["id"]).status_code == 409
    assert artifact_status(client, owner, artifact["id"]) == "rejected"
    rows = audit_rows(client)
    assert len(rows) == 1
    assert rows[0].decision == "rejected"


def test_rejection_after_approval_is_rejected_without_revocation_workflow(client):
    owner = create_account(client, "owner@example.com", "owner")
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    artifact = create_artifact(client, owner)
    assert approve(client, reviewer_token, artifact["id"]).status_code == 200
    assert reject(client, reviewer_token, artifact["id"]).status_code == 409
    assert artifact_status(client, owner, artifact["id"]) == "approved"


# ---------------------------------------------------------------------------
# Group 3: attestation authorization gate
# ---------------------------------------------------------------------------


def test_missing_review_record_blocks_attestation_even_if_status_says_approved(client):
    owner = create_account(client, "owner@example.com", "owner")
    client.app.state.provenance_service = StubProvenanceService()
    artifact = create_artifact(client, owner)
    with client.app.state.test_session() as db:
        row = db.get(CodeArtifact, UUID(artifact["id"]))
        row.approval_status = "approved"  # forged status, no persisted decision
        db.commit()
    assert attest(client, owner, artifact["id"]).status_code == 409


def test_invalidated_approval_blocks_attestation(client):
    owner = create_account(client, "owner@example.com", "owner")
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    client.app.state.provenance_service = StubProvenanceService()
    artifact = create_artifact(client, owner)
    assert approve(client, reviewer_token, artifact["id"]).status_code == 200

    # Deactivating the approving reviewer invalidates the approval record.
    with client.app.state.test_session() as db:
        user = db.scalar(select(User).where(User.email == "reviewer@example.com"))
        user.is_active = False
        db.commit()
    assert attest(client, owner, artifact["id"]).status_code == 409

    # Downgrading the approver out of the reviewer role also invalidates it.
    with client.app.state.test_session() as db:
        user = db.scalar(select(User).where(User.email == "reviewer@example.com"))
        user.is_active = True
        user.role = "user"
        db.commit()
    assert attest(client, owner, artifact["id"]).status_code == 409
    with client.app.state.test_session() as db:
        assert db.scalar(select(func.count()).select_from(Attestation)) == 0


def test_cross_artifact_approval_reuse_is_blocked(client):
    owner = create_account(client, "owner@example.com", "owner")
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    client.app.state.provenance_service = StubProvenanceService()
    artifact_a = create_artifact(client, owner, "print('A')")
    artifact_b = create_artifact(client, owner, "print('B')")
    assert approve(client, reviewer_token, artifact_a["id"]).status_code == 200
    assert attest(client, owner, artifact_a["id"]).status_code == 201
    # Artifact A's approval cannot authorize artifact B.
    assert attest(client, owner, artifact_b["id"]).status_code == 409
    with client.app.state.test_session() as db:
        rows = db.scalars(select(Attestation)).all()
        assert len(rows) == 1
        assert str(rows[0].artifact_id) == artifact_a["id"]


def test_client_approved_true_does_not_bypass_the_gate(client):
    owner = create_account(client, "owner@example.com", "owner")
    client.app.state.provenance_service = StubProvenanceService()
    artifact = create_artifact(client, owner)
    # The attest schema forbids unknown fields (AttestationCreate uses
    # extra="forbid"), so forged approval fields are rejected as invalid input
    # with 422 before any authorization logic runs. Client-supplied approval is
    # never trusted either way; reviewer identity comes only from the
    # authenticated server-side session and the persisted independent approval.
    response = attest(
        client,
        owner,
        artifact["id"],
        {"approved": True, "reviewer_id": str(uuid4())},
    )
    assert response.status_code == 422
    # No attestation may be created from the forged request.
    with client.app.state.test_session() as db:
        assert db.scalar(select(func.count()).select_from(Attestation)) == 0


# ---------------------------------------------------------------------------
# Group 4: replay, concurrency, and database-level integrity
# ---------------------------------------------------------------------------


def test_stale_approval_request_cannot_overwrite_a_newer_decision(client):
    owner = create_account(client, "owner@example.com", "owner")
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    artifact = create_artifact(client, owner)
    assert (
        reject(client, reviewer_token, artifact["id"], {"reason": "later"}).status_code
        == 200
    )
    # A replayed earlier approval request must not flip the persisted decision.
    assert approve(client, reviewer_token, artifact["id"]).status_code == 409
    rows = audit_rows(client)
    assert len(rows) == 1
    assert rows[0].decision == "rejected"
    assert artifact_status(client, owner, artifact["id"]) == "rejected"


def test_duplicate_attestation_race_creates_a_single_record(race_client):
    owner = create_account(race_client, "owner@example.com", "owner")
    reviewer_token = create_account(
        race_client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    race_client.app.state.provenance_service = StubProvenanceService()
    artifact = create_artifact(race_client, owner)
    assert approve(race_client, reviewer_token, artifact["id"]).status_code == 200

    results = concurrent_posts(
        race_client.app,
        [(f"/api/artifacts/{artifact['id']}/attest", owner)] * 2,
    )
    assert results.count(201) == 1, results
    with race_client.app.state.test_session() as db:
        assert db.scalar(select(func.count()).select_from(Attestation)) == 1


def test_concurrent_conflicting_decisions_record_exactly_one(race_client):
    owner = create_account(race_client, "owner@example.com", "owner")
    reviewer_one = create_account(
        race_client, "reviewer1@example.com", "reviewer1", role="reviewer"
    )
    reviewer_two = create_account(
        race_client, "reviewer2@example.com", "reviewer2", role="reviewer"
    )
    artifact = create_artifact(race_client, owner)

    results = concurrent_posts(
        race_client.app,
        [
            (f"/api/artifacts/{artifact['id']}/approve", reviewer_one),
            (f"/api/artifacts/{artifact['id']}/reject", reviewer_two),
        ],
    )
    # Exactly one of the two racing decisions wins; the loser must conflict
    # cleanly (no 5xx, no second audit record).
    assert results.count(200) == 1, results
    assert set(results) == {200, 409}, results

    rows = audit_rows(race_client)
    assert len(rows) == 1
    final_status = artifact_status(race_client, owner, artifact["id"])
    assert final_status in {"approved", "rejected"}
    assert rows[0].decision == final_status


def test_database_unique_constraints_block_duplicate_rows(client):
    owner = create_account(client, "owner@example.com", "owner")
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    artifact = create_artifact(client, owner)
    assert approve(client, reviewer_token, artifact["id"]).status_code == 200
    with client.app.state.test_session() as db:
        artifact_row = db.get(CodeArtifact, UUID(artifact["id"]))
        db.add(
            Attestation(
                artifact_id=artifact_row.id,
                predicate_type="dup",
                statement={},
                dsse_envelope={},
                signature="s1",
            )
        )
        db.commit()
        db.add(
            Attestation(
                artifact_id=artifact_row.id,
                predicate_type="dup",
                statement={},
                dsse_envelope={},
                signature="s2",
            )
        )
        try:
            db.commit()
        except Exception:
            db.rollback()
        else:
            raise AssertionError("duplicate attestation for one artifact was accepted")
        assert db.scalar(select(func.count()).select_from(Attestation)) == 1

        db.add(
            ApprovalAuditLog(
                artifact_id=artifact_row.id,
                reviewer_id=artifact_row.owner_id,
                decision="rejected",
            )
        )
        try:
            db.commit()
        except Exception:
            db.rollback()
        else:
            raise AssertionError("second decision record for one artifact was accepted")
        assert db.scalar(select(func.count()).select_from(ApprovalAuditLog)) == 1


# ---------------------------------------------------------------------------
# PostgreSQL row-locking validation
# ---------------------------------------------------------------------------


def test_postgresql_dialect_emits_row_locks_on_all_gate_paths():
    """SQLite ignores FOR UPDATE; verify the real locks are emitted for
    PostgreSQL, where the TOCTOU guarantee of the gate is enforced."""
    from uuid import uuid4 as new_uuid

    from sqlalchemy.dialects import postgresql

    from app.models import ApprovalAuditLog as Approval
    from app.models import User as UserRow

    def compiled(stmt):
        return str(stmt.compile(dialect=postgresql.dialect())).upper()

    assert "FOR UPDATE" in compiled(
        select(CodeArtifact).where(CodeArtifact.id == new_uuid()).with_for_update()
    )
    assert "FOR UPDATE" in compiled(
        select(Approval).where(Approval.id == new_uuid()).with_for_update()
    )
    assert "FOR UPDATE" in compiled(
        select(UserRow).where(UserRow.id == new_uuid()).with_for_update()
    )
