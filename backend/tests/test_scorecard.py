"""AI Change Verification Scorecard: evidence rules, scoring and API tests.

Covers complete and partial evidence, attribution provenance tiers, test
relevance, review and owner-attestation separation, integrity results consumed
from the existing verification pipeline, insufficient evidence, determinism,
recalculation after evidence changes, authorization and historical consistency.
"""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import select

from app.models import (
    Attestation,
    CodeArtifact,
    DevelopmentPassport,
    EvidenceEvent,
    GenerationRecord,
    User,
    VerificationScorecard,
)
from app.services.provenance import Ed25519RekorProvenanceService
from app.services.scorecard import evaluate_scorecard
from app.services.scorecard_evidence import build_snapshot, snapshot_digest

PASSWORD = "correct-horse-battery-staple"
SOURCE = "def greet():\n    return 'hello'\n"
COMMIT = "a" * 40
PARENT = "b" * 40
OTHER_COMMIT = "c" * 40


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def create_account(client, email="owner@example.com", username="owner", role="user"):
    response = client.post(
        "/api/auth/register",
        json={"email": email, "username": username, "password": PASSWORD},
    )
    assert response.status_code == 201, response.text
    if role != "user":
        with client.app.state.test_session() as db:
            user = db.scalar(select(User).where(User.email == email))
            user.role = role
            db.commit()
    login = client.post("/api/auth/login", json={"email": email, "password": PASSWORD})
    assert login.status_code == 200, login.text
    return login.json()["data"]["access_token"]


def install_fake_generation(client, *, model="particle-ai/particle-1"):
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


def install_real_signer(client, monkeypatch):
    from crypto.keys import generate_keypair

    pair = generate_keypair()
    monkeypatch.setenv("PASSPORT_PRIVATE_KEY", pair["private_key_pem"])
    monkeypatch.setenv("PASSPORT_PUBLIC_KEY", pair["public_key_pem"])
    client.app.state.provenance_service = Ed25519RekorProvenanceService(
        rekor_enabled=False
    )
    return pair


def create_generated_artifact(client, token, *, with_generation=True):
    generation_id = None
    if with_generation:
        install_fake_generation(client)
        generated = client.post(
            "/api/generate",
            headers=auth(token),
            json={"prompt": "write a greeting function", "language": "python"},
        )
        assert generated.status_code == 200, generated.text
        generation_id = generated.json()["data"]["generation_id"]
    payload = {"source_code": SOURCE, "language": "python"}
    if generation_id:
        payload["generation_id"] = generation_id
    created = client.post("/api/artifacts", headers=auth(token), json=payload)
    assert created.status_code == 201, created.text
    return created.json()["data"]


def create_session(client, token, repo="repo-a"):
    response = client.post(
        "/api/development-sessions",
        headers=auth(token),
        json={
            "repository_identifier": repo,
            "git_branch": "main",
            "started_at": "2026-12-29T09:00:00Z",
        },
    )
    assert response.status_code == 201, response.text
    return response.json()["data"]


def file_event(event_id, path, artifact_id=None, occurred_at="2026-12-29T10:00:00Z"):
    payload = {
        "event_id": event_id,
        "event_type": "file_modified",
        "relative_path": path,
        "content_sha256": "d" * 64,
        "git_branch": "main",
        "occurred_at": occurred_at,
    }
    if artifact_id:
        payload["artifact_id"] = artifact_id
    return payload


def session_bound_event(artifact_id, event_id="evt-session-0001"):
    """Session event that links the session to an artifact without file activity."""

    return {
        "event_id": event_id,
        "event_type": "session_started",
        "relative_path": ".",
        "git_branch": "main",
        "occurred_at": "2026-12-29T09:30:00Z",
        "artifact_id": artifact_id,
    }


def commit_event(
    event_id="evt-commit-0001",
    paths=("src/app.py", "src/util.py"),
    occurred_at="2026-12-29T10:05:00Z",
    commit=COMMIT,
):
    return {
        "event_id": event_id,
        "event_type": "commit_created",
        "relative_path": ".",
        "commit_sha": commit,
        "parent_sha": PARENT,
        "git_branch": "main",
        "occurred_at": occurred_at,
        "details": {
            "changed_paths": [
                {"path": path, "change_type": "modified"} for path in paths
            ],
            "stats": {"files_changed": len(paths), "insertions": 10, "deletions": 1},
        },
    }


def run_event(
    event_id="evt-test-0001",
    commit=COMMIT,
    success=True,
    exit_status=0,
    started_at="2026-12-29T10:06:00Z",
    completed_at="2026-12-29T10:07:00Z",
    artifact_id=None,
):
    payload = {
        "event_id": event_id,
        "event_type": "test_run",
        "relative_path": ".",
        "commit_sha": commit,
        "git_branch": "main",
        "occurred_at": completed_at,
        "details": {
            "operation_type": "test",
            "command_label": "pytest",
            "started_at": started_at,
            "completed_at": completed_at,
            "exit_status": exit_status,
            "success": success,
            "source": "manual-command",
        },
    }
    if artifact_id:
        payload["artifact_id"] = artifact_id
    return payload


def agent_event(
    event_id="evt-agent-0001",
    classification="DIRECT_AGENT_EVENT",
    model_id="particle-ai/particle-1",
    paths=("src/app.py",),
):
    details = {
        "agent_name": "github-copilot",
        "event_kind": "file-edit",
        "affected_paths": list(paths),
        "classification": classification,
        "started_at": "2026-12-29T10:01:00Z",
        "completed_at": "2026-12-29T10:02:00Z",
    }
    if model_id:
        details["model_id"] = model_id
    return {
        "event_id": event_id,
        "event_type": "agent_activity",
        "relative_path": "src/app.py",
        "git_branch": "main",
        "occurred_at": "2026-12-29T10:02:00Z",
        "evidence_source": "agent-adapter.github-copilot",
        "details": details,
    }


def submit_events(client, token, session_id, events):
    response = client.post(
        f"/api/development-sessions/{session_id}/evidence",
        headers=auth(token),
        json={"events": events},
    )
    assert response.status_code == 201, response.text
    return response.json()["data"]


def approve(client, reviewer_token, artifact_id):
    response = client.post(
        f"/api/artifacts/{artifact_id}/approve",
        headers=auth(reviewer_token),
        json={"reason": "Reviewed source, evidence and test results"},
    )
    assert response.status_code == 200, response.text
    return response.json()["data"]


def attest(client, owner_token, artifact_id):
    response = client.post(
        f"/api/artifacts/{artifact_id}/attest", headers=auth(owner_token)
    )
    assert response.status_code == 201, response.text
    return response.json()["data"]


def generate_scorecard(client, token, artifact_id):
    response = client.post(
        f"/api/artifacts/{artifact_id}/scorecard", headers=auth(token)
    )
    assert response.status_code == 201, response.text
    return response.json()["data"]


def dimension(scorecard, key):
    return next(
        item for item in scorecard["result"]["dimensions"] if item["key"] == key
    )


def criterion(dimension_payload, key):
    return next(item for item in dimension_payload["criteria"] if item["key"] == key)


def warning_codes(scorecard):
    return {item["code"] for item in scorecard["result"]["warnings"]}


def action_codes(scorecard):
    return {item["code"] for item in scorecard["result"]["recommended_actions"]}


def build_complete_contribution(client, monkeypatch, *, with_session=True):
    """Artifact with generation provenance, session evidence, review and attestation."""

    owner_token = create_account(client)
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    install_real_signer(client, monkeypatch)
    artifact = create_generated_artifact(client, owner_token)
    session_id = None
    if with_session:
        session = create_session(client, owner_token)
        session_id = session["id"]
        submit_events(
            client,
            owner_token,
            session_id,
            [
                file_event("evt-file-0001", "src/app.py", artifact["id"]),
                file_event(
                    "evt-file-0002",
                    "src/util.py",
                    artifact["id"],
                    "2026-12-29T10:01:00Z",
                ),
                commit_event(),
                run_event(),
                agent_event(),
            ],
        )
    approve(client, reviewer_token, artifact["id"])
    attest(client, owner_token, artifact["id"])
    return owner_token, reviewer_token, artifact, session_id


# --- 1. complete evidence ---------------------------------------------------


def test_complete_evidence_scores_all_dimensions(client, monkeypatch):
    owner_token, _, artifact, _ = build_complete_contribution(client, monkeypatch)
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    result = scorecard["result"]

    assert result["overall"]["insufficient_evidence"] is False
    assert result["overall"]["classification"] == "verified"
    assert result["overall"]["score"] >= 85
    assert dimension(scorecard, "origin_traceability")["score"] == 20
    assert dimension(scorecard, "attribution_quality")["score"] == 15
    assert dimension(scorecard, "review_quality")["score"] == 15
    assert dimension(scorecard, "owner_attestation")["score"] == 10
    tests = dimension(scorecard, "test_verification")
    assert criterion(tests, "relevant_tests_exist")["score"] == 8
    assert criterion(tests, "latest_relevant_run_passed")["score"] == 9
    assert criterion(tests, "failures_resolved")["score"] == 4
    integrity = dimension(scorecard, "integrity_provenance")
    assert criterion(integrity, "content_hash_integrity")["score"] == 3
    assert criterion(integrity, "dsse_signature_verified")["score"] == 5
    assert criterion(integrity, "intoto_statement_valid")["score"] == 3
    # Rekor is disabled in tests: transparency evidence must not earn full marks.
    assert criterion(integrity, "transparency_evidence")["score"] == 0
    assert result["attribution"]["verified"] is False
    assert result["attribution"]["claim"] == "ai_generated"


# --- 2. missing development session ----------------------------------------


def test_missing_development_session_is_explained(client, monkeypatch):
    owner_token, _, artifact, _ = build_complete_contribution(
        client, monkeypatch, with_session=False
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    origin = dimension(scorecard, "origin_traceability")

    assert origin["score"] < origin["max_score"]
    assert criterion(origin, "session_linked")["score"] == 0
    assert criterion(origin, "session_linked")["status"] == "missing"
    assert "missing_development_session" in warning_codes(scorecard)
    assert "link_development_session" in action_codes(scorecard)
    assert criterion(origin, "session_linked")["missing_requirements"]


# --- 3. missing model metadata ---------------------------------------------


def test_missing_model_metadata_stays_unknown(client, monkeypatch):
    owner_token = create_account(client)
    install_fake_generation(client, model=None)
    generated = client.post(
        "/api/generate",
        headers=auth(owner_token),
        json={"prompt": "write a greeting function", "language": "python"},
    )
    assert generated.status_code == 200
    created = client.post(
        "/api/artifacts",
        headers=auth(owner_token),
        json={
            "source_code": SOURCE,
            "language": "python",
            "generation_id": generated.json()["data"]["generation_id"],
        },
    )
    artifact = created.json()["data"]
    session = create_session(client, owner_token)
    submit_events(
        client,
        owner_token,
        session["id"],
        [
            file_event("evt-file-0001", "src/app.py", artifact["id"]),
            commit_event(paths=("src/app.py",)),
            agent_event(model_id=None),
        ],
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    attribution = dimension(scorecard, "attribution_quality")

    assert criterion(attribution, "model_metadata_completeness")["score"] == 0
    assert criterion(attribution, "model_metadata_completeness")["status"] == "unknown"
    assert "unknown_ai_model" in warning_codes(scorecard)
    assert "record_model_metadata" in action_codes(scorecard)


# --- 4. unknown attribution -------------------------------------------------


def test_unknown_attribution_is_not_invented(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    attribution = dimension(scorecard, "attribution_quality")

    assert scorecard["result"]["attribution"]["claim"] == "unknown"
    assert scorecard["result"]["attribution"]["verified"] is False
    assert criterion(attribution, "attribution_evidence_present")["score"] == 0
    assert criterion(attribution, "attribution_provenance_strength")["score"] == 0
    assert "incomplete_attribution" in warning_codes(scorecard)


# --- 5. user-confirmed versus verified attribution --------------------------


def test_user_confirmed_attribution_is_not_promoted(client, monkeypatch):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    session = create_session(client, owner_token)
    submit_events(
        client,
        owner_token,
        session["id"],
        [
            file_event("evt-file-0001", "src/app.py", artifact["id"]),
            commit_event(paths=("src/app.py",)),
            agent_event(classification="USER_CONFIRMED_AGENT_ACTIVITY"),
        ],
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    attribution = dimension(scorecard, "attribution_quality")
    provenance = criterion(attribution, "attribution_provenance_strength")

    assert provenance["score"] == 2
    assert provenance["reason"].startswith("Attribution rests on user-confirmed")
    assert scorecard["result"]["attribution"]["verified"] is False
    assert "unverified_attribution" in warning_codes(scorecard)

    # A server-recorded generation record is a stronger provenance tier.
    verified_owner = create_account(client, "second@example.com", "second")
    install_fake_generation(client)
    generated = client.post(
        "/api/generate",
        headers=auth(verified_owner),
        json={"prompt": "write a greeting function", "language": "python"},
    )
    bound = client.post(
        "/api/artifacts",
        headers=auth(verified_owner),
        json={
            "source_code": SOURCE,
            "language": "python",
            "generation_id": generated.json()["data"]["generation_id"],
        },
    )
    bound_scorecard = generate_scorecard(
        client, verified_owner, bound.json()["data"]["id"]
    )
    bound_provenance = criterion(
        dimension(bound_scorecard, "attribution_quality"),
        "attribution_provenance_strength",
    )
    assert bound_provenance["score"] == 5
    assert bound_scorecard["result"]["attribution"]["basis"] == (
        "server_recorded_generation"
    )


# --- 6/7/8. test evidence ---------------------------------------------------


def test_passing_relevant_tests_are_credited(client, monkeypatch):
    owner_token, _, artifact, session_id = build_complete_contribution(
        client, monkeypatch
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    tests = dimension(scorecard, "test_verification")

    assert criterion(tests, "relevant_tests_exist")["score"] == 8
    assert criterion(tests, "latest_relevant_run_passed")["score"] == 9
    assert "failed_tests" not in warning_codes(scorecard)
    assert scorecard["result"]["test_summary"]["relevant_runs"] == 1


def test_failed_relevant_tests_are_reported(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token)
    session = create_session(client, owner_token)
    submit_events(
        client,
        owner_token,
        session["id"],
        [
            file_event("evt-file-0001", "src/app.py", artifact["id"]),
            commit_event(paths=("src/app.py",)),
            run_event(success=False, exit_status=1),
        ],
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    tests = dimension(scorecard, "test_verification")

    assert criterion(tests, "latest_relevant_run_passed")["score"] == 0
    assert criterion(tests, "failures_resolved")["score"] == 0
    assert "failed_tests" in warning_codes(scorecard)
    assert "resolve_failed_tests" in action_codes(scorecard)


def test_unrelated_passing_tests_are_not_credited(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token)
    session = create_session(client, owner_token)
    submit_events(
        client,
        owner_token,
        session["id"],
        [
            file_event("evt-file-0001", "src/app.py", artifact["id"]),
            commit_event(paths=("src/app.py",)),
            run_event(commit=OTHER_COMMIT),
        ],
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    tests = dimension(scorecard, "test_verification")

    assert criterion(tests, "relevant_tests_exist")["score"] == 0
    assert criterion(tests, "latest_relevant_run_passed")["score"] == 0
    assert "missing_tests" in warning_codes(scorecard)
    assert "unrelated_tests_not_credited" in warning_codes(scorecard)
    assert scorecard["result"]["test_summary"]["unrelated_runs"] == 1
    assert "run_relevant_tests" in action_codes(scorecard)


def test_missing_test_evidence_is_explained(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token)
    session = create_session(client, owner_token)
    submit_events(
        client,
        owner_token,
        session["id"],
        [
            file_event("evt-file-0001", "src/app.py", artifact["id"]),
            commit_event(paths=("src/app.py",)),
        ],
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    tests = dimension(scorecard, "test_verification")

    assert tests["score"] == 0
    assert "missing_tests" in warning_codes(scorecard)
    assert "run_relevant_tests" in action_codes(scorecard)


# --- 9/10. reviewer approval ------------------------------------------------


def test_reviewer_approval_present(client, monkeypatch):
    owner_token, _, artifact, _ = build_complete_contribution(client, monkeypatch)
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    review = dimension(scorecard, "review_quality")

    assert criterion(review, "approval_recorded")["score"] == 6
    assert criterion(review, "reviewer_identity_authorized")["score"] == 5
    assert criterion(review, "workflow_consistency")["score"] == 2
    assert "missing_reviewer_approval" not in warning_codes(scorecard)


def test_missing_reviewer_approval_is_not_inferred(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token)
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    review = dimension(scorecard, "review_quality")

    assert criterion(review, "approval_recorded")["score"] == 0
    assert "missing_reviewer_approval" in warning_codes(scorecard)
    assert "complete_review" in action_codes(scorecard)
    # Reviewer approval must never imply owner attestation.
    assert (
        criterion(dimension(scorecard, "owner_attestation"), "attestation_present")[
            "score"
        ]
        == 0
    )


# --- 11/12. owner attestation ----------------------------------------------


def test_owner_attestation_present_and_lifecycle_valid(client, monkeypatch):
    owner_token, _, artifact, _ = build_complete_contribution(client, monkeypatch)
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    attestation = dimension(scorecard, "owner_attestation")

    assert criterion(attestation, "attestation_present")["score"] == 4
    assert criterion(attestation, "owner_issued_under_lifecycle")["score"] == 4
    assert criterion(attestation, "attestation_statement_approval")["score"] == 2
    assert "missing_owner_attestation" not in warning_codes(scorecard)


def test_missing_owner_attestation_is_explained(client):
    owner_token = create_account(client)
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    artifact = create_generated_artifact(client, owner_token)
    approve(client, reviewer_token, artifact["id"])
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    attestation = dimension(scorecard, "owner_attestation")

    assert attestation["score"] == 0
    assert "missing_owner_attestation" in warning_codes(scorecard)
    assert "obtain_owner_attestation" in action_codes(scorecard)
    # Approval exists, attestation does not: the separation is preserved.
    assert (
        criterion(dimension(scorecard, "review_quality"), "approval_recorded")["score"]
        == 6
    )


# --- 13/14. integrity -------------------------------------------------------


def test_valid_signature_and_integrity_evidence(client, monkeypatch):
    owner_token, _, artifact, _ = build_complete_contribution(client, monkeypatch)
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    integrity = dimension(scorecard, "integrity_provenance")

    assert criterion(integrity, "dsse_signature_verified")["status"] == "satisfied"
    assert criterion(integrity, "intoto_statement_valid")["status"] == "satisfied"
    assert "integrity_evidence_invalid" not in warning_codes(scorecard)
    # A verified signature never implies correctness: limitations stay explicit.
    assert any(
        "not that the code is correct" in item
        for item in scorecard["result"]["limitations"]
    )


def test_invalid_signature_is_reported(client, monkeypatch):
    owner_token, _, artifact, _ = build_complete_contribution(client, monkeypatch)
    with client.app.state.test_session() as db:
        row = db.scalar(
            select(Attestation).where(Attestation.artifact_id == UUID(artifact["id"]))
        )
        envelope = dict(row.dsse_envelope)
        envelope["signatures"] = [{"keyid": "tampered", "sig": "AAAA"}]
        row.dsse_envelope = envelope
        db.commit()
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    integrity = dimension(scorecard, "integrity_provenance")

    assert criterion(integrity, "dsse_signature_verified")["score"] == 0
    assert criterion(integrity, "dsse_signature_verified")["status"] == "partial"
    assert "integrity_evidence_invalid" in warning_codes(scorecard)
    assert "resolve_invalid_verification" in action_codes(scorecard)


def test_unavailable_verification_key_earns_nothing(client):
    owner_token = create_account(client)
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )

    class StubProvenanceService:
        async def create_attestation(self, artifact, git_evidence=None):
            from app.services.provenance import AttestationResult

            return AttestationResult(
                predicate_type="https://in-toto.io/Statement/v1",
                statement={
                    "_type": "https://in-toto.io/Statement/v1",
                    "subject": [
                        {
                            "name": artifact.passport_id,
                            "digest": {"sha256": artifact.content_hash},
                        }
                    ],
                    "predicateType": "https://code-passport.dev/predicate/v1",
                    "predicate": {
                        "approval": {
                            "required": True,
                            "approved": True,
                            "status": "APPROVED",
                        }
                    },
                },
                dsse_envelope={
                    "payloadType": "application/vnd.in-toto+json",
                    "signatures": [],
                },
                signature="stub",
                rekor_log_index=None,
            )

    client.app.state.provenance_service = StubProvenanceService()
    artifact = create_generated_artifact(client, owner_token)
    approve(client, reviewer_token, artifact["id"])
    attest(client, owner_token, artifact["id"])
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    integrity = dimension(scorecard, "integrity_provenance")

    assert criterion(integrity, "dsse_signature_verified")["score"] == 0
    assert criterion(integrity, "dsse_signature_verified")["status"] == "unknown"
    assert "integrity_evidence_unavailable" in warning_codes(scorecard)


# --- 15. insufficient evidence ---------------------------------------------


def test_insufficient_evidence_is_not_forced_to_a_score(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    overall = scorecard["result"]["overall"]

    assert overall["insufficient_evidence"] is True
    assert overall["score"] is None
    assert overall["classification"] == "insufficient_evidence"
    assert overall["insufficient_reasons"]
    assert scorecard["overall_score"] is None
    assert "insufficient_evidence" in warning_codes(scorecard)
    # Dimension detail is still returned for transparency.
    assert len(scorecard["result"]["dimensions"]) == 6


# --- 16. determinism --------------------------------------------------------


def test_identical_snapshot_produces_identical_scores(client, monkeypatch):
    owner_token, _, artifact, _ = build_complete_contribution(client, monkeypatch)
    first = generate_scorecard(client, owner_token, artifact["id"])
    second = generate_scorecard(client, owner_token, artifact["id"])

    assert first["id"] == second["id"]
    assert second["reused"] is True
    assert first["result"]["result_digest"] == second["result"]["result_digest"]

    with client.app.state.test_session() as db:
        artifact_row = db.get(CodeArtifact, UUID(artifact["id"]))
        snapshot = build_snapshot(db, artifact=artifact_row)
    first_eval = evaluate_scorecard(
        snapshot,
        evaluated_at=__import__("datetime").datetime.now(
            __import__("datetime").timezone.utc
        ),
    )
    second_eval = evaluate_scorecard(
        snapshot,
        evaluated_at=__import__("datetime").datetime.now(
            __import__("datetime").timezone.utc
        ),
    )
    assert first_eval["result_digest"] == second_eval["result_digest"]
    assert snapshot_digest(snapshot) == first["snapshot_digest"]


# --- 17/19. recalculation and history --------------------------------------


def test_scorecard_is_recalculated_when_evidence_changes(client):
    owner_token = create_account(client)
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    artifact = create_generated_artifact(client, owner_token)
    first = generate_scorecard(client, owner_token, artifact["id"])
    assert first["evidence_changed"] is False

    approve(client, reviewer_token, artifact["id"])

    current = client.get(
        f"/api/artifacts/{artifact['id']}/scorecard", headers=auth(owner_token)
    )
    assert current.status_code == 200
    stored = current.json()["data"]
    assert stored["evidence_changed"] is True
    assert stored["current_snapshot_digest"] != stored["snapshot_digest"]
    # The outdated score is not presented as current.
    assert stored["result"]["overall"]["classification"] != "verified"

    recalculated = client.post(
        f"/api/artifacts/{artifact['id']}/scorecard/recalculate",
        headers=auth(owner_token),
    )
    assert recalculated.status_code == 200
    refreshed = recalculated.json()["data"]
    assert refreshed["id"] != first["id"]
    assert refreshed["evidence_changed"] is False
    assert refreshed["snapshot_digest"] != first["snapshot_digest"]

    history = client.get(
        f"/api/artifacts/{artifact['id']}/scorecard/history", headers=auth(owner_token)
    )
    assert history.status_code == 200
    items = history.json()["data"]["items"]
    assert history.json()["data"]["total"] == 2
    assert {item["id"] for item in items} == {first["id"], refreshed["id"]}

    # Historical results are preserved unchanged.
    historical = client.get(f"/api/scorecards/{first['id']}", headers=auth(owner_token))
    assert historical.status_code == 200
    assert (
        historical.json()["data"]["result"]["result_digest"]
        == first["result"]["result_digest"]
    )
    assert historical.json()["data"]["snapshot_digest"] == first["snapshot_digest"]


# --- 18. authorization ------------------------------------------------------


def test_scorecard_respects_artifact_ownership(client, monkeypatch):
    owner_token, reviewer_token, artifact, _ = build_complete_contribution(
        client, monkeypatch
    )
    outsider_token = create_account(client, "outsider@example.com", "outsider")

    denied = client.post(
        f"/api/artifacts/{artifact['id']}/scorecard", headers=auth(outsider_token)
    )
    assert denied.status_code == 404
    denied_read = client.get(
        f"/api/artifacts/{artifact['id']}/scorecard", headers=auth(outsider_token)
    )
    assert denied_read.status_code == 404

    anonymous = client.post(f"/api/artifacts/{artifact['id']}/scorecard")
    assert anonymous.status_code == 401

    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    other_read = client.get(
        f"/api/scorecards/{scorecard['id']}", headers=auth(outsider_token)
    )
    assert other_read.status_code == 404

    # Reviewers may inspect scorecards through the existing review authorization.
    reviewer_read = client.get(
        f"/api/scorecards/{scorecard['id']}", headers=auth(reviewer_token)
    )
    assert reviewer_read.status_code == 200


def test_dimension_explanation_endpoint(client, monkeypatch):
    owner_token, _, artifact, _ = build_complete_contribution(client, monkeypatch)
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    response = client.get(
        f"/api/scorecards/{scorecard['id']}/dimensions/test_verification",
        headers=auth(owner_token),
    )
    assert response.status_code == 200
    payload = response.json()["data"]
    assert payload["dimension"]["key"] == "test_verification"
    assert payload["dimension"]["criteria"]
    assert payload["snapshot_digest"] == scorecard["snapshot_digest"]

    missing = client.get(
        f"/api/scorecards/{scorecard['id']}/dimensions/unknown_dimension",
        headers=auth(owner_token),
    )
    assert missing.status_code == 404


def test_scorecards_are_append_only(client, monkeypatch):
    owner_token, _, artifact, _ = build_complete_contribution(client, monkeypatch)
    generate_scorecard(client, owner_token, artifact["id"])
    with client.app.state.test_session() as db:
        rows = db.scalars(select(VerificationScorecard)).all()
        assert len(rows) == 1
        assert rows[0].snapshot["subject"]["id"] == artifact["id"]


def test_development_passport_scorecard_and_ownership(client):
    owner_token = create_account(client)
    outsider_token = create_account(client, "outsider@example.com", "outsider")
    session = create_session(client, owner_token)
    submit_events(
        client,
        owner_token,
        session["id"],
        [
            file_event("evt-file-0001", "src/app.py"),
            commit_event(paths=("src/app.py",)),
            run_event(),
        ],
    )
    completed = client.post(
        f"/api/development-sessions/{session['id']}/complete",
        headers=auth(owner_token),
    )
    assert completed.status_code == 200, completed.text
    passport = client.post(
        "/api/development-passports",
        headers=auth(owner_token),
        json={"title": "Feature work", "session_ids": [session["id"]]},
    )
    assert passport.status_code == 201, passport.text
    passport_id = passport.json()["data"]["id"]

    generated = client.post(
        f"/api/development-passports/{passport_id}/scorecard", headers=auth(owner_token)
    )
    assert generated.status_code == 201, generated.text
    scorecard = generated.json()["data"]
    origin = dimension(scorecard, "origin_traceability")
    assert criterion(origin, "session_linked")["score"] == 5
    assert criterion(origin, "git_commit_evidence")["score"] == 5
    assert scorecard["development_passport_id"] == passport_id
    assert scorecard["artifact_id"] is None

    denied = client.post(
        f"/api/development-passports/{passport_id}/scorecard",
        headers=auth(outsider_token),
    )
    assert denied.status_code == 404
    denied_read = client.get(
        f"/api/development-passports/{passport_id}/scorecard",
        headers=auth(outsider_token),
    )
    assert denied_read.status_code == 404

    history = client.get(
        f"/api/development-passports/{passport_id}/scorecard/history",
        headers=auth(owner_token),
    )
    assert history.status_code == 200
    assert history.json()["data"]["total"] == 1


# ---------------------------------------------------------------------------
# Attribution semantics
# ---------------------------------------------------------------------------


def test_direct_agent_activity_alone_is_not_ai_generated(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    session = create_session(client, owner_token)
    submit_events(
        client,
        owner_token,
        session["id"],
        [
            file_event("evt-file-0001", "src/app.py", artifact["id"]),
            commit_event(paths=("src/app.py",)),
            agent_event(classification="DIRECT_AGENT_EVENT"),
        ],
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    attribution = scorecard["result"]["attribution"]

    assert attribution["claim"] == "agent_assisted"
    assert attribution["claim"] != "ai_generated"
    assert attribution["verified"] is False
    assert attribution["agent_activity"]["direct_events"] == 1
    assert attribution["artifact_linkage"]["bound_generation_record"] is False


def test_user_confirmed_activity_alone_is_not_ai_generated(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    session = create_session(client, owner_token)
    submit_events(
        client,
        owner_token,
        session["id"],
        [
            file_event("evt-file-0001", "src/app.py", artifact["id"]),
            commit_event(paths=("src/app.py",)),
            agent_event(classification="USER_CONFIRMED_AGENT_ACTIVITY"),
        ],
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    attribution = scorecard["result"]["attribution"]

    assert attribution["claim"] == "agent_assisted"
    assert attribution["agent_activity"]["user_confirmed_events"] == 1
    assert attribution["agent_activity"]["direct_events"] == 0
    assert attribution["verified"] is False
    assert any(
        "user-confirmed" in note or "does not establish" in note
        for note in attribution["notes"]
    )
    # User confirmation is never promoted to direct observation.
    assert (
        criterion(
            dimension(scorecard, "attribution_quality"),
            "attribution_provenance_strength",
        )["score"]
        == 2
    )


def test_missing_file_activity_does_not_imply_ai_authorship(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    session = create_session(client, owner_token)
    submit_events(
        client,
        owner_token,
        session["id"],
        [
            session_bound_event(artifact["id"]),
            agent_event(classification="DIRECT_AGENT_EVENT"),
        ],
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    attribution = scorecard["result"]["attribution"]

    assert attribution["claim"] == "unknown"
    assert attribution["file_activity_recorded"] is False
    assert attribution["agent_activity"]["unlinked_events"] == 1
    assert any("Missing file activity" in note for note in attribution["notes"])


def test_direct_and_user_confirmed_activity_stay_distinguishable(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    session = create_session(client, owner_token)
    submit_events(
        client,
        owner_token,
        session["id"],
        [
            file_event("evt-file-0001", "src/app.py", artifact["id"]),
            commit_event(paths=("src/app.py",)),
            agent_event(
                event_id="evt-agent-0001",
                classification="DIRECT_AGENT_EVENT",
                paths=("src/app.py",),
            ),
            agent_event(
                event_id="evt-agent-0002",
                classification="USER_CONFIRMED_AGENT_ACTIVITY",
                paths=("src/app.py",),
            ),
        ],
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    attribution = scorecard["result"]["attribution"]
    activity = attribution["agent_activity"]

    assert activity["direct_events"] == 1
    assert activity["user_confirmed_events"] == 1
    assert activity["linked_events"] == 2
    assert attribution["claim"] == "agent_assisted"
    classifications = {
        item["detail"]
        for item in criterion(
            dimension(scorecard, "attribution_quality"),
            "change_classification_coverage",
        )["evidence"]
    }
    assert any("DIRECT_AGENT_EVENT" in detail for detail in classifications)
    assert any("USER_CONFIRMED_AGENT_ACTIVITY" in detail for detail in classifications)


def test_unknown_model_identity_stays_unknown_with_agent_activity(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    session = create_session(client, owner_token)
    submit_events(
        client,
        owner_token,
        session["id"],
        [
            file_event("evt-file-0001", "src/app.py", artifact["id"]),
            commit_event(paths=("src/app.py",)),
            agent_event(model_id=None),
        ],
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])

    assert scorecard["result"]["attribution"]["model"]["known"] is False
    assert scorecard["result"]["attribution"]["model"]["id"] is None
    assert "unknown_ai_model" in warning_codes(scorecard)


def test_agent_activity_bound_to_the_artifact_is_agent_assisted(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    session = create_session(client, owner_token)
    linked_agent = agent_event(paths=("src/app.py",))
    linked_agent["artifact_id"] = artifact["id"]
    submit_events(
        client,
        owner_token,
        session["id"],
        [linked_agent],
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    attribution = scorecard["result"]["attribution"]

    assert attribution["claim"] == "agent_assisted"
    assert attribution["agent_activity"]["linked_events"] == 1
    assert attribution["artifact_linkage"]["linked_agent_events"] == 1


def test_only_owner_bound_generation_record_qualifies_for_ai_generated(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token)
    bound = generate_scorecard(client, owner_token, artifact["id"])
    assert bound["result"]["attribution"]["claim"] == "ai_generated"
    assert (
        bound["result"]["attribution"]["artifact_linkage"]["bound_generation_record"]
        is True
    )

    # A generation record whose content hash does not match the artifact cannot
    # support an AI-generated claim.
    with client.app.state.test_session() as db:
        artifact_row = db.get(CodeArtifact, UUID(artifact["id"]))
        generation = db.get(GenerationRecord, artifact_row.generation_record_id)
        generation.content_hash = "f" * 64
        db.commit()
    unbound = generate_scorecard(client, owner_token, artifact["id"])
    assert unbound["result"]["attribution"]["claim"] == "unknown"
    assert (
        unbound["result"]["attribution"]["artifact_linkage"]["bound_generation_record"]
        is False
    )
    assert "incomplete_attribution" in warning_codes(unbound)


def test_generation_record_owned_by_another_account_is_not_ai_generated(client):
    owner_token = create_account(client)
    other_token = create_account(client, "other@example.com", "other")
    other_artifact = create_generated_artifact(client, other_token)
    artifact = create_generated_artifact(client, owner_token)
    del other_artifact
    with client.app.state.test_session() as db:
        artifact_row = db.get(CodeArtifact, UUID(artifact["id"]))
        generation = db.get(GenerationRecord, artifact_row.generation_record_id)
        generation.owner_id = db.scalar(
            select(User).where(User.email == "other@example.com")
        ).id
        db.commit()
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    attribution = scorecard["result"]["attribution"]

    assert attribution["claim"] == "unknown"
    assert attribution["artifact_linkage"]["bound_generation_record"] is False


def test_insufficient_attribution_evidence_is_unknown(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    scorecard = generate_scorecard(client, owner_token, artifact["id"])

    assert scorecard["result"]["attribution"]["claim"] == "unknown"
    assert scorecard["result"]["attribution"]["verified"] is False


# ---------------------------------------------------------------------------
# GET by scorecard id: current evidence digest
# ---------------------------------------------------------------------------


def test_get_scorecard_by_id_reports_unchanged_evidence(client, monkeypatch):
    owner_token, _, artifact, _ = build_complete_contribution(client, monkeypatch)
    created = generate_scorecard(client, owner_token, artifact["id"])
    response = client.get(f"/api/scorecards/{created['id']}", headers=auth(owner_token))

    assert response.status_code == 200
    payload = response.json()["data"]
    assert payload["evidence_changed"] is False
    assert payload["current_snapshot_digest"] == created["snapshot_digest"]


def test_get_scorecard_by_id_detects_new_evidence_event(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token)
    session = create_session(client, owner_token)
    submit_events(
        client,
        owner_token,
        session["id"],
        [
            file_event("evt-file-0001", "src/app.py", artifact["id"]),
            commit_event(paths=("src/app.py",)),
        ],
    )
    created = generate_scorecard(client, owner_token, artifact["id"])

    submit_events(
        client,
        owner_token,
        session["id"],
        [run_event()],
    )
    response = client.get(f"/api/scorecards/{created['id']}", headers=auth(owner_token))

    assert response.status_code == 200
    payload = response.json()["data"]
    assert payload["evidence_changed"] is True
    assert payload["current_snapshot_digest"] != created["snapshot_digest"]
    # The historical digest and result are never rewritten by a read.
    assert payload["snapshot_digest"] == created["snapshot_digest"]
    assert payload["result"]["result_digest"] == created["result"]["result_digest"]


def test_get_scorecard_by_id_detects_modified_evidence(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token)
    session = create_session(client, owner_token)
    submit_events(
        client,
        owner_token,
        session["id"],
        [
            file_event("evt-file-0001", "src/app.py", artifact["id"]),
            commit_event(paths=("src/app.py",)),
            run_event(),
        ],
    )
    created = generate_scorecard(client, owner_token, artifact["id"])

    with client.app.state.test_session() as db:
        event = db.scalar(
            select(EvidenceEvent).where(EvidenceEvent.event_id == "evt-test-0001")
        )
        details = dict(event.details)
        details["command_label"] = "pytest -q changed"
        event.details = details
        db.commit()

    response = client.get(f"/api/scorecards/{created['id']}", headers=auth(owner_token))
    payload = response.json()["data"]
    assert payload["evidence_changed"] is True
    assert payload["snapshot_digest"] == created["snapshot_digest"]


def test_get_scorecard_by_id_does_not_create_history(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token)
    created = generate_scorecard(client, owner_token, artifact["id"])

    for _ in range(3):
        response = client.get(
            f"/api/scorecards/{created['id']}", headers=auth(owner_token)
        )
        assert response.status_code == 200

    history = client.get(
        f"/api/artifacts/{artifact['id']}/scorecard/history", headers=auth(owner_token)
    )
    assert history.json()["data"]["total"] == 1
    with client.app.state.test_session() as db:
        assert len(db.scalars(select(VerificationScorecard)).all()) == 1


def test_get_scorecard_by_id_enforces_account_isolation(client):
    owner_token = create_account(client)
    outsider_token = create_account(client, "outsider@example.com", "outsider")
    artifact = create_generated_artifact(client, owner_token)
    created = generate_scorecard(client, owner_token, artifact["id"])

    denied = client.get(
        f"/api/scorecards/{created['id']}", headers=auth(outsider_token)
    )
    assert denied.status_code == 404
    anonymous = client.get(f"/api/scorecards/{created['id']}")
    assert anonymous.status_code == 401


def test_get_scorecard_by_id_reports_missing_subject(client):
    owner_token = create_account(client)
    session = create_session(client, owner_token)
    submit_events(
        client,
        owner_token,
        session["id"],
        [
            file_event("evt-file-0001", "src/app.py"),
            commit_event(paths=("src/app.py",)),
        ],
    )
    completed = client.post(
        f"/api/development-sessions/{session['id']}/complete",
        headers=auth(owner_token),
    )
    assert completed.status_code == 200
    passport = client.post(
        "/api/development-passports",
        headers=auth(owner_token),
        json={"title": "Work", "session_ids": [session["id"]]},
    )
    passport_id = passport.json()["data"]["id"]
    created = client.post(
        f"/api/development-passports/{passport_id}/scorecard", headers=auth(owner_token)
    )
    assert created.status_code == 201
    scorecard_id = created.json()["data"]["id"]

    with client.app.state.test_session() as db:
        row = db.get(DevelopmentPassport, UUID(passport_id))
        db.delete(row)
        db.commit()

    response = client.get(f"/api/scorecards/{scorecard_id}", headers=auth(owner_token))
    # The subject is gone, so the API must not report the stored scorecard as
    # current; it reports the missing subject instead.
    assert response.status_code == 404
    assert "evidence_changed" not in response.text
    message = response.json()["error"]["message"]
    assert "not found" in message or "no longer available" in message


# ---------------------------------------------------------------------------
# Scoring calibration scenarios
# ---------------------------------------------------------------------------


def test_scenario_a_strongly_verified_contribution(client, monkeypatch):
    owner_token, _, artifact, _ = build_complete_contribution(client, monkeypatch)
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    overall = scorecard["result"]["overall"]

    assert overall["insufficient_evidence"] is False
    assert overall["score"] >= 85
    assert overall["classification"] == "verified"
    assert overall["gating_failures"] == []
    assert scorecard["result"]["attribution"]["claim"] == "ai_generated"


def test_scenario_b_agent_activity_without_generation_binding(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    session = create_session(client, owner_token)
    submit_events(
        client,
        owner_token,
        session["id"],
        [
            file_event("evt-file-0001", "src/app.py", artifact["id"]),
            commit_event(paths=("src/app.py",)),
            run_event(),
            agent_event(classification="DIRECT_AGENT_EVENT"),
        ],
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    result = scorecard["result"]

    assert result["attribution"]["claim"] == "agent_assisted"
    assert result["attribution"]["claim"] != "ai_generated"
    assert (
        criterion(dimension(scorecard, "test_verification"), "relevant_tests_exist")[
            "score"
        ]
        == 8
    )
    assert (
        criterion(
            dimension(scorecard, "test_verification"), "latest_relevant_run_passed"
        )["score"]
        == 9
    )


def test_scenario_c_tests_pass_without_reviewer_approval(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token)
    session = create_session(client, owner_token)
    submit_events(
        client,
        owner_token,
        session["id"],
        [
            file_event("evt-file-0001", "src/app.py", artifact["id"]),
            commit_event(paths=("src/app.py",)),
            run_event(),
        ],
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])

    assert dimension(scorecard, "test_verification")["score"] >= 20
    assert dimension(scorecard, "review_quality")["score"] == 0
    assert "missing_reviewer_approval" in warning_codes(scorecard)
    assert scorecard["result"]["overall"]["classification"] != "verified"


def test_scenario_d_review_without_owner_attestation(client):
    owner_token = create_account(client)
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    artifact = create_generated_artifact(client, owner_token)
    approve(client, reviewer_token, artifact["id"])
    scorecard = generate_scorecard(client, owner_token, artifact["id"])

    assert dimension(scorecard, "review_quality")["score"] == 15
    assert dimension(scorecard, "owner_attestation")["score"] == 0
    assert "missing_owner_attestation" in warning_codes(scorecard)
    assert scorecard["result"]["overall"]["classification"] != "verified"


def test_scenario_e_integrity_failure_is_not_fully_verified(client, monkeypatch):
    owner_token, _, artifact, _ = build_complete_contribution(client, monkeypatch)
    with client.app.state.test_session() as db:
        row = db.scalar(
            select(Attestation).where(Attestation.artifact_id == UUID(artifact["id"]))
        )
        envelope = dict(row.dsse_envelope)
        envelope["signatures"] = [{"keyid": "tampered", "sig": "AAAA"}]
        row.dsse_envelope = envelope
        db.commit()
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    overall = scorecard["result"]["overall"]

    assert overall["classification"] != "verified"
    assert "dsse_signature_verified" in overall["gating_failures"]
    assert "integrity_evidence_invalid" in warning_codes(scorecard)


def test_scenario_f_missing_evidence_receives_no_full_credit(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    result = scorecard["result"]

    assert result["overall"]["insufficient_evidence"] is True
    assert result["overall"]["score"] is None
    for dimension_payload in result["dimensions"]:
        assert dimension_payload["score"] < dimension_payload["max_score"]


def test_scenario_g_historical_scorecard_with_changed_evidence(client):
    owner_token = create_account(client)
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    artifact = create_generated_artifact(client, owner_token)
    first = generate_scorecard(client, owner_token, artifact["id"])

    approve(client, reviewer_token, artifact["id"])

    stored = client.get(
        f"/api/scorecards/{first['id']}", headers=auth(owner_token)
    ).json()["data"]
    assert stored["evidence_changed"] is True
    assert stored["snapshot_digest"] == first["snapshot_digest"]
    assert stored["result"]["result_digest"] == first["result"]["result_digest"]

    history = client.get(
        f"/api/artifacts/{artifact['id']}/scorecard/history", headers=auth(owner_token)
    ).json()["data"]
    assert history["total"] == 1


# ---------------------------------------------------------------------------
# Issue 1 - test evidence trust
# ---------------------------------------------------------------------------


def tamper_test_event(client, event_id, **changes):
    """Modify a stored evidence event so its recorded hash no longer matches."""

    with client.app.state.test_session() as db:
        event = db.scalar(
            select(EvidenceEvent).where(EvidenceEvent.event_id == event_id)
        )
        assert event is not None
        for name, value in changes.items():
            setattr(event, name, value)
        db.commit()


def insert_legacy_test_event(
    client,
    token,
    session_id,
    *,
    event_id="evt-legacy-test-0001",
    commit=COMMIT,
    success=True,
    exit_status=0,
    occurred_at="2026-12-29T10:06:00Z",
):
    """Insert a legacy (unchained) test event that is preserved as unverifiable."""

    me = client.get("/api/auth/me", headers=auth(token)).json()["data"]
    with client.app.state.test_session() as db:
        db.add(
            EvidenceEvent(
                event_id=event_id,
                session_id=UUID(session_id),
                owner_id=UUID(me["id"]),
                event_type="test_run",
                relative_path=".",
                commit_sha=commit,
                git_branch="main",
                occurred_at=datetime.fromisoformat(occurred_at),
                evidence_source="vscode-extension",
                details={
                    "operation_type": "test",
                    "command_label": "pytest",
                    "started_at": "2026-12-29T10:05:30+00:00",
                    "completed_at": "2026-12-29T10:06:00+00:00",
                    "exit_status": exit_status,
                    "success": success,
                    "source": "manual-command",
                },
            )
        )
        db.commit()


def contribution_session(client, token, artifact, events):
    session = create_session(client, token)
    submit_events(
        client,
        token,
        session["id"],
        [
            file_event("evt-file-0001", "src/app.py", artifact["id"]),
            commit_event(paths=("src/app.py",)),
            *events,
        ],
    )
    return session


def test_validated_passing_test_receives_credit(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    contribution_session(client, owner_token, artifact, [run_event()])
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    tests = dimension(scorecard, "test_verification")

    assert criterion(tests, "relevant_tests_exist")["score"] == 8
    assert criterion(tests, "latest_relevant_run_passed")["score"] == 9
    assert criterion(tests, "failures_resolved")["score"] == 4
    assert criterion(tests, "test_evidence_current")["score"] == 4
    summary = scorecard["result"]["test_summary"]
    assert summary["relevant_runs"] == 1
    assert summary["untrusted_runs"] == 0


def test_successful_but_invalid_test_receives_no_passing_credit(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    contribution_session(client, owner_token, artifact, [run_event()])
    # The stored execution metadata is altered after recording, breaking the
    # evidence hash so the successful event becomes invalid.
    tamper_test_event(
        client,
        "evt-test-0001",
        details={
            "operation_type": "test",
            "command_label": "pytest",
            "started_at": "2026-12-29T10:06:00+00:00",
            "completed_at": "2026-12-29T10:07:00+00:00",
            "exit_status": 3,
            "success": True,
            "source": "manual-command",
        },
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    tests = dimension(scorecard, "test_verification")
    summary = scorecard["result"]["test_summary"]

    assert criterion(tests, "relevant_tests_exist")["score"] == 0
    assert criterion(tests, "latest_relevant_run_passed")["score"] == 0
    assert criterion(tests, "failures_resolved")["score"] == 0
    assert criterion(tests, "test_evidence_current")["score"] == 0
    assert summary["relevant_runs"] == 0
    assert summary["untrusted_runs"] == 1
    assert summary["invalid_runs"] == 1
    assert scorecard["result"]["attribution"] is not None
    assert "untrusted_test_evidence_not_credited" in warning_codes(scorecard)
    assert "resolve_untrusted_test_evidence" in action_codes(scorecard)


def test_successful_but_unverifiable_test_receives_no_passing_credit(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    session = contribution_session(client, owner_token, artifact, [])
    insert_legacy_test_event(client, owner_token, session["id"], success=True)
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    tests = dimension(scorecard, "test_verification")
    summary = scorecard["result"]["test_summary"]

    assert criterion(tests, "relevant_tests_exist")["score"] == 0
    assert criterion(tests, "latest_relevant_run_passed")["score"] == 0
    assert criterion(tests, "failures_resolved")["score"] == 0
    assert criterion(tests, "test_evidence_current")["score"] == 0
    assert summary["untrusted_runs"] == 1
    assert summary["unverifiable_runs"] == 1
    assert "untrusted_test_evidence_not_credited" in warning_codes(scorecard)
    evidence = criterion(tests, "relevant_tests_exist")["evidence"]
    assert any(
        item["kind"] == "untrusted_test_run"
        and item["reference"] == "evt-legacy-test-0001"
        and "unverifiable" in item["detail"]
        for item in evidence
    )


def test_invalid_successful_event_cannot_improve_failure_resolution(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    contribution_session(
        client,
        owner_token,
        artifact,
        [
            run_event(
                event_id="evt-test-fail-0001",
                success=False,
                exit_status=1,
                started_at="2026-12-29T10:06:00Z",
                completed_at="2026-12-29T10:07:00Z",
            ),
            run_event(
                event_id="evt-test-pass-0001",
                success=True,
                started_at="2026-12-29T10:08:00Z",
                completed_at="2026-12-29T10:09:00Z",
            ),
        ],
    )
    tamper_test_event(
        client,
        "evt-test-pass-0001",
        details={
            "operation_type": "test",
            "command_label": "pytest",
            "started_at": "2026-12-29T10:08:00+00:00",
            "completed_at": "2026-12-29T10:09:00+00:00",
            "exit_status": 2,
            "success": True,
            "source": "manual-command",
        },
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    tests = dimension(scorecard, "test_verification")

    # The validated failure stays unresolved; the untrusted passing claim cannot clear it.
    assert criterion(tests, "failures_resolved")["score"] == 0
    assert criterion(tests, "latest_relevant_run_passed")["score"] == 0
    assert criterion(tests, "latest_relevant_run_passed")["status"] == "unknown"
    assert "untrusted_test_evidence_newer" in warning_codes(scorecard)


def test_newer_untrusted_failing_run_blocks_older_passing_run(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    contribution_session(
        client,
        owner_token,
        artifact,
        [
            run_event(
                event_id="evt-test-pass-0001",
                success=True,
                started_at="2026-12-29T10:06:00Z",
                completed_at="2026-12-29T10:07:00Z",
            ),
            run_event(
                event_id="evt-test-fail-0001",
                success=False,
                exit_status=1,
                started_at="2026-12-29T10:08:00Z",
                completed_at="2026-12-29T10:09:00Z",
            ),
        ],
    )
    tamper_test_event(
        client,
        "evt-test-fail-0001",
        details={
            "operation_type": "test",
            "command_label": "pytest",
            "started_at": "2026-12-29T10:08:00+00:00",
            "completed_at": "2026-12-29T10:09:00+00:00",
            "exit_status": 0,
            "success": False,
            "source": "manual-command",
        },
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    tests = dimension(scorecard, "test_verification")

    # A newer invalid run means the earlier validated pass is not assumed current.
    assert criterion(tests, "latest_relevant_run_passed")["score"] == 0
    assert criterion(tests, "latest_relevant_run_passed")["status"] == "unknown"
    assert criterion(tests, "failures_resolved")["score"] == 0
    assert criterion(tests, "test_evidence_current")["score"] == 0
    assert "untrusted_test_evidence_newer" in warning_codes(scorecard)


def test_untrusted_test_evidence_remains_visible_in_snapshot(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    contribution_session(client, owner_token, artifact, [run_event()])
    tamper_test_event(
        client,
        "evt-test-0001",
        details={
            "operation_type": "test",
            "command_label": "pytest",
            "started_at": "2026-12-29T10:06:00+00:00",
            "completed_at": "2026-12-29T10:07:00+00:00",
            "exit_status": 3,
            "success": True,
            "source": "manual-command",
        },
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    assert "evt-test-0001" in scorecard["result"]["navigation"]["test_event_ids"]

    with client.app.state.test_session() as db:
        artifact_row = db.get(CodeArtifact, UUID(artifact["id"]))
        snapshot = build_snapshot(db, artifact=artifact_row)
    runs = [run for session in snapshot["sessions"] for run in session["test_runs"]]
    assert [run["event_id"] for run in runs] == ["evt-test-0001"]
    assert runs[0]["validation_status"] == "invalid"
    assert runs[0]["success"] is True

    evidence = criterion(
        dimension(scorecard, "test_verification"), "relevant_tests_exist"
    )["evidence"]
    assert any(
        item["kind"] == "untrusted_test_run"
        and item["reference"] == "evt-test-0001"
        and "invalid" in item["detail"]
        for item in evidence
    )


def test_mixture_of_validated_and_invalid_tests_credits_only_validated(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    contribution_session(
        client,
        owner_token,
        artifact,
        [
            run_event(
                event_id="evt-test-invalid-0001",
                success=True,
                started_at="2026-12-29T10:06:00Z",
                completed_at="2026-12-29T10:07:00Z",
            ),
            run_event(
                event_id="evt-test-valid-0001",
                success=True,
                started_at="2026-12-29T10:08:00Z",
                completed_at="2026-12-29T10:09:00Z",
            ),
        ],
    )
    tamper_test_event(
        client,
        "evt-test-invalid-0001",
        details={
            "operation_type": "test",
            "command_label": "pytest",
            "started_at": "2026-12-29T10:06:00+00:00",
            "completed_at": "2026-12-29T10:07:00+00:00",
            "exit_status": 4,
            "success": True,
            "source": "manual-command",
        },
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    tests = dimension(scorecard, "test_verification")
    summary = scorecard["result"]["test_summary"]

    assert criterion(tests, "relevant_tests_exist")["score"] == 8
    assert criterion(tests, "latest_relevant_run_passed")["score"] == 9
    assert criterion(tests, "failures_resolved")["score"] == 4
    # Validation component stays 0 because an invalid record remains on file.
    assert criterion(tests, "test_evidence_current")["score"] == 2
    assert summary["relevant_runs"] == 1
    assert summary["untrusted_runs"] == 1
    assert summary["failed_relevant_runs"] == 0
    assert "untrusted_test_evidence_not_credited" in warning_codes(scorecard)


def test_missing_test_evidence_remains_insufficient(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    contribution_session(client, owner_token, artifact, [])
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    tests = dimension(scorecard, "test_verification")

    assert tests["score"] == 0
    assert criterion(tests, "relevant_tests_exist")["status"] == "missing"
    assert "missing_tests" in warning_codes(scorecard)
    assert scorecard["result"]["test_summary"]["relevant_runs"] == 0


# ---------------------------------------------------------------------------
# Issue 2 - absence of AI evidence is not human authorship
# ---------------------------------------------------------------------------


def test_file_activity_without_ai_evidence_returns_unknown_authorship(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    contribution_session(client, owner_token, artifact, [])
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    attribution = scorecard["result"]["attribution"]

    assert attribution["claim"] == "unknown"
    assert attribution["claim"] != "human_authored"
    assert attribution["basis"] == "recorded_development_activity_without_ai_evidence"
    assert attribution["file_activity_recorded"] is True
    assert attribution["verified"] is False
    assert any("not proof of human authorship" in note for note in attribution["notes"])


def test_commit_activity_without_authorship_evidence_returns_unknown(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    session = create_session(client, owner_token)
    submit_events(
        client,
        owner_token,
        session["id"],
        [
            session_bound_event(artifact["id"]),
            commit_event(paths=("src/app.py",)),
        ],
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    attribution = scorecard["result"]["attribution"]

    assert attribution["claim"] == "unknown"
    assert attribution["basis"] == "recorded_development_activity_without_ai_evidence"


def _artifact_with_declared_human_authorship(client, monkeypatch, *, with_agent=False):
    owner_token = create_account(client)
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    install_real_signer(client, monkeypatch)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    with client.app.state.test_session() as db:
        row = db.get(CodeArtifact, UUID(artifact["id"]))
        row.authorship_type = "human_only"
        db.commit()
    session = create_session(client, owner_token)
    events = [
        file_event("evt-file-0001", "src/app.py", artifact["id"]),
        commit_event(paths=("src/app.py",)),
    ]
    if with_agent:
        events.append(agent_event())
    submit_events(client, owner_token, session["id"], events)
    approve(client, reviewer_token, artifact["id"])
    attest(client, owner_token, artifact["id"])
    return owner_token, artifact


def test_explicit_human_authorship_declaration_is_recognized(client, monkeypatch):
    owner_token, artifact = _artifact_with_declared_human_authorship(
        client, monkeypatch
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    attribution = scorecard["result"]["attribution"]
    dimension_payload = dimension(scorecard, "attribution_quality")

    assert attribution["claim"] == "human_authored"
    assert attribution["basis"] == "declared_human_authorship_statement"
    assert attribution["human_authorship_declared"] is True
    assert attribution["verified"] is False
    assert criterion(dimension_payload, "attribution_evidence_present")["score"] == 2
    assert criterion(dimension_payload, "attribution_provenance_strength")["score"] == 2
    assert "declared_attribution_not_verified" in warning_codes(scorecard)


def test_direct_agent_activity_remains_agent_assisted(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    contribution_session(
        client,
        owner_token,
        artifact,
        [agent_event(classification="DIRECT_AGENT_EVENT")],
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    attribution = scorecard["result"]["attribution"]
    provenance = criterion(
        dimension(scorecard, "attribution_quality"),
        "attribution_provenance_strength",
    )

    assert attribution["claim"] == "agent_assisted"
    assert provenance["score"] == 3


def test_conflicting_human_and_ai_evidence_stays_unknown(client, monkeypatch):
    owner_token, artifact = _artifact_with_declared_human_authorship(
        client, monkeypatch, with_agent=True
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    attribution = scorecard["result"]["attribution"]

    assert attribution["claim"] == "unknown"
    assert attribution["basis"] == "conflicting_human_and_ai_evidence"
    assert attribution["human_authorship_declared"] is True
    assert "conflicting_attribution_evidence" in warning_codes(scorecard)


# ---------------------------------------------------------------------------
# Issue 3 - test evidence must be relevant to the contribution
# ---------------------------------------------------------------------------


def test_test_run_on_unrelated_commit_in_same_session_is_not_credited(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    session = create_session(client, owner_token)
    submit_events(
        client,
        owner_token,
        session["id"],
        [
            file_event("evt-file-0001", "src/app.py", artifact["id"]),
            commit_event(paths=("src/app.py",)),
            commit_event(
                event_id="evt-commit-0002",
                paths=("src/unrelated_feature.py",),
                commit=OTHER_COMMIT,
                occurred_at="2026-12-29T10:06:00Z",
            ),
            run_event(
                event_id="evt-test-unrelated-0001",
                commit=OTHER_COMMIT,
                completed_at="2026-12-29T10:08:00Z",
                started_at="2026-12-29T10:07:00Z",
            ),
        ],
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    tests = dimension(scorecard, "test_verification")
    summary = scorecard["result"]["test_summary"]

    assert criterion(tests, "relevant_tests_exist")["score"] == 0
    assert criterion(tests, "latest_relevant_run_passed")["score"] == 0
    assert summary["relevant_runs"] == 0
    assert summary["unrelated_runs"] == 1
    assert summary["unrelated_reasons"] == {
        "session_only_commit_not_part_of_contribution": 1
    }
    assert "missing_tests" in warning_codes(scorecard)
    evidence = criterion(tests, "relevant_tests_exist")["evidence"]
    assert any(
        item["kind"] == "unrelated_test_run"
        and item["reference"] == "evt-test-unrelated-0001"
        and "does not belong to this contribution" in item["detail"]
        for item in evidence
    )


def test_test_run_linked_to_another_artifact_receives_no_credit(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    other = create_generated_artifact(client, owner_token, with_generation=False)
    contribution_session(
        client,
        owner_token,
        artifact,
        [run_event(event_id="evt-test-other-0001", artifact_id=other["id"])],
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    tests = dimension(scorecard, "test_verification")

    assert criterion(tests, "relevant_tests_exist")["score"] == 0
    assert scorecard["result"]["test_summary"]["unrelated_reasons"] == {
        "linked_to_different_artifact": 1
    }


def test_session_only_test_association_does_not_establish_relevance(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    session = create_session(client, owner_token)
    submit_events(
        client,
        owner_token,
        session["id"],
        [
            session_bound_event(artifact["id"]),
            commit_event(paths=("src/app.py",)),
            run_event(),
        ],
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    tests = dimension(scorecard, "test_verification")

    # No artifact-linked file activity or artifact-linked commit exists, so the
    # test is associated with the session only and receives no credit.
    assert criterion(tests, "relevant_tests_exist")["score"] == 0
    assert scorecard["result"]["test_summary"]["relevant_runs"] == 0
    assert scorecard["result"]["test_summary"]["unrelated_reasons"] == {
        "session_only_commit_not_part_of_contribution": 1
    }
    assert "missing_tests" in warning_codes(scorecard)


def test_missing_commit_relationship_produces_insufficient_test_evidence(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    session = create_session(client, owner_token)
    submit_events(
        client,
        owner_token,
        session["id"],
        [
            file_event("evt-file-0001", "src/app.py", artifact["id"]),
            run_event(commit=OTHER_COMMIT),
        ],
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    tests = dimension(scorecard, "test_verification")

    assert criterion(tests, "relevant_tests_exist")["score"] == 0
    assert scorecard["result"]["test_summary"]["unrelated_reasons"] == {
        "commit_not_recorded_for_contribution": 1
    }
    assert "missing_tests" in warning_codes(scorecard)


def test_development_passport_contribution_credits_its_session_tests(client):
    owner_token = create_account(client)
    session = create_session(client, owner_token)
    submit_events(
        client,
        owner_token,
        session["id"],
        [
            file_event("evt-file-0001", "src/app.py"),
            commit_event(paths=("src/app.py",)),
            run_event(),
        ],
    )
    completed = client.post(
        f"/api/development-sessions/{session['id']}/complete",
        headers=auth(owner_token),
    )
    assert completed.status_code == 200
    passport = client.post(
        "/api/development-passports",
        headers=auth(owner_token),
        json={"title": "Feature work", "session_ids": [session["id"]]},
    )
    passport_id = passport.json()["data"]["id"]
    generated = client.post(
        f"/api/development-passports/{passport_id}/scorecard", headers=auth(owner_token)
    )
    scorecard = generated.json()["data"]
    tests = dimension(scorecard, "test_verification")

    assert criterion(tests, "relevant_tests_exist")["score"] == 8
    assert criterion(tests, "latest_relevant_run_passed")["score"] == 9
    assert scorecard["result"]["test_summary"]["contribution_basis"] == (
        "development_passport_recorded_sessions"
    )


def test_multiple_relevant_and_unrelated_test_runs_are_handled(client):
    owner_token = create_account(client)
    artifact = create_generated_artifact(client, owner_token, with_generation=False)
    session = create_session(client, owner_token)
    submit_events(
        client,
        owner_token,
        session["id"],
        [
            file_event("evt-file-0001", "src/app.py", artifact["id"]),
            commit_event(paths=("src/app.py",)),
            commit_event(
                event_id="evt-commit-0002",
                paths=("src/other.py",),
                commit=OTHER_COMMIT,
                occurred_at="2026-12-29T10:05:30Z",
            ),
            run_event(
                event_id="evt-test-fail-0001",
                success=False,
                exit_status=1,
                started_at="2026-12-29T10:06:00Z",
                completed_at="2026-12-29T10:07:00Z",
            ),
            run_event(
                event_id="evt-test-pass-0001",
                success=True,
                started_at="2026-12-29T10:08:00Z",
                completed_at="2026-12-29T10:09:00Z",
            ),
            run_event(
                event_id="evt-test-other-0001",
                commit=OTHER_COMMIT,
                success=True,
                started_at="2026-12-29T10:08:00Z",
                completed_at="2026-12-29T10:09:00Z",
            ),
        ],
    )
    scorecard = generate_scorecard(client, owner_token, artifact["id"])
    tests = dimension(scorecard, "test_verification")
    summary = scorecard["result"]["test_summary"]

    assert criterion(tests, "relevant_tests_exist")["score"] == 8
    assert criterion(tests, "latest_relevant_run_passed")["score"] == 9
    assert criterion(tests, "failures_resolved")["score"] == 4
    assert summary["relevant_runs"] == 2
    assert summary["unrelated_runs"] == 1
    assert summary["failed_relevant_runs"] == 1
    evidence_refs = {
        item["reference"]
        for item in criterion(tests, "relevant_tests_exist")["evidence"]
    }
    assert "evt-test-pass-0001" in evidence_refs
    assert "evt-test-other-0001" not in evidence_refs
