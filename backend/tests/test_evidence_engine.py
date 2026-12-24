import hashlib
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.models import EvidenceEvent


def register(client, email="dev@example.com", username="dev"):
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


def login(client, email="dev@example.com"):
    response = client.post(
        "/api/auth/login",
        json={"email": email, "password": "correct-horse-battery-staple"},
    )
    assert response.status_code == 200
    return response.json()["data"]["access_token"]


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def make_user(client, email="dev@example.com", username="dev"):
    register(client, email, username)
    return login(client, email)


def past(hours=1):
    return datetime.now(timezone.utc) - timedelta(hours=hours)


def create_session(client, token, **overrides):
    payload = {
        "repository_identifier": "acme/passport",
        "repository_name": "passport",
        "git_branch": "feature/office",
        "start_commit_sha": "a" * 40,
        "started_at": past().isoformat(),
    }
    payload.update(overrides)
    response = client.post(
        "/api/development-sessions", headers=auth(token), json=payload
    )
    assert response.status_code == 201, response.text
    return response.json()["data"]


def base_event(session_id, event_id=None, **overrides):
    event = {
        "event_id": event_id or str(uuid.uuid4()),
        "session_id": session_id,
        "repository_identifier": "acme/passport",
        "event_type": "file_modified",
        "relative_path": "src/main.ts",
        "content_sha256": hashlib.sha256(b"content").hexdigest(),
        "git_branch": "feature/office",
        "commit_sha": "a" * 40,
        "occurred_at": datetime.now(timezone.utc).isoformat(),
        "evidence_source": "vscode-extension",
    }
    event.update(overrides)
    return event


def commit_event(session_id, sha="b" * 40, event_id=None, **overrides):
    event = base_event(
        session_id,
        event_id,
        event_type="commit_created",
        relative_path=".",
        commit_sha=sha,
        parent_sha="a" * 40,
        content_sha256=None,
        details={
            "changed_paths": [
                {"path": "src/main.ts", "change_type": "modified"},
                {"path": "src/new.ts", "change_type": "created"},
                {
                    "path": "src/renamed.ts",
                    "change_type": "renamed",
                    "previous_path": "src/old.ts",
                },
            ],
            "stats": {"files_changed": 3, "insertions": 10, "deletions": 2},
            "is_merge": False,
        },
    )
    event.update(overrides)
    return event


def operation_event(
    session_id,
    event_type="test_run",
    operation_type="test",
    event_id=None,
    **overrides,
):
    started = past(hours=0.5)
    completed = started + timedelta(minutes=1)
    event = base_event(
        session_id,
        event_id,
        event_type=event_type,
        relative_path=".",
        content_sha256=None,
        details={
            "operation_type": operation_type,
            "command_label": "npm test",
            "task_id": "test:unit",
            "started_at": started.isoformat(),
            "completed_at": completed.isoformat(),
            "exit_status": 0,
            "success": True,
            "source": "vscode-task",
        },
    )
    event.update(overrides)
    return event


def submit(client, token, session_id, events):
    response = client.post(
        f"/api/development-sessions/{session_id}/evidence",
        headers=auth(token),
        json={"events": events},
    )
    return response


def get_json(client, token, path):
    response = client.get(path, headers=auth(token))
    assert response.status_code == 200, response.text
    return response.json()["data"]


def test_evidence_and_timeline_endpoints_require_authentication(client):
    session_id = uuid.uuid4()
    for method, path in (
        ("get", f"/api/development-sessions/{session_id}/evidence"),
        ("get", f"/api/development-sessions/{session_id}/timeline"),
        ("get", f"/api/development-sessions/{session_id}/integrity"),
    ):
        response = getattr(client, method)(path)
        assert response.status_code == 401


def test_evidence_and_timeline_are_owner_scoped(client):
    owner = make_user(client)
    other = make_user(client, "other@example.com", "other")
    session = create_session(client, owner)
    assert (
        submit(client, owner, session["id"], [base_event(session["id"])]).status_code
        == 201
    )
    for path in (
        f"/api/development-sessions/{session['id']}/evidence",
        f"/api/development-sessions/{session['id']}/timeline",
        f"/api/development-sessions/{session['id']}/integrity",
    ):
        assert client.get(path, headers=auth(other)).status_code == 404


def test_commit_evidence_records_metadata_and_is_deduplicated(client):
    token = make_user(client)
    session = create_session(client, token)
    session_id = session["id"]
    first = submit(client, token, session_id, [commit_event(session_id)])
    assert first.status_code == 201, first.text
    assert first.json()["data"]["accepted"] == 1

    duplicate = submit(
        client,
        token,
        session_id,
        [commit_event(session_id, event_id=str(uuid.uuid4()))],
    )
    assert duplicate.status_code == 201
    assert duplicate.json()["data"] == {
        "accepted": 0,
        "duplicates": 1,
        "total_events": 1,
    }

    timeline = get_json(
        client, token, f"/api/development-sessions/{session_id}/timeline"
    )
    assert len(timeline["commits"]) == 1
    commit = timeline["commits"][0]
    assert commit["commit_sha"] == "b" * 40
    assert commit["parent_sha"] == "a" * 40
    assert commit["stats"] == {
        "files_changed": 3,
        "insertions": 10,
        "deletions": 2,
    }
    assert commit["changed_paths"][2]["change_type"] == "renamed"
    assert commit["changed_paths"][2]["previous_path"] == "src/old.ts"
    assert commit["validation"]["status"] == "valid"
    assert timeline["integrity"]["status"] == "valid"
    assert timeline["validation"]["status"] == "valid"


def test_commit_evidence_deduplicates_within_one_batch(client):
    token = make_user(client)
    session = create_session(client, token)
    session_id = session["id"]
    response = submit(
        client,
        token,
        session_id,
        [
            commit_event(session_id, event_id=str(uuid.uuid4())),
            commit_event(session_id, event_id=str(uuid.uuid4())),
        ],
    )
    assert response.status_code == 201
    assert response.json()["data"]["accepted"] == 1
    assert response.json()["data"]["duplicates"] == 1


def test_commit_evidence_validation_rejects_diffs_source_and_bad_details(client):
    token = make_user(client)
    session = create_session(client, token)
    session_id = session["id"]

    bad_details = commit_event(session_id)
    bad_details["details"]["diff"] = "@@ -1 +1 @@"
    assert submit(client, token, session_id, [bad_details]).status_code == 422

    traversal = commit_event(session_id)
    traversal["details"]["changed_paths"] = [
        {"path": "../secret.txt", "change_type": "modified"}
    ]
    assert submit(client, token, session_id, [traversal]).status_code == 422

    no_details = commit_event(session_id)
    no_details.pop("details")
    assert submit(client, token, session_id, [no_details]).status_code == 422

    no_sha = commit_event(session_id)
    no_sha.pop("commit_sha")
    assert submit(client, token, session_id, [no_sha]).status_code == 422

    bad_sha = commit_event(session_id, sha="nothex")
    assert submit(client, token, session_id, [bad_sha]).status_code == 422

    source_field = base_event(session_id, source_code="print('secret')")
    assert submit(client, token, session_id, [source_field]).status_code == 422


def test_branch_and_repository_change_events_are_recorded(client):
    token = make_user(client)
    session = create_session(client, token)
    session_id = session["id"]
    branch_event = base_event(
        session_id,
        event_type="branch_changed",
        relative_path=".",
        content_sha256=None,
        git_branch="detached",
    )
    repo_event = base_event(
        session_id,
        event_type="repository_changed",
        relative_path=".",
        content_sha256=None,
        repository_identifier="acme/other",
        details={
            "previous_repository_identifier": "acme/passport",
            "current_repository_identifier": "acme/other",
        },
    )
    response = submit(client, token, session_id, [branch_event, repo_event])
    assert response.status_code == 201, response.text
    assert response.json()["data"]["accepted"] == 2
    timeline = get_json(
        client, token, f"/api/development-sessions/{session_id}/timeline"
    )
    kinds = [entry["kind"] for entry in timeline["entries"]]
    assert "branch" in kinds and "repository" in kinds
    assert all(
        entry["validation"]["status"] == "valid" for entry in timeline["entries"]
    )
    branch_entry = next(
        entry
        for entry in timeline["entries"]
        if entry["event_type"] == "branch_changed"
    )
    assert "detached" in branch_entry["summary"]


def test_test_and_build_evidence_requires_real_exit_status(client):
    token = make_user(client)
    session = create_session(client, token)
    session_id = session["id"]
    accepted = submit(
        client,
        token,
        session_id,
        [
            operation_event(session_id),
            operation_event(
                session_id,
                event_type="build_run",
                operation_type="build",
                details={
                    **operation_event(session_id)["details"],
                    "operation_type": "build",
                    "command_label": "npm run build",
                    "exit_status": 2,
                    "success": False,
                },
            ),
        ],
    )
    assert accepted.status_code == 201, accepted.text
    assert accepted.json()["data"]["accepted"] == 2

    timeline = get_json(
        client, token, f"/api/development-sessions/{session_id}/timeline"
    )
    assert len(timeline["operations"]) == 2
    test_op = next(
        op for op in timeline["operations"] if op["operation_type"] == "test"
    )
    build_op = next(
        op for op in timeline["operations"] if op["operation_type"] == "build"
    )
    assert test_op["success"] is True and test_op["exit_status"] == 0
    assert build_op["success"] is False and build_op["exit_status"] == 2
    summaries = {entry["event_type"]: entry["summary"] for entry in timeline["entries"]}
    assert "passed (exit 0)" in summaries["test_run"]
    assert "exited with status 2" in summaries["build_run"]


def test_test_evidence_rejects_claimed_success_without_zero_exit(client):
    token = make_user(client)
    session = create_session(client, token)
    session_id = session["id"]

    claimed = operation_event(session_id)
    claimed["details"]["exit_status"] = 1
    claimed["details"]["success"] = True
    assert submit(client, token, session_id, [claimed]).status_code == 422

    unknown = operation_event(session_id)
    unknown["details"]["exit_status"] = None
    unknown["details"]["success"] = True
    assert submit(client, token, session_id, [unknown]).status_code == 422

    mixed_type = operation_event(session_id, operation_type="build")
    assert submit(client, token, session_id, [mixed_type]).status_code == 422

    with_output = operation_event(session_id)
    with_output["details"]["output"] = "terminal output should never be uploaded"
    assert submit(client, token, session_id, [with_output]).status_code == 422

    before_completion = operation_event(session_id)
    before_completion["details"]["completed_at"] = (
        datetime.now(timezone.utc) - timedelta(hours=2)
    ).isoformat()
    assert submit(client, token, session_id, [before_completion]).status_code == 422


def test_completed_session_rejects_new_evidence_including_commits(client):
    token = make_user(client)
    session = create_session(client, token)
    session_id = session["id"]
    complete = client.post(
        f"/api/development-sessions/{session_id}/complete", headers=auth(token)
    )
    assert complete.status_code == 200
    response = submit(client, token, session_id, [commit_event(session_id)])
    assert response.status_code == 409


def test_hash_chain_verification_detects_tampering(client):
    token = make_user(client)
    session = create_session(client, token)
    session_id = session["id"]
    response = submit(
        client,
        token,
        session_id,
        [
            base_event(session_id, relative_path="src/a.ts"),
            base_event(session_id, relative_path="src/b.ts"),
            base_event(session_id, relative_path="src/c.ts"),
        ],
    )
    assert response.status_code == 201
    evidence = get_json(
        client, token, f"/api/development-sessions/{session_id}/evidence"
    )
    assert [item["sequence"] for item in evidence["items"]] == [1, 2, 3]
    assert all(item["event_hash"] for item in evidence["items"])
    assert evidence["items"][1]["prev_hash"] == evidence["items"][0]["event_hash"]

    with client.app.state.test_session() as db:
        stored = db.scalars(
            select(EvidenceEvent).where(
                EvidenceEvent.event_id == evidence["items"][1]["event_id"]
            )
        ).one()
        stored.relative_path = "src/tampered.ts"
        db.commit()

    integrity = get_json(
        client, token, f"/api/development-sessions/{session_id}/integrity"
    )
    assert integrity["status"] == "tampered"
    assert integrity["tampered_events"] >= 1
    codes = {issue["code"] for issue in integrity["issues"]}
    assert "hash_mismatch" in codes

    timeline = get_json(
        client, token, f"/api/development-sessions/{session_id}/timeline"
    )
    tampered_entry = next(
        entry
        for entry in timeline["entries"]
        if entry["relative_path"] == "src/tampered.ts"
    )
    assert tampered_entry["validation"]["status"] == "invalid"
    assert "hash_mismatch" in {
        issue["code"] for issue in tampered_entry["validation"]["issues"]
    }
    assert timeline["total_entries"] == 3


def test_missing_evidence_is_detected_as_sequence_gap(client):
    token = make_user(client)
    session = create_session(client, token)
    session_id = session["id"]
    assert (
        submit(
            client,
            token,
            session_id,
            [
                base_event(session_id, relative_path="src/a.ts"),
                base_event(session_id, relative_path="src/b.ts"),
                base_event(session_id, relative_path="src/c.ts"),
            ],
        ).status_code
        == 201
    )
    with client.app.state.test_session() as db:
        middle = db.scalars(
            select(EvidenceEvent).where(
                EvidenceEvent.session_id == uuid.UUID(session_id),
                EvidenceEvent.sequence == 2,
            )
        ).one()
        db.delete(middle)
        db.commit()
    integrity = get_json(
        client, token, f"/api/development-sessions/{session_id}/integrity"
    )
    assert integrity["status"] == "broken"
    assert integrity["missing_sequences"] == [2]
    timeline = get_json(
        client, token, f"/api/development-sessions/{session_id}/timeline"
    )
    assert timeline["total_entries"] == 2
    assert any(
        "missing_evidence" in {issue["code"] for issue in entry["validation"]["issues"]}
        for entry in timeline["entries"]
    )


def test_legacy_evidence_is_preserved_as_unverifiable(client):
    token = make_user(client)
    session = create_session(client, token)
    session_id = session["id"]
    with client.app.state.test_session() as db:
        db.add(
            EvidenceEvent(
                event_id="legacy-event-0001",
                session_id=uuid.UUID(session_id),
                owner_id=uuid.UUID(
                    client.get("/api/auth/me", headers=auth(token)).json()["data"]["id"]
                ),
                event_type="file_modified",
                relative_path="src/legacy.ts",
                repository_identifier="acme/passport",
                git_branch="feature/office",
                commit_sha="a" * 40,
                occurred_at=datetime.now(timezone.utc),
                evidence_source="vscode-extension",
            )
        )
        db.commit()
    timeline = get_json(
        client, token, f"/api/development-sessions/{session_id}/timeline"
    )
    assert timeline["total_entries"] == 1
    assert timeline["entries"][0]["validation"]["status"] == "unverifiable"
    assert timeline["integrity"]["status"] == "partial"
    assert timeline["integrity"]["unverifiable_events"] == 1
    assert timeline["validation"]["unverifiable_events"] == 1


def test_correlation_flags_invalid_hashes_repo_mismatch_and_post_completion(client):
    token = make_user(client)
    session = create_session(client, token, started_at=past(hours=2).isoformat())
    session_id = session["id"]
    ended = past(hours=1)
    complete = client.post(
        f"/api/development-sessions/{session_id}/complete",
        headers=auth(token),
        json={"ended_at": ended.isoformat()},
    )
    assert complete.status_code == 200
    owner_id = client.get("/api/auth/me", headers=auth(token)).json()["data"]["id"]
    with client.app.state.test_session() as db:
        db.add(
            EvidenceEvent(
                event_id="suspect-event-0001",
                session_id=uuid.UUID(session_id),
                owner_id=uuid.UUID(owner_id),
                event_type="file_modified",
                relative_path="src/suspect.ts",
                content_sha256="ZZZ-not-a-sha",
                repository_identifier="other/repo",
                git_branch="feature/office",
                commit_sha="f" * 40,
                occurred_at=datetime.now(timezone.utc),
                evidence_source="vscode-extension",
            )
        )
        db.commit()
    timeline = get_json(
        client, token, f"/api/development-sessions/{session_id}/timeline"
    )
    entry = timeline["entries"][0]
    assert entry["event_id"] == "suspect-event-0001"
    assert entry["validation"]["status"] == "invalid"
    codes = {issue["code"] for issue in entry["validation"]["issues"]}
    assert {
        "invalid_hash",
        "inconsistent_repository_identifier",
        "missing_commit_reference",
        "evidence_after_completion",
        "unverifiable_evidence",
    } <= codes
    assert timeline["validation"]["status"] == "invalid"


def test_duplicate_events_and_missing_commit_reference_are_flagged(client):
    token = make_user(client)
    session = create_session(client, token)
    session_id = session["id"]
    occurred_at = datetime.now(timezone.utc).isoformat()
    unknown_sha = "c" * 40
    events = [
        base_event(
            session_id,
            relative_path="src/dup.ts",
            commit_sha=unknown_sha,
            occurred_at=occurred_at,
        ),
        base_event(
            session_id,
            relative_path="src/dup.ts",
            commit_sha=unknown_sha,
            occurred_at=occurred_at,
        ),
    ]
    assert submit(client, token, session_id, events).status_code == 201
    timeline = get_json(
        client, token, f"/api/development-sessions/{session_id}/timeline"
    )
    assert timeline["total_entries"] == 2
    first_codes = {
        issue["code"] for issue in timeline["entries"][0]["validation"]["issues"]
    }
    second_codes = {
        issue["code"] for issue in timeline["entries"][1]["validation"]["issues"]
    }
    assert "missing_commit_reference" in first_codes
    assert "duplicate_event" in second_codes


def test_evidence_retrieval_filters_and_pagination(client):
    token = make_user(client)
    session = create_session(client, token)
    session_id = session["id"]
    events = [
        base_event(session_id, relative_path="src/a.ts"),
        base_event(session_id, relative_path="src/b.ts"),
        commit_event(session_id),
        operation_event(session_id),
    ]
    assert submit(client, token, session_id, events).status_code == 201

    page = get_json(
        client,
        token,
        f"/api/development-sessions/{session_id}/evidence?limit=2&offset=1",
    )
    assert len(page["items"]) == 2
    assert page["total"] == 4
    assert page["limit"] == 2 and page["offset"] == 1
    assert page["event_counts"]["file_modified"] == 2

    commits_only = get_json(
        client,
        token,
        f"/api/development-sessions/{session_id}/evidence?event_type=commit_created",
    )
    assert commits_only["total"] == 1
    assert commits_only["items"][0]["event_type"] == "commit_created"

    by_commit = get_json(
        client,
        token,
        f"/api/development-sessions/{session_id}/evidence?commit_sha={'b' * 40}",
    )
    assert by_commit["total"] == 1

    timeline_page = get_json(
        client,
        token,
        f"/api/development-sessions/{session_id}/timeline?limit=2&offset=2",
    )
    assert len(timeline_page["entries"]) == 2
    assert timeline_page["total_entries"] == 4
    assert len(timeline_page["commits"]) == 1
    assert len(timeline_page["operations"]) == 1
    assert timeline_page["file_activity_summary"]["total_events"] == 2
    assert timeline_page["file_activity_summary"]["unique_paths"] == 2


def test_linked_artifacts_use_explicit_id_and_content_hash(client):
    token = make_user(client)
    session = create_session(client, token)
    session_id = session["id"]
    source = "print('hello')\n"
    content_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()
    artifact_response = client.post(
        "/api/artifacts",
        headers=auth(token),
        json={"source_code": source, "language": "python"},
    )
    assert artifact_response.status_code == 201, artifact_response.text
    created_artifact = artifact_response.json()["data"]
    artifact = client.get(
        f"/api/artifacts/{created_artifact['id']}", headers=auth(token)
    ).json()["data"]
    assert artifact["content_hash"] == content_hash

    linked_event = base_event(
        session_id,
        relative_path="src/hello.py",
        content_sha256=content_hash,
        artifact_id=artifact["id"],
    )
    assert submit(client, token, session_id, [linked_event]).status_code == 201
    timeline = get_json(
        client, token, f"/api/development-sessions/{session_id}/timeline"
    )
    linked = timeline["linked_artifacts"]
    assert len(linked) == 1
    assert linked[0]["id"] == artifact["id"]
    assert linked[0]["link_basis"] == "artifact_id"
    assert linked[0]["authorship_type"] == "inconclusive"
    assert "authorship" in linked[0]["note"].lower()


def test_evidence_rejects_artifact_not_owned_by_user(client):
    owner = make_user(client)
    other = make_user(client, "other@example.com", "other")
    artifact_response = client.post(
        "/api/artifacts",
        headers=auth(other),
        json={"source_code": "x = 1\n", "language": "python"},
    )
    artifact = artifact_response.json()["data"]
    session = create_session(client, owner)
    event = base_event(session["id"], artifact_id=artifact["id"])
    response = submit(client, owner, session["id"], [event])
    assert response.status_code == 422
