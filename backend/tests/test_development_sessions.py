import hashlib
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.models import DevelopmentSession, EvidenceEvent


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


def create_session(client, token, **overrides):
    payload = {
        "repository_identifier": "acme/passport",
        "repository_name": "passport",
        "git_branch": "feature/ide",
        "start_commit_sha": "a" * 40,
    }
    payload.update(overrides)
    response = client.post(
        "/api/development-sessions", headers=auth(token), json=payload
    )
    assert response.status_code == 201, response.text
    return response.json()["data"]


def make_event(session_id, event_id=None, **overrides):
    event = {
        "event_id": event_id or str(uuid.uuid4()),
        "session_id": session_id,
        "repository_identifier": "acme/passport",
        "event_type": "file_modified",
        "relative_path": "src/main.ts",
        "content_sha256": hashlib.sha256(b"content").hexdigest(),
        "git_branch": "feature/ide",
        "commit_sha": "b" * 40,
        "occurred_at": datetime.now(timezone.utc).isoformat(),
        "evidence_source": "vscode-extension",
    }
    event.update(overrides)
    return event


def test_development_session_endpoints_require_authentication(client):
    session_id = uuid.uuid4()
    assert client.post("/api/development-sessions", json={}).status_code == 401
    assert client.get("/api/development-sessions").status_code == 401
    assert client.get(f"/api/development-sessions/{session_id}").status_code == 401
    assert (
        client.post(f"/api/development-sessions/{session_id}/complete").status_code
        == 401
    )
    assert (
        client.post(
            f"/api/development-sessions/{session_id}/evidence", json={"events": []}
        ).status_code
        == 401
    )
    assert (
        client.get(f"/api/development-sessions/{session_id}/activity").status_code
        == 401
    )


def test_create_list_and_get_development_session(client):
    token = make_user(client)
    started_at = datetime(2026, 12, 24, 10, 0, tzinfo=timezone.utc)
    created = create_session(client, token, started_at=started_at.isoformat())
    assert created["repository_identifier"] == "acme/passport"
    assert created["status"] == "active"
    assert created["event_count"] == 0
    assert created["ended_at"] is None
    assert datetime.fromisoformat(created["started_at"]) == started_at

    listed = client.get("/api/development-sessions", headers=auth(token))
    assert listed.status_code == 200
    data = listed.json()["data"]
    assert data["total"] == 1
    assert data["items"][0]["id"] == created["id"]

    detail = client.get(
        f"/api/development-sessions/{created['id']}", headers=auth(token)
    )
    assert detail.status_code == 200
    assert detail.json()["data"]["id"] == created["id"]


def test_only_one_active_session_per_repository(client):
    token = make_user(client)
    first = create_session(client, token)
    response = client.post(
        "/api/development-sessions",
        headers=auth(token),
        json={"repository_identifier": "acme/passport"},
    )
    assert response.status_code == 409

    # A different repository can have its own active session.
    other_repo = create_session(client, token, repository_identifier="acme/other")
    assert other_repo["id"] != first["id"]

    complete = client.post(
        f"/api/development-sessions/{first['id']}/complete", headers=auth(token)
    )
    assert complete.status_code == 200
    # Once completed, a new session for the same repository can start.
    second = create_session(client, token)
    assert second["id"] != first["id"]


def test_sessions_are_owner_scoped(client):
    owner_token = make_user(client)
    other_token = make_user(client, "other@example.com", "other")
    created = create_session(client, owner_token, repository_identifier="acme/private")

    assert (
        client.get("/api/development-sessions", headers=auth(other_token)).json()[
            "data"
        ]["total"]
        == 0
    )
    assert (
        client.get(
            f"/api/development-sessions/{created['id']}", headers=auth(other_token)
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/api/development-sessions/{created['id']}/complete",
            headers=auth(other_token),
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/api/development-sessions/{created['id']}/evidence",
            headers=auth(other_token),
            json={"events": [make_event(created["id"])]},
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/api/development-sessions/{created['id']}/activity",
            headers=auth(other_token),
        ).status_code
        == 404
    )


def test_submit_evidence_is_deduplicated(client):
    token = make_user(client)
    created = create_session(client, token)
    session_id = created["id"]
    event_id = str(uuid.uuid4())
    batch = {
        "events": [
            make_event(session_id, event_id),
            make_event(session_id, event_id),
            make_event(
                session_id,
                event_type="file_created",
                relative_path="src/new.ts",
            ),
        ]
    }
    first = client.post(
        f"/api/development-sessions/{session_id}/evidence",
        headers=auth(token),
        json=batch,
    )
    assert first.status_code == 201, first.text
    assert first.json()["data"] == {
        "accepted": 2,
        "duplicates": 1,
        "total_events": 2,
    }

    retry = client.post(
        f"/api/development-sessions/{session_id}/evidence",
        headers=auth(token),
        json={"events": [make_event(session_id, event_id)]},
    )
    assert retry.status_code == 201
    assert retry.json()["data"] == {
        "accepted": 0,
        "duplicates": 1,
        "total_events": 2,
    }

    activity = client.get(
        f"/api/development-sessions/{session_id}/activity", headers=auth(token)
    )
    assert activity.status_code == 200
    data = activity.json()["data"]
    assert data["total_events"] == 2
    assert data["event_counts"] == {"file_created": 1, "file_modified": 1}
    assert len(data["events"]) == 2
    assert data["session"]["event_count"] == 2
    assert data["events"][0]["event_id"] != data["events"][1]["event_id"]


def test_same_event_id_can_exist_in_different_sessions(client):
    token = make_user(client)
    first = create_session(client, token, repository_identifier="acme/one")
    second = create_session(client, token, repository_identifier="acme/two")
    event_id = str(uuid.uuid4())
    for session in (first, second):
        response = client.post(
            f"/api/development-sessions/{session['id']}/evidence",
            headers=auth(token),
            json={
                "events": [
                    make_event(
                        session["id"],
                        event_id,
                        repository_identifier=session["repository_identifier"],
                    )
                ]
            },
        )
        assert response.status_code == 201
        assert response.json()["data"]["accepted"] == 1


def test_evidence_validation_rejects_source_content_and_bad_metadata(client):
    token = make_user(client)
    created = create_session(client, token)
    session_id = created["id"]
    path = f"/api/development-sessions/{session_id}/evidence"

    with_source = make_event(session_id)
    with_source["source_code"] = "print('secret')"
    assert (
        client.post(
            path, headers=auth(token), json={"events": [with_source]}
        ).status_code
        == 422
    )

    absolute = make_event(session_id, relative_path="/etc/passwd")
    assert (
        client.post(path, headers=auth(token), json={"events": [absolute]}).status_code
        == 422
    )

    traversal = make_event(session_id, relative_path="../outside.txt")
    assert (
        client.post(path, headers=auth(token), json={"events": [traversal]}).status_code
        == 422
    )

    bad_hash = make_event(session_id, content_sha256="not-a-sha")
    assert (
        client.post(path, headers=auth(token), json={"events": [bad_hash]}).status_code
        == 422
    )

    bad_sha = make_event(session_id, commit_sha="z" * 40)
    assert (
        client.post(path, headers=auth(token), json={"events": [bad_sha]}).status_code
        == 422
    )

    rename_without_previous = make_event(
        session_id, event_type="file_renamed", relative_path="src/b.ts"
    )
    assert (
        client.post(
            path, headers=auth(token), json={"events": [rename_without_previous]}
        ).status_code
        == 422
    )

    naive_time = make_event(session_id, occurred_at="2026-12-24T10:00:00")
    assert (
        client.post(
            path, headers=auth(token), json={"events": [naive_time]}
        ).status_code
        == 422
    )

    mismatched_session = make_event(str(uuid.uuid4()))
    assert (
        client.post(
            path, headers=auth(token), json={"events": [mismatched_session]}
        ).status_code
        == 422
    )

    mismatched_repo = make_event(session_id, repository_identifier="acme/other")
    assert (
        client.post(
            path, headers=auth(token), json={"events": [mismatched_repo]}
        ).status_code
        == 422
    )

    assert (
        client.post(path, headers=auth(token), json={"events": []}).status_code == 422
    )
    assert (
        client.get(
            f"/api/development-sessions/{session_id}/activity", headers=auth(token)
        ).json()["data"]["total_events"]
        == 0
    )


def test_rename_and_session_events_are_accepted(client):
    token = make_user(client)
    created = create_session(client, token)
    session_id = created["id"]
    events = [
        make_event(session_id, event_type="session_started", relative_path="."),
        make_event(
            session_id,
            event_type="file_renamed",
            relative_path="src/new-name.ts",
            previous_relative_path="src/old-name.ts",
        ),
        make_event(session_id, event_type="branch_changed", relative_path="."),
    ]
    response = client.post(
        f"/api/development-sessions/{session_id}/evidence",
        headers=auth(token),
        json={"events": events},
    )
    assert response.status_code == 201, response.text
    assert response.json()["data"]["accepted"] == 3

    file_event_on_root = make_event(
        session_id, event_type="file_modified", relative_path="."
    )
    assert (
        client.post(
            f"/api/development-sessions/{session_id}/evidence",
            headers=auth(token),
            json={"events": [file_event_on_root]},
        ).status_code
        == 422
    )


def test_complete_session_is_idempotent_and_validated(client):
    token = make_user(client)
    started_at = datetime(2026, 12, 24, 10, 0, tzinfo=timezone.utc)
    created = create_session(client, token, started_at=started_at.isoformat())
    session_id = created["id"]

    too_early = client.post(
        f"/api/development-sessions/{session_id}/complete",
        headers=auth(token),
        json={"ended_at": (started_at - timedelta(minutes=1)).isoformat()},
    )
    assert too_early.status_code == 422

    ended_at = started_at + timedelta(hours=1)
    completed = client.post(
        f"/api/development-sessions/{session_id}/complete",
        headers=auth(token),
        json={"end_commit_sha": "c" * 40, "ended_at": ended_at.isoformat()},
    )
    assert completed.status_code == 200
    data = completed.json()["data"]
    assert data["status"] == "completed"
    assert data["end_commit_sha"] == "c" * 40
    assert datetime.fromisoformat(data["ended_at"]) == ended_at

    # Retrying completion does not change the recorded completion.
    retry = client.post(
        f"/api/development-sessions/{session_id}/complete",
        headers=auth(token),
        json={"end_commit_sha": "d" * 40},
    )
    assert retry.status_code == 200
    assert retry.json()["data"]["end_commit_sha"] == "c" * 40
    assert datetime.fromisoformat(retry.json()["data"]["ended_at"]) == ended_at

    # Completed sessions reject new evidence; offline queues must sync first.
    event = make_event(session_id)
    late = client.post(
        f"/api/development-sessions/{session_id}/evidence",
        headers=auth(token),
        json={"events": [event]},
    )
    assert late.status_code == 409
    assert "completed" in late.json()["error"]["message"].lower()


def test_list_filters_by_status_and_paginates(client):
    token = make_user(client)
    first = create_session(client, token, repository_identifier="acme/one")
    create_session(client, token, repository_identifier="acme/two")
    complete = client.post(
        f"/api/development-sessions/{first['id']}/complete", headers=auth(token)
    )
    assert complete.status_code == 200

    active = client.get(
        "/api/development-sessions", headers=auth(token), params={"status": "active"}
    )
    assert active.status_code == 200
    assert active.json()["data"]["total"] == 1
    assert active.json()["data"]["items"][0]["repository_identifier"] == "acme/two"

    completed = client.get(
        "/api/development-sessions",
        headers=auth(token),
        params={"status": "completed"},
    )
    assert completed.json()["data"]["total"] == 1
    assert completed.json()["data"]["items"][0]["id"] == first["id"]

    page = client.get(
        "/api/development-sessions",
        headers=auth(token),
        params={"limit": 1, "offset": 1},
    )
    assert page.json()["data"]["total"] == 2
    assert len(page.json()["data"]["items"]) == 1


def test_activity_paginates_and_orders_events(client):
    token = make_user(client)
    created = create_session(client, token)
    session_id = created["id"]
    base = datetime(2026, 12, 24, 10, 0, tzinfo=timezone.utc)
    events = [
        make_event(
            session_id,
            relative_path=f"src/file-{index}.ts",
            occurred_at=(base + timedelta(minutes=index)).isoformat(),
        )
        for index in range(3)
    ]
    # Submit out of order to confirm server ordering by timestamp.
    response = client.post(
        f"/api/development-sessions/{session_id}/evidence",
        headers=auth(token),
        json={"events": list(reversed(events))},
    )
    assert response.status_code == 201

    activity = client.get(
        f"/api/development-sessions/{session_id}/activity",
        headers=auth(token),
        params={"limit": 2, "offset": 1},
    )
    data = activity.json()["data"]
    assert data["total_events"] == 3
    assert len(data["events"]) == 2
    assert [event["relative_path"] for event in data["events"]] == [
        "src/file-1.ts",
        "src/file-2.ts",
    ]
    assert data["event_counts"] == {"file_modified": 3}


def test_invalid_session_create_payloads_are_rejected(client):
    token = make_user(client)
    blank = client.post(
        "/api/development-sessions",
        headers=auth(token),
        json={"repository_identifier": "   "},
    )
    assert blank.status_code == 422

    bad_sha = client.post(
        "/api/development-sessions",
        headers=auth(token),
        json={"repository_identifier": "acme/repo", "start_commit_sha": "xyz"},
    )
    assert bad_sha.status_code == 422

    naive_start = client.post(
        "/api/development-sessions",
        headers=auth(token),
        json={
            "repository_identifier": "acme/repo",
            "started_at": "2026-12-24T10:00:00",
        },
    )
    assert naive_start.status_code == 422

    extra = client.post(
        "/api/development-sessions",
        headers=auth(token),
        json={"repository_identifier": "acme/repo", "owner_id": str(uuid.uuid4())},
    )
    assert extra.status_code == 422


def test_session_storage_never_contains_source_fields(client):
    token = make_user(client)
    created = create_session(client, token)
    session_id = created["id"]
    client.post(
        f"/api/development-sessions/{session_id}/evidence",
        headers=auth(token),
        json={"events": [make_event(session_id)]},
    )
    with client.app.state.test_session() as db:
        stored = db.scalar(
            select(EvidenceEvent).where(
                EvidenceEvent.session_id == uuid.UUID(session_id)
            )
        )
        session = db.get(DevelopmentSession, uuid.UUID(session_id))
        assert stored is not None and session is not None
        columns = set(EvidenceEvent.__table__.columns.keys())
        assert "source_code" not in columns
        assert "content" not in columns
        assert stored.content_sha256 is not None


def test_evidence_valid_before_completion_and_rejected_after(client):
    token = make_user(client)
    created = create_session(client, token)
    session_id = created["id"]

    event = make_event(session_id, event_id="before-completion")
    accepted = client.post(
        f"/api/development-sessions/{session_id}/evidence",
        headers=auth(token),
        json={"events": [event]},
    )
    assert accepted.status_code == 201
    assert accepted.json()["data"]["accepted"] == 1

    completed = client.post(
        f"/api/development-sessions/{session_id}/complete", headers=auth(token)
    )
    assert completed.status_code == 200

    rejected = client.post(
        f"/api/development-sessions/{session_id}/evidence",
        headers=auth(token),
        json={"events": [make_event(session_id), make_event(session_id)]},
    )
    assert rejected.status_code == 409
    assert "completed" in rejected.json()["error"]["message"].lower()

    activity = client.get(
        f"/api/development-sessions/{session_id}/activity", headers=auth(token)
    )
    assert activity.status_code == 200
    assert activity.json()["data"]["total_events"] == 1


def test_active_session_partial_unique_constraint_at_database_level(client):
    from sqlalchemy.exc import IntegrityError

    from app.models import DevelopmentSession

    token = make_user(client)
    created = create_session(client, token)
    session_factory = client.app.state.test_session
    db = session_factory()
    try:
        existing = db.get(DevelopmentSession, uuid.UUID(created["id"]))
        assert existing is not None
        duplicate = DevelopmentSession(
            owner_id=existing.owner_id,
            repository_identifier=existing.repository_identifier,
            status="active",
            started_at=datetime.now(timezone.utc),
        )
        db.add(duplicate)
        try:
            db.commit()
            raise AssertionError("duplicate active session insert should fail")
        except IntegrityError:
            db.rollback()

        existing.status = "completed"
        existing.ended_at = datetime.now(timezone.utc)
        db.commit()
        replacement = DevelopmentSession(
            owner_id=existing.owner_id,
            repository_identifier=existing.repository_identifier,
            status="active",
            started_at=datetime.now(timezone.utc),
        )
        db.add(replacement)
        db.commit()
        assert replacement.id is not None
    finally:
        db.close()


def test_concurrent_active_session_creation_allows_only_one(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import NullPool

    from app.db import Base, get_db
    from app.main import create_app

    engine = create_engine(
        f"sqlite:///{tmp_path / 'concurrency.db'}",
        connect_args={"check_same_thread": False, "timeout": 30},
        poolclass=NullPool,
    )
    SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    Base.metadata.create_all(engine)

    def override_get_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    application = create_app()
    application.dependency_overrides[get_db] = override_get_db
    with TestClient(application) as setup_client:
        token = make_user(setup_client)

    def create_in_thread() -> int:
        with TestClient(application) as thread_client:
            response = thread_client.post(
                "/api/development-sessions",
                headers=auth(token),
                json={
                    "repository_identifier": "acme/concurrent",
                    "repository_name": "concurrent",
                    "git_branch": "main",
                    "start_commit_sha": "a" * 40,
                },
            )
            return response.status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = list(pool.map(lambda _: create_in_thread(), range(2)))
    assert sorted(statuses) == [201, 409]

    with TestClient(application) as check_client:
        listed = check_client.get(
            "/api/development-sessions",
            headers=auth(token),
            params={"status": "active"},
        )
        assert listed.status_code == 200
        assert listed.json()["data"]["total"] == 1
    engine.dispose()
