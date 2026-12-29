"""Development passport, agent-activity evidence and session lifecycle tests.

Covers: session pause/resume/reopen, agent-activity event ingestion with
classification and dedup, cross-user authorization, development passport
creation/submission and its binding into the existing reviewer workflow.
"""

import hashlib
import json

from app.models import User

PASSWORD = "correct-horse-battery"


def register(client, email, username):
    response = client.post(
        "/api/auth/register",
        json={"email": email, "username": username, "password": PASSWORD},
    )
    assert response.status_code == 201, response.text
    return response.json()["data"]


def auth(client, email):
    response = client.post(
        "/api/auth/login", json={"email": email, "password": PASSWORD}
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['data']['access_token']}"}


def set_role(application, email, role):
    db = application.state.test_session()
    user = db.query(User).filter(User.email == email).one()
    user.role = role
    db.commit()
    db.close()


def create_session(client, headers, repo="repo-a", branch="main"):
    response = client.post(
        "/api/development-sessions",
        headers=headers,
        json={"repository_identifier": repo, "git_branch": branch},
    )
    assert response.status_code == 201, response.text
    return response.json()["data"]


def submit_events(client, headers, session_id, events):
    return client.post(
        f"/api/development-sessions/{session_id}/evidence",
        headers=headers,
        json={"events": events},
    )


def file_event(session_id, event_id="evt-file-0001", path="src/app.py"):
    return {
        "event_id": event_id,
        "session_id": session_id,
        "event_type": "file_modified",
        "relative_path": path,
        "content_sha256": "a" * 64,
        "git_branch": "main",
        "occurred_at": "2026-12-29T10:00:00Z",
    }


def agent_event(
    session_id,
    event_id="evt-agent-0001",
    classification="USER_CONFIRMED_AGENT_ACTIVITY",
    path="src/app.py",
):
    return {
        "event_id": event_id,
        "session_id": session_id,
        "event_type": "agent_activity",
        "relative_path": path,
        "git_branch": "main",
        "occurred_at": "2026-12-29T10:05:00Z",
        "evidence_source": "agent-adapter.github-copilot",
        "details": {
            "agent_name": "github-copilot",
            "event_kind": "file-edit-confirmed",
            "affected_paths": [path, "src/util.py"],
            "classification": classification,
            "started_at": "2026-12-29T10:04:00Z",
            "completed_at": "2026-12-29T10:05:00Z",
        },
    }


def test_session_pause_resume_reopen_lifecycle(client):
    register(client, "owner@example.com", "owner")
    headers = auth(client, "owner@example.com")
    session = create_session(client, headers)

    paused = client.post(
        f"/api/development-sessions/{session['id']}/pause", headers=headers
    )
    assert paused.status_code == 200, paused.text
    assert paused.json()["data"]["status"] == "paused"

    # Evidence can still be synced to a paused session (offline catch-up).
    synced = submit_events(client, headers, session["id"], [file_event(session["id"])])
    assert synced.status_code == 201, synced.text

    resumed = client.post(
        f"/api/development-sessions/{session['id']}/resume", headers=headers
    )
    assert resumed.status_code == 200, resumed.text
    assert resumed.json()["data"]["status"] == "active"

    # A second session in another repository pauses and resumes independently.
    second = create_session(client, headers, repo="repo-b")
    paused_second = client.post(
        f"/api/development-sessions/{second['id']}/pause", headers=headers
    )
    assert paused_second.status_code == 200, paused_second.text
    resumed_second = client.post(
        f"/api/development-sessions/{second['id']}/resume", headers=headers
    )
    assert resumed_second.status_code == 200, resumed_second.text
    # Resuming an already-active session is a lifecycle conflict.
    conflicting = client.post(
        f"/api/development-sessions/{second['id']}/resume", headers=headers
    )
    assert conflicting.status_code == 409

    reopen_active = client.post(
        f"/api/development-sessions/{session['id']}/reopen", headers=headers
    )
    assert reopen_active.status_code == 409

    completed = client.post(
        f"/api/development-sessions/{session['id']}/complete", headers=headers
    )
    assert completed.status_code == 200, completed.text
    reopened = client.post(
        f"/api/development-sessions/{session['id']}/reopen", headers=headers
    )
    assert reopened.status_code == 200, reopened.text
    assert reopened.json()["data"]["status"] == "active"
    assert reopened.json()["data"]["ended_at"] is None


def test_agent_activity_ingestion_classification_and_dedup(client):
    register(client, "owner@example.com", "owner")
    headers = auth(client, "owner@example.com")
    session = create_session(client, headers)

    first = submit_events(
        client,
        headers,
        session["id"],
        [file_event(session["id"]), agent_event(session["id"])],
    )
    assert first.status_code == 201, first.text
    assert first.json()["data"]["accepted"] == 2

    replay = submit_events(
        client,
        headers,
        session["id"],
        [file_event(session["id"]), agent_event(session["id"])],
    )
    assert replay.status_code == 201
    assert replay.json()["data"]["accepted"] == 0
    assert replay.json()["data"]["duplicates"] == 2

    activity = client.get(
        f"/api/development-sessions/{session['id']}/activity", headers=headers
    )
    assert activity.status_code == 200, activity.text
    agent_rows = [
        event
        for event in activity.json()["data"]["events"]
        if event["event_type"] == "agent_activity"
    ]
    assert len(agent_rows) == 1
    details = agent_rows[0]["details"]
    assert details["classification"] == "USER_CONFIRMED_AGENT_ACTIVITY"
    assert details["agent_name"] == "github-copilot"
    # Affected paths are normalized and sorted server-side.
    assert details["affected_paths"] == ["src/app.py", "src/util.py"]
    assert activity.json()["data"]["event_counts"]["agent_activity"] == 1

    # Invalid classification is rejected by the schema contract.
    bad = agent_event(
        session["id"], event_id="evt-agent-bad", classification="NOT_A_CLASS"
    )
    rejected = submit_events(client, headers, session["id"], [bad])
    assert rejected.status_code == 422

    # Unknown fields (prompt content) are rejected: metadata-only evidence.
    smuggled = agent_event(session["id"], event_id="evt-agent-smug")
    smuggled["details"]["prompt_text"] = "never store this"
    smuggled_response = submit_events(client, headers, session["id"], [smuggled])
    assert smuggled_response.status_code == 422

    # Session pause lifecycle events are accepted without details.
    pause_event = {
        "event_id": "evt-pause-0001",
        "event_id_dupe_guard": None,
        "session_id": session["id"],
        "event_type": "session_paused",
        "relative_path": "session",
        "git_branch": "main",
        "occurred_at": "2026-12-29T10:06:00Z",
    }
    pause_event.pop("event_id_dupe_guard")
    pause_response = submit_events(client, headers, session["id"], [pause_event])
    assert pause_response.status_code == 201, pause_response.text


def test_cross_user_session_and_passport_access_denied(client):
    register(client, "owner@example.com", "owner")
    register(client, "other@example.com", "other")
    owner_headers = auth(client, "owner@example.com")
    other_headers = auth(client, "other@example.com")
    session = create_session(client, owner_headers)

    assert (
        submit_events(
            client, other_headers, session["id"], [file_event(session["id"])]
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/api/development-sessions/{session['id']}/pause", headers=other_headers
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/api/development-sessions/{session['id']}/activity", headers=other_headers
        ).status_code
        == 404
    )

    created = client.post(
        "/api/development-passports",
        headers=owner_headers,
        json={"title": "Owner work", "session_ids": [session["id"]]},
    )
    assert created.status_code == 201, created.text
    passport = created.json()["data"]
    assert (
        client.get(
            f"/api/development-passports/{passport['id']}", headers=other_headers
        ).status_code
        == 404
    )


def test_development_passport_lifecycle_and_review_binding(client):
    register(client, "owner@example.com", "owner")
    register(client, "reviewer@example.com", "reviewer")
    register(client, "admin@example.com", "admin")
    app = client.app
    set_role(app, "reviewer@example.com", "reviewer")
    set_role(app, "admin@example.com", "admin")
    owner_headers = auth(client, "owner@example.com")
    reviewer_headers = auth(client, "reviewer@example.com")
    admin_headers = auth(client, "admin@example.com")

    session_one = create_session(
        client, owner_headers, repo="repo-a", branch="feat/one"
    )
    submit_events(
        client, owner_headers, session_one["id"], [file_event(session_one["id"])]
    )
    # Only one active session per repository: pause before opening the next.
    paused_one = client.post(
        f"/api/development-sessions/{session_one['id']}/pause", headers=owner_headers
    )
    assert paused_one.status_code == 200, paused_one.text
    session_two = create_session(
        client, owner_headers, repo="repo-a", branch="feat/two"
    )
    submit_events(
        client,
        owner_headers,
        session_two["id"],
        [agent_event(session_two["id"], event_id="evt-agent-two")],
    )
    paused_two = client.post(
        f"/api/development-sessions/{session_two['id']}/pause", headers=owner_headers
    )
    assert paused_two.status_code == 200, paused_two.text

    created = client.post(
        "/api/development-passports",
        headers=owner_headers,
        json={
            "title": "Multi-session development work",
            "session_ids": [session_one["id"], session_two["id"]],
        },
    )
    assert created.status_code == 201, created.text
    passport = created.json()["data"]
    assert len(passport["session_ids"]) == 2
    assert passport["commit_count"] == 0
    assert passport["agent_event_count"] == 1
    assert len(passport["evidence_digest"]) == 64
    assert passport["attribution_classification"] == "inconclusive"
    assert passport["artifact_id"] is None

    duplicate = client.post(
        "/api/development-passports",
        headers=owner_headers,
        json={"title": "Again", "session_ids": [session_one["id"]]},
    )
    assert duplicate.status_code == 409

    empty = client.post(
        "/api/development-passports",
        headers=owner_headers,
        json={"title": "Empty", "session_ids": []},
    )
    assert empty.status_code == 422

    # Session evidence change after creation blocks silent evidence replacement.
    session_three = create_session(
        client, owner_headers, repo="repo-c", branch="feat/three"
    )
    third = client.post(
        "/api/development-passports",
        headers=owner_headers,
        json={"title": "Third", "session_ids": [session_three["id"]]},
    )
    assert third.status_code == 201
    mutated = submit_events(
        client,
        owner_headers,
        session_three["id"],
        [file_event(session_three["id"], event_id="evt-file-late")],
    )
    assert mutated.status_code == 201
    tampered_submit = client.post(
        f"/api/development-passports/{third.json()['data']['id']}/submit",
        headers=owner_headers,
    )
    assert tampered_submit.status_code == 409

    submitted = client.post(
        f"/api/development-passports/{passport['id']}/submit", headers=owner_headers
    )
    assert submitted.status_code == 200, submitted.text
    submitted_passport = submitted.json()["data"]
    artifact_id = submitted_passport["artifact_id"]
    assert artifact_id is not None
    assert submitted_passport["submitted_at"] is not None

    resubmit = client.post(
        f"/api/development-passports/{passport['id']}/submit", headers=owner_headers
    )
    assert resubmit.status_code == 409

    # The review artifact carries exactly the canonical evidence summary; its
    # content hash equals the passport's server-computed evidence digest.
    artifact = client.get(f"/api/artifacts/{artifact_id}", headers=owner_headers)
    assert artifact.status_code == 200, artifact.text
    artifact_data = artifact.json()["data"]
    assert (
        hashlib.sha256(artifact_data["source_code"].encode("utf-8")).hexdigest()
        == submitted_passport["evidence_digest"]
    )
    summary = json.loads(artifact_data["source_code"])
    assert summary["attribution_classification"] == "inconclusive"
    assert len(summary["sessions"]) == 2

    # Reviewers inspect the submitted passport through existing review
    # authorization; admins can read but never decide.
    reviewer_view = client.get(
        f"/api/development-passports/{passport['id']}", headers=reviewer_headers
    )
    assert reviewer_view.status_code == 200, reviewer_view.text
    assert (
        client.get(
            f"/api/development-passports/{passport['id']}", headers=admin_headers
        ).status_code
        == 200
    )

    approved = client.post(
        f"/api/artifacts/{artifact_id}/approve",
        headers=reviewer_headers,
        json={"reason": "development evidence coherent"},
    )
    assert approved.status_code == 200, approved.text

    admin_decision = client.post(
        f"/api/artifacts/{artifact_id}/approve", headers=admin_headers
    )
    assert admin_decision.status_code == 403
