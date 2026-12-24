"""End-to-end contract tests for evidence emitted by the VS Code extension."""

import hashlib
import uuid
from datetime import datetime, timezone


def _register_and_login(client):
    credentials = {
        "email": "ide-integration@example.com",
        "username": "ide-integration",
        "password": "correct-horse-battery-staple",
    }
    registered = client.post("/api/auth/register", json=credentials)
    assert registered.status_code == 201, registered.text
    logged_in = client.post(
        "/api/auth/login",
        json={"email": credentials["email"], "password": credentials["password"]},
    )
    assert logged_in.status_code == 200, logged_in.text
    return {"Authorization": f"Bearer {logged_in.json()['data']['access_token']}"}


def _event(session_id, event_type, relative_path, **overrides):
    payload = {
        "event_id": str(uuid.uuid4()),
        "session_id": session_id,
        "repository_identifier": "acme/code-passport",
        "event_type": event_type,
        "relative_path": relative_path,
        "git_branch": "feature/phase-5",
        "occurred_at": datetime.now(timezone.utc).isoformat(),
        "evidence_source": "vscode-extension",
    }
    payload.update(overrides)
    return payload


def test_vscode_session_evidence_flows_through_integrity_and_verification(client):
    """Exercise the same create -> batch sync -> inspect -> complete flow as the extension."""
    headers = _register_and_login(client)
    created = client.post(
        "/api/development-sessions",
        headers=headers,
        json={
            "repository_identifier": "acme/code-passport",
            "repository_name": "code-passport",
            "git_branch": "feature/phase-5",
            "start_commit_sha": "a" * 40,
        },
    )
    assert created.status_code == 201, created.text
    session = created.json()["data"]
    session_id = session["id"]

    file_event = _event(
        session_id,
        "file_modified",
        "ide-extension/src/controller.ts",
        content_sha256=hashlib.sha256(b"metadata-only-fixture").hexdigest(),
        commit_sha="b" * 40,
    )
    commit_event = _event(
        session_id,
        "commit_created",
        ".",
        commit_sha="b" * 40,
        parent_sha="a" * 40,
        details={
            "changed_paths": [
                {
                    "path": "ide-extension/src/controller.ts",
                    "change_type": "modified",
                    "previous_path": None,
                }
            ],
            "changed_paths_truncated": False,
            "stats": {"files_changed": 1, "insertions": 12, "deletions": 3},
            "is_merge": False,
        },
    )
    started_event = _event(
        session_id,
        "session_started",
        ".",
        commit_sha="a" * 40,
    )

    evidence_path = f"/api/development-sessions/{session_id}/evidence"
    submitted = client.post(
        evidence_path,
        headers=headers,
        json={"events": [started_event, file_event, commit_event]},
    )
    assert submitted.status_code == 201, submitted.text
    assert submitted.json()["data"] == {
        "accepted": 3,
        "duplicates": 0,
        "total_events": 3,
    }

    # Retrying the same offline queue batch must not create duplicate records.
    retried = client.post(
        evidence_path,
        headers=headers,
        json={"events": [started_event, file_event, commit_event]},
    )
    assert retried.status_code == 201, retried.text
    assert retried.json()["data"] == {
        "accepted": 0,
        "duplicates": 3,
        "total_events": 3,
    }

    timeline = client.get(
        f"/api/development-sessions/{session_id}/timeline", headers=headers
    )
    assert timeline.status_code == 200, timeline.text
    timeline_data = timeline.json()["data"]
    assert timeline_data["total_entries"] == 3
    assert timeline_data["integrity"]["status"] == "valid"
    assert timeline_data["file_activity_summary"]["modified"] == 1
    assert len(timeline_data["commits"]) == 1
    assert timeline_data["commits"][0]["commit_sha"] == "b" * 40

    verification = client.get(
        f"/api/development-sessions/{session_id}/verification", headers=headers
    )
    assert verification.status_code == 200, verification.text
    report = verification.json()["data"]
    assert report["attribution"] == "INCONCLUSIVE"
    assert report["review_required"] is True
    assert report["signing_allowed"] is False

    completed = client.post(
        f"/api/development-sessions/{session_id}/complete",
        headers=headers,
        json={"end_commit_sha": "b" * 40},
    )
    assert completed.status_code == 200, completed.text
    assert completed.json()["data"]["status"] == "completed"

    # A late/offline event must not be accepted after the server closes the session.
    late_event = _event(session_id, "file_modified", "src/late-change.py")
    late = client.post(
        evidence_path,
        headers=headers,
        json={"events": [late_event]},
    )
    assert late.status_code == 409
