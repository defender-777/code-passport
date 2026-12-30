"""End-to-end attribution scenarios across extension payloads, API and passport.

Exercises the full flow the VS Code extension drives: evidence submission,
attribution revision capture (including a human edit), graph inspection,
development-passport creation/submission and account isolation. Passport
signing behaviour is asserted unchanged: attribution never rewrites the
passport evidence digest or classification.
"""

from tests.test_code_attribution import (
    COMMIT_1,
    COMMIT_2,
    agent_event,
    auth,
    capture,
    confirmation_event,
    create_session,
    file_digest,
    file_event,
    line_scopes,
    register,
    region_for_line,
    submit_events,
)


def test_ai_generated_then_human_modified_end_to_end_with_passport(client):
    register(client, "e2e@example.com", "e2euser")
    headers = auth(client, "e2e@example.com")
    session = create_session(client, headers)
    generated = [
        "def summarize(values):",
        "    total = sum(values)",
        "    return total",
    ]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-e2e-0001",
                "src/summary.py",
                scopes=line_scopes("src/summary.py", generated),
            ),
        ],
    )
    first = capture(
        client,
        headers,
        session["id"],
        "src/summary.py",
        generated,
        commit_sha=COMMIT_1,
        git_branch="main",
        change_kind="created",
    )
    assert first.status_code == 201, first.text
    assert (
        region_for_line(first.json()["data"], 1)["contribution_type"] == "ai_generated"
    )

    edited = [
        "def summarize(values):",
        "    total = sum(values)",
        "    return total  # human edited comment",
    ]
    submit_events(
        client,
        headers,
        session["id"],
        [
            file_event(
                session["id"],
                "evt-file-e2e-0003",
                "src/summary.py",
                file_digest(edited),
            ),
            confirmation_event(
                session["id"],
                "evt-confirm-e2e-0004",
                "src/summary.py",
                [edited[2]],
                start_line=3,
                digest=file_digest(edited),
            ),
        ],
    )
    second = capture(
        client,
        headers,
        session["id"],
        "src/summary.py",
        edited,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
        git_branch="main",
    )
    assert second.status_code == 201, second.text
    data = second.json()["data"]
    assert region_for_line(data, 1)["contribution_type"] == "ai_generated"
    assert region_for_line(data, 2)["contribution_type"] == "ai_generated"
    assert region_for_line(data, 3)["contribution_type"] == "human_modified"

    graph = client.get(
        "/api/attribution/graph?session_id=" + session["id"], headers=headers
    )
    assert graph.status_code == 200, graph.text
    graph_data = graph.json()["data"]
    assert graph_data["total_files"] == 1
    assert graph_data["attributed_lines"] == 3

    # Development passport flow is unchanged and attribution is not silently
    # folded into the signed evidence digest or classification.
    paused = client.post(
        f"/api/development-sessions/{session['id']}/pause", headers=headers
    )
    assert paused.status_code == 200, paused.text
    passport_response = client.post(
        "/api/development-passports",
        headers=headers,
        json={"title": "Attribution work", "session_ids": [session["id"]]},
    )
    assert passport_response.status_code == 201, passport_response.text
    passport = passport_response.json()["data"]
    assert passport["attribution_classification"] == "inconclusive"
    assert len(passport["evidence_digest"]) == 64
    governed = client.get(
        "/api/attribution/graph?passport_id=" + passport["passport_id"],
        headers=headers,
    )
    assert governed.status_code == 200, governed.text
    assert governed.json()["data"]["total_files"] == 1


def test_offline_sync_flow_reconciles_without_duplicate_revisions(client):
    register(client, "e2eoffline@example.com", "e2eofflineuser")
    headers = auth(client, "e2eoffline@example.com")
    session = create_session(client, headers)
    lines = ["def offline() -> None:", "    pass"]
    # Offline: evidence and attribution are queued, then evidence syncs first
    # and the same snapshot is resubmitted for reconciliation.
    queued = capture(
        client,
        headers,
        session["id"],
        "src/offline.py",
        lines,
        commit_sha=COMMIT_1,
        git_branch="main",
        change_kind="created",
    )
    assert queued.status_code == 201, queued.text
    first = queued.json()["data"]
    assert first["summary"]["classification"] == "unknown"

    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-e2e-offline",
                "src/offline.py",
                scopes=line_scopes("src/offline.py", lines),
            )
        ],
    )
    reconciled = capture(
        client,
        headers,
        session["id"],
        "src/offline.py",
        lines,
        commit_sha=COMMIT_1,
        git_branch="main",
        change_kind="created",
    )
    assert reconciled.status_code == 201, reconciled.text
    data = reconciled.json()["data"]
    assert data["reconciled"] is True
    assert data["summary"]["classification"] == "ai_generated"

    # Resubmitting again (duplicate delivery) returns the reconciled revision
    # without creating another one.
    repeat = capture(
        client,
        headers,
        session["id"],
        "src/offline.py",
        lines,
        commit_sha=COMMIT_1,
        git_branch="main",
        change_kind="created",
    )
    assert repeat.status_code == 201, repeat.text
    assert repeat.json()["data"]["reconciled"] is False
    assert repeat.json()["data"]["revision_id"] == data["revision_id"]

    listed = client.get(
        "/api/attribution/file?repository_identifier=repo-attribution&relative_path=src/offline.py",
        headers=headers,
    )
    assert listed.status_code == 200, listed.text
    labels = [item["revision_label"] for item in listed.json()["data"]["revisions"]]
    assert len(labels) == 2
    assert len(set(labels)) == 2


def test_cross_account_attribution_isolation(client):
    register(client, "e2e-a@example.com", "e2ea")
    register(client, "e2e-b@example.com", "e2eb")
    headers_a = auth(client, "e2e-a@example.com")
    headers_b = auth(client, "e2e-b@example.com")
    session = create_session(client, headers_a)
    lines = ["private_code = 1"]
    submit_events(
        client,
        headers_a,
        session["id"],
        [
            file_event(
                session["id"], "evt-file-e2e-a", "src/private.py", file_digest(lines)
            )
        ],
    )
    created = capture(
        client,
        headers_a,
        session["id"],
        "src/private.py",
        lines,
        commit_sha=COMMIT_1,
        git_branch="main",
        change_kind="created",
    )
    assert created.status_code == 201, created.text

    # Another account cannot read, capture under, or claim the attribution.
    assert (
        client.get(
            "/api/attribution/file?repository_identifier=repo-attribution&relative_path=src/private.py",
            headers=headers_b,
        ).status_code
        == 404
    )
    assert (
        client.get(
            "/api/attribution/graph?repository_identifier=repo-attribution",
            headers=headers_b,
        ).json()["data"]["total_files"]
        == 0
    )
    hijack = client.post(
        "/api/attribution/revisions",
        headers=headers_b,
        json={
            "repository_identifier": "repo-attribution",
            "relative_path": "src/private.py",
            "session_id": session["id"],
            "file_digest": file_digest(lines),
            "line_hashes": [
                __import__("hashlib").sha256(lines[0].encode()).hexdigest()
            ],
        },
    )
    assert hijack.status_code == 404
