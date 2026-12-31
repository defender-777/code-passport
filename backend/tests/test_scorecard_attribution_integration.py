"""Scorecard integration with PR #32 human-AI line attribution evidence.

These tests cover the combined behaviour of PR #31's verification scorecard and
PR #32's line-level attribution: the evidence snapshot consumes the owner's
attribution revisions, provenance tiers are never promoted, ordinary file
activity never becomes human authorship, a scorecard becomes stale when the
line attribution changes, and attribution never crosses account boundaries.
"""

from __future__ import annotations

from tests import test_code_attribution as attribution
from tests.test_scorecard import (
    auth,
    create_account,
    create_session,
    criterion,
    dimension,
    generate_scorecard,
    session_bound_event,
    submit_events,
)


def headers_for(client, email):
    response = client.post(
        "/api/auth/login",
        json={"email": email, "password": "correct-horse-battery-staple"},
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['data']['access_token']}"}


def create_artifact(client, token, source):
    headers = token if isinstance(token, dict) else auth(token)
    response = client.post(
        "/api/artifacts",
        headers=headers,
        json={"source_code": source, "language": "python"},
    )
    assert response.status_code == 201, response.text
    return response.json()["data"]


def linked_session(client, token, artifact_id, repo="repo-attribution"):
    session = attribution.create_session(
        client, headers_for(client, "owner@example.com"), repo=repo
    )
    submit_events(
        client,
        token,
        session["id"],
        [session_bound_event(artifact_id, event_id="evt-link-0001")],
    )
    return session


def test_scorecard_consumes_user_confirmed_human_line_attribution(client):
    create_account(client)
    token = client.post(
        "/api/auth/login",
        json={"email": "owner@example.com", "password": "correct-horse-battery-staple"},
    ).json()["data"]["access_token"]
    lines = ["def add(a, b):", "    return a + b"]
    artifact = create_artifact(client, token, "\n".join(lines))
    session = linked_session(client, token, artifact["id"])

    attribution.submit_events(
        client,
        headers_for(client, "owner@example.com"),
        session["id"],
        [
            attribution.confirmation_event(
                session["id"],
                "evt-confirm-0001",
                "src/math_utils.py",
                lines,
                attribution="human",
                digest=attribution.file_digest(lines),
            )
        ],
    )
    captured = attribution.capture(
        client,
        headers_for(client, "owner@example.com"),
        session["id"],
        "src/math_utils.py",
        lines,
        commit_sha=attribution.COMMIT_1,
        change_kind="created",
    )
    assert captured.status_code == 201, captured.text

    scorecard = generate_scorecard(client, token, artifact["id"])
    result = scorecard["result"]
    claim = result["attribution"]
    line_attr = claim["line_attribution"]

    assert line_attr["present"] is True
    assert line_attr["classification"] == "human_written"
    assert line_attr["provenance"] == "user_confirmed"
    assert line_attr["verified"] is False
    assert claim["claim"] == "human_authored"
    assert claim["basis"] == "user_confirmed_human_authorship"
    assert claim["verified"] is False
    # User-confirmed human attribution is never promoted to verified.
    provenance = criterion(
        dimension(scorecard, "attribution_quality"),
        "attribution_provenance_strength",
    )
    assert provenance["score"] <= 2
    assert provenance["status"] != "satisfied"
    assert "unverified_attribution" in {item["code"] for item in result["warnings"]}


def test_line_attributed_agent_activity_is_never_ai_generated(client):
    create_account(client)
    token = client.post(
        "/api/auth/login",
        json={"email": "owner@example.com", "password": "correct-horse-battery-staple"},
    ).json()["data"]["access_token"]
    lines = ["def add(a, b):", "    return a + b"]
    artifact = create_artifact(client, token, "\n".join(lines))
    session = linked_session(client, token, artifact["id"])

    attribution.submit_events(
        client,
        headers_for(client, "owner@example.com"),
        session["id"],
        [
            attribution.agent_event(
                session["id"],
                "evt-agent-0001",
                "src/math_utils.py",
                lines=lines,
                classification="USER_CONFIRMED_AGENT_ACTIVITY",
            )
        ],
    )
    captured = attribution.capture(
        client,
        headers_for(client, "owner@example.com"),
        session["id"],
        "src/math_utils.py",
        lines,
        commit_sha=attribution.COMMIT_1,
        change_kind="created",
    )
    assert captured.status_code == 201, captured.text

    scorecard = generate_scorecard(client, token, artifact["id"])
    claim = scorecard["result"]["attribution"]
    assert claim["claim"] == "agent_assisted"
    assert claim["claim"] != "ai_generated"
    assert claim["line_attribution"]["classification"] == "ai_generated"
    assert claim["line_attribution"]["provenance"] == "user_confirmed"
    assert claim["verified"] is False


def test_file_activity_alone_keeps_line_attribution_unknown(client):
    create_account(client)
    token = client.post(
        "/api/auth/login",
        json={"email": "owner@example.com", "password": "correct-horse-battery-staple"},
    ).json()["data"]["access_token"]
    lines = ["def add(a, b):", "    return a + b"]
    artifact = create_artifact(client, token, "\n".join(lines))
    session = linked_session(client, token, artifact["id"])

    attribution.submit_events(
        client,
        headers_for(client, "owner@example.com"),
        session["id"],
        [
            attribution.file_event(
                session["id"],
                "evt-file-0001",
                "src/math_utils.py",
                attribution.file_digest(lines),
            )
        ],
    )
    captured = attribution.capture(
        client,
        headers_for(client, "owner@example.com"),
        session["id"],
        "src/math_utils.py",
        lines,
        commit_sha=attribution.COMMIT_1,
        change_kind="created",
    )
    assert captured.status_code == 201, captured.text

    scorecard = generate_scorecard(client, token, artifact["id"])
    claim = scorecard["result"]["attribution"]
    assert claim["line_attribution"]["present"] is True
    assert claim["line_attribution"]["coverage"]["attributed_lines"] == 0
    assert claim["line_attribution"]["classification"] == "unknown"
    assert claim["claim"] == "unknown"
    coverage = criterion(
        dimension(scorecard, "attribution_quality"),
        "change_classification_coverage",
    )
    assert coverage["score"] == 0


def test_scorecard_becomes_stale_after_attribution_confirmation(client):
    create_account(client)
    token = client.post(
        "/api/auth/login",
        json={"email": "owner@example.com", "password": "correct-horse-battery-staple"},
    ).json()["data"]["access_token"]
    lines = ["def add(a, b):", "    return a + b"]
    artifact = create_artifact(client, token, "\n".join(lines))
    session = linked_session(client, token, artifact["id"])

    before = generate_scorecard(client, token, artifact["id"])
    assert before["result"]["attribution"]["line_attribution"]["present"] is False

    attribution.submit_events(
        client,
        headers_for(client, "owner@example.com"),
        session["id"],
        [
            attribution.confirmation_event(
                session["id"],
                "evt-confirm-0001",
                "src/math_utils.py",
                lines,
                attribution="human",
                digest=attribution.file_digest(lines),
            )
        ],
    )
    captured = attribution.capture(
        client,
        headers_for(client, "owner@example.com"),
        session["id"],
        "src/math_utils.py",
        lines,
        commit_sha=attribution.COMMIT_1,
        change_kind="created",
    )
    assert captured.status_code == 201, captured.text

    stored = client.get(f"/api/scorecards/{before['id']}", headers=auth(token))
    assert stored.status_code == 200, stored.text
    stored_data = stored.json()["data"]
    assert stored_data["evidence_changed"] is True
    assert stored_data["current_snapshot_digest"] != stored_data["snapshot_digest"]

    recalculated = client.post(
        f"/api/artifacts/{artifact['id']}/scorecard/recalculate", headers=auth(token)
    )
    assert recalculated.status_code in (200, 201), recalculated.text
    latest = recalculated.json()["data"]
    assert latest["snapshot_digest"] != before["snapshot_digest"]
    assert latest["result"]["attribution"]["line_attribution"]["present"] is True
    assert latest["result"]["attribution"]["claim"] == "human_authored"

    history = client.get(
        f"/api/artifacts/{artifact['id']}/scorecard/history", headers=auth(token)
    )
    assert history.status_code == 200, history.text
    assert len(history.json()["data"]["items"]) >= 2


def test_identical_snapshots_with_different_attribution_stay_account_scoped(client):
    password = "correct-horse-battery-staple"

    def account(email, username):
        response = client.post(
            "/api/auth/register",
            json={"email": email, "username": username, "password": password},
        )
        assert response.status_code == 201, response.text
        login = client.post(
            "/api/auth/login", json={"email": email, "password": password}
        )
        assert login.status_code == 200, login.text
        return {"Authorization": f"Bearer {login.json()['data']['access_token']}"}

    owner_a = account("a@example.com", "owner-a")
    owner_b = account("b@example.com", "owner-b")
    lines = ["def add(a, b):", "    return a + b"]
    source = "\n".join(lines)

    artifact_a = create_artifact(client, owner_a, source)
    artifact_b = create_artifact(client, owner_b, source)
    session_a = attribution.create_session(client, owner_a, repo="repo-attribution")
    session_b = attribution.create_session(client, owner_b, repo="repo-attribution")
    attribution.submit_events(
        client,
        owner_a,
        session_a["id"],
        [session_bound_event(artifact_a["id"], event_id="evt-link-a")],
    )
    attribution.submit_events(
        client,
        owner_b,
        session_b["id"],
        [session_bound_event(artifact_b["id"], event_id="evt-link-b")],
    )

    # Account A: identical hashes, human-confirmed attribution.
    attribution.submit_events(
        client,
        owner_a,
        session_a["id"],
        [
            attribution.confirmation_event(
                session_a["id"],
                "evt-confirm-a",
                "src/math_utils.py",
                lines,
                attribution="human",
                digest=attribution.file_digest(lines),
            )
        ],
    )
    # Account B: identical hashes, agent-confirmed attribution.
    attribution.submit_events(
        client,
        owner_b,
        session_b["id"],
        [
            attribution.agent_event(
                session_b["id"],
                "evt-agent-b",
                "src/math_utils.py",
                lines=lines,
                classification="USER_CONFIRMED_AGENT_ACTIVITY",
            )
        ],
    )
    for headers, session in ((owner_a, session_a), (owner_b, session_b)):
        response = attribution.capture(
            client,
            headers,
            session["id"],
            "src/math_utils.py",
            lines,
            commit_sha=attribution.COMMIT_1,
            change_kind="created",
        )
        assert response.status_code == 201, response.text

    scorecard_a = client.post(
        f"/api/artifacts/{artifact_a['id']}/scorecard", headers=owner_a
    )
    assert scorecard_a.status_code == 201, scorecard_a.text
    scorecard_a = scorecard_a.json()["data"]
    scorecard_b = client.post(
        f"/api/artifacts/{artifact_b['id']}/scorecard", headers=owner_b
    )
    assert scorecard_b.status_code == 201, scorecard_b.text
    scorecard_b = scorecard_b.json()["data"]
    assert (
        scorecard_a["result"]["attribution"]["line_attribution"]["classification"]
        == "human_written"
    )
    assert scorecard_a["result"]["attribution"]["claim"] == "human_authored"
    assert (
        scorecard_b["result"]["attribution"]["line_attribution"]["classification"]
        == "ai_generated"
    )
    assert scorecard_b["result"]["attribution"]["claim"] == "agent_assisted"

    # A third account with no attribution revisions sees no line attribution
    # from either owner for the same file hashes.
    owner_c = account("c@example.com", "owner-c")
    artifact_c = create_artifact(client, owner_c, source)
    session_c = attribution.create_session(client, owner_c, repo="repo-attribution")
    attribution.submit_events(
        client,
        owner_c,
        session_c["id"],
        [session_bound_event(artifact_c["id"], event_id="evt-link-c")],
    )
    scorecard_c = client.post(
        f"/api/artifacts/{artifact_c['id']}/scorecard", headers=owner_c
    )
    assert scorecard_c.status_code == 201, scorecard_c.text
    scorecard_c = scorecard_c.json()["data"]
    line_c = scorecard_c["result"]["attribution"]["line_attribution"]
    assert line_c["present"] is False
    assert scorecard_c["result"]["attribution"]["claim"] == "unknown"


def test_mixed_human_and_ai_line_attribution_remains_unknown(client):
    create_account(client)
    token = client.post(
        "/api/auth/login",
        json={"email": "owner@example.com", "password": "correct-horse-battery-staple"},
    ).json()["data"]["access_token"]
    headers = headers_for(client, "owner@example.com")
    path = "src/math_utils.py"
    human_lines = ["def add(a, b):", "    return a + b"]
    ai_lines = ["def multiply(a, b):", "    return a * b"]
    lines = [*human_lines, *ai_lines]
    artifact = create_artifact(client, token, "\n".join(lines))
    session = linked_session(client, token, artifact["id"])

    attribution.submit_events(
        client,
        headers,
        session["id"],
        [
            {
                **attribution.file_event(
                    session["id"],
                    "evt-file-mixed-0001",
                    path,
                    attribution.file_digest(lines),
                ),
                "artifact_id": artifact["id"],
            },
            attribution.confirmation_event(
                session["id"],
                "evt-confirm-mixed-0002",
                path,
                human_lines,
                attribution="human",
                start_line=1,
                digest=attribution.file_digest(lines),
            ),
            attribution.agent_event(
                session["id"],
                "evt-agent-mixed-0003",
                path,
                scopes=attribution.line_scopes(path, ai_lines, start_line=3),
                classification="USER_CONFIRMED_AGENT_ACTIVITY",
            ),
        ],
    )
    captured = attribution.capture(
        client,
        headers,
        session["id"],
        path,
        lines,
        commit_sha=attribution.COMMIT_1,
        change_kind="created",
    )
    assert captured.status_code == 201, captured.text
    revision = captured.json()["data"]
    region_types = {region["contribution_type"] for region in revision["regions"]}
    assert {"human_written", "ai_generated"} <= region_types
    assert {region["provenance"] for region in revision["regions"]} <= {
        "user_confirmed",
        "verified",
    }
    for region in revision["regions"]:
        if region["contribution_type"] in {"human_written", "human_modified"}:
            assert region["provenance"] == "user_confirmed"
        if region["contribution_type"] == "ai_generated":
            assert region["provenance"] == "user_confirmed"

    scorecard = generate_scorecard(client, token, artifact["id"])
    result = scorecard["result"]
    claim = result["attribution"]
    line_attr = claim["line_attribution"]
    counts = line_attr["contribution_lines"]

    assert line_attr["classification"] == "collaborative"
    assert claim["claim"] == "unknown"
    assert claim["basis"] == "mixed_line_level_attribution"
    assert counts["human_written"] + counts["human_modified"] > 0
    assert counts["ai_generated"] > 0
    assert claim["verified"] is False
    assert line_attr["verified"] is False
    assert "verified" not in line_attr["provenance_counts"]
    # The mixed-evidence path is only exercised when agent activity is linked
    # to this artifact's contribution paths.
    assert claim["agent_activity"]["linked_events"] >= 1
