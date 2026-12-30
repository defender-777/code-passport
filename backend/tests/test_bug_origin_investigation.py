"""Bug-to-origin investigation tests.

Covers commit/file/bug-description/regression resolution, evidence-based
commit-to-session correlation (never timestamp proximity), agent activity and
model evidence separation, test evidence without coverage claims, review and
owner attestation history, evidence gaps, cross-account authorization and
investigation graph relationships.
"""

import hashlib
from types import SimpleNamespace
from uuid import UUID, uuid4

from sqlalchemy import select

from app.models import User
from app.services.provenance import AttestationResult

PASSWORD = "correct-horse-battery"

SHA0 = "1" * 40
SHA1 = "2" * 40
SHA2 = "3" * 40
SHA3 = "4" * 40
SHA_UNKNOWN = "f" * 40


class StubProvenanceService:
    async def create_attestation(self, artifact, git_evidence=None):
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
    assert response.status_code == 201, response.text
    return response.json()["data"]


def login(client, email):
    response = client.post(
        "/api/auth/login", json={"email": email, "password": PASSWORD}
    )
    assert response.status_code == 200, response.text
    return response.json()["data"]["access_token"]


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def make_user(client, email, username, role="user"):
    register(client, email, username)
    if role != "user":
        with client.app.state.test_session() as db:
            user = db.scalar(select(User).where(User.email == email))
            user.role = role
            db.commit()
    return login(client, email)


def create_session(client, headers, *, repo="acme/passport", branch="main", start=SHA0):
    response = client.post(
        "/api/development-sessions",
        headers=headers,
        json={
            "repository_identifier": repo,
            "repository_name": repo.rsplit("/", 1)[-1],
            "git_branch": branch,
            "start_commit_sha": start,
            "started_at": "2026-12-29T09:00:00Z",
        },
    )
    assert response.status_code == 201, response.text
    return response.json()["data"]


def submit_events(client, headers, session_id, events):
    response = client.post(
        f"/api/development-sessions/{session_id}/evidence",
        headers=headers,
        json={"events": events},
    )
    assert response.status_code == 201, response.text
    return response.json()["data"]


def pause_session(client, headers, session_id):
    response = client.post(
        f"/api/development-sessions/{session_id}/pause", headers=headers
    )
    assert response.status_code == 200, response.text


def file_event(
    session_id,
    *,
    event_id="evt-file-0001",
    path="src/app.py",
    commit_sha=SHA1,
    occurred_at="2026-12-29T09:50:00Z",
    artifact_id=None,
):
    event = {
        "event_id": event_id,
        "session_id": session_id,
        "event_type": "file_modified",
        "relative_path": path,
        "content_sha256": hashlib.sha256(b"source").hexdigest(),
        "git_branch": "main",
        "commit_sha": commit_sha,
        "occurred_at": occurred_at,
    }
    if artifact_id is not None:
        event["artifact_id"] = artifact_id
    return event


def commit_event(
    session_id,
    *,
    event_id="evt-commit-0001",
    sha=SHA1,
    parent=SHA0,
    occurred_at="2026-12-29T10:00:00Z",
    changed_paths=None,
):
    paths = changed_paths or [
        {"path": "src/app.py", "change_type": "modified"},
        {"path": "src/util.py", "change_type": "created"},
    ]
    return {
        "event_id": event_id,
        "session_id": session_id,
        "event_type": "commit_created",
        "relative_path": ".",
        "git_branch": "main",
        "commit_sha": sha,
        "parent_sha": parent,
        "occurred_at": occurred_at,
        "details": {
            "changed_paths": paths,
            "stats": {
                "files_changed": len(paths),
                "insertions": 12,
                "deletions": 3,
            },
            "is_merge": False,
        },
    }


def agent_event(
    session_id,
    *,
    event_id="evt-agent-0001",
    agent_name="github-copilot",
    classification="USER_CONFIRMED_AGENT_ACTIVITY",
    event_kind="file-edit-confirmed",
    model_id=None,
    path="src/app.py",
    occurred_at="2026-12-29T09:55:00Z",
):
    details = {
        "agent_name": agent_name,
        "event_kind": event_kind,
        "affected_paths": [path, "src/util.py"],
        "classification": classification,
        "started_at": "2026-12-29T09:54:00Z",
        "completed_at": "2026-12-29T09:55:00Z",
    }
    if model_id is not None:
        details["model_id"] = model_id
    return {
        "event_id": event_id,
        "session_id": session_id,
        "event_type": "agent_activity",
        "relative_path": path,
        "git_branch": "main",
        "occurred_at": occurred_at,
        "evidence_source": "agent-adapter.github-copilot",
        "details": details,
    }


def make_test_event(
    session_id,
    *,
    event_id="evt-test-0001",
    commit_sha=SHA1,
    command_label="pytest -q",
    success=True,
    exit_status=0,
    occurred_at="2026-12-29T10:05:00Z",
):
    return {
        "event_id": event_id,
        "session_id": session_id,
        "event_type": "test_run",
        "relative_path": ".",
        "git_branch": "main",
        "commit_sha": commit_sha,
        "occurred_at": occurred_at,
        "details": {
            "operation_type": "test",
            "command_label": command_label,
            "task_id": "test:unit",
            "started_at": "2026-12-29T10:04:00Z",
            "completed_at": occurred_at,
            "exit_status": exit_status,
            "success": success,
            "source": "vscode-task",
        },
    }


def investigate(client, headers, payload):
    response = client.post("/api/investigations", headers=headers, json=payload)
    assert response.status_code == 200, response.text
    return response.json()["data"]


def seed_session(
    client,
    headers,
    *,
    repo="acme/passport",
    branch="main",
    sha=SHA1,
    parent=SHA0,
    with_agent=True,
):
    session = create_session(client, headers, repo=repo, branch=branch, start=parent)
    events = [
        file_event(session["id"], commit_sha=sha),
        commit_event(session["id"], sha=sha, parent=parent),
        make_test_event(session["id"], commit_sha=sha),
    ]
    if with_agent:
        events.append(agent_event(session["id"]))
    submit_events(client, headers, session["id"], events)
    return session


def test_investigation_requires_authentication_and_valid_input(client):
    response = client.post(
        "/api/investigations", json={"investigation_type": "commit", "commit_sha": SHA1}
    )
    assert response.status_code == 401
    token = make_user(client, "dev@example.com", "dev")
    invalid = client.post(
        "/api/investigations",
        headers=auth(token),
        json={"investigation_type": "commit"},
    )
    assert invalid.status_code == 422
    missing_file = client.post(
        "/api/investigations",
        headers=auth(token),
        json={"investigation_type": "file"},
    )
    assert missing_file.status_code == 422
    bad_regression = client.post(
        "/api/investigations",
        headers=auth(token),
        json={
            "investigation_type": "regression",
            "base_commit": SHA1,
            "head_commit": SHA1,
        },
    )
    assert bad_regression.status_code == 422


def test_investigation_by_commit_sha_returns_evidence_backed_result(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    session = seed_session(client, headers)

    result = investigate(
        client, headers, {"investigation_type": "commit", "commit_sha": SHA1}
    )
    assert result["input"]["resolved_commit_sha"] == SHA1
    commit = next(
        item
        for item in result["overview"]["relevant_commits"]
        if item["commit_sha"] == SHA1
    )
    assert commit["relation"] == "requested"
    assert commit["certainty"] == "confirmed"
    assert [path["path"] for path in commit["changed_paths"]] == [
        "src/app.py",
        "src/util.py",
    ]
    affected = {item["path"] for item in result["overview"]["affected_files"]}
    assert {"src/app.py", "src/util.py"} <= affected
    assert any(
        region["commit_sha"] == SHA1
        and region["path"] == "src/app.py"
        and region["change_type"] == "modified"
        and region["certainty"] == "confirmed"
        and region["diff_available"] is False
        for region in result["code_changes"]
    )
    assert any(
        "diffs" in note.lower() or "line-level" in note.lower()
        for note in result["code_change_limitations"]
    )
    assert result["development_origin"]["linkage_status"] == "linked_confirmed"
    origin_session = result["development_origin"]["sessions"][0]
    assert origin_session["session"]["id"] == session["id"]
    assert any(
        basis["basis"] == "commit_created_event" and basis["certainty"] == "confirmed"
        for basis in origin_session["correlation_basis"]
    )
    assert origin_session["integrity_status"] in {"valid", "partial", "empty"}
    assert result["conclusion"]["confirmed_findings"]
    for finding in result["conclusion"]["confirmed_findings"]:
        assert finding["certainty"] == "confirmed"
        assert finding["evidence_refs"]
    ids = {gap["code"] for gap in result["evidence_gaps"]}
    assert "diff_content_unavailable" in ids


def test_investigation_by_file_path_follows_commit_history(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    session = seed_session(client, headers)

    result = investigate(
        client, headers, {"investigation_type": "file", "file_path": "src/app.py"}
    )
    commit_shas = {
        item["commit_sha"] for item in result["overview"]["relevant_commits"]
    }
    assert SHA1 in commit_shas
    commit = next(
        item
        for item in result["overview"]["relevant_commits"]
        if item["commit_sha"] == SHA1
    )
    assert commit["relation"] == "changed_file"
    assert commit["certainty"] == "confirmed"
    affected = {item["path"] for item in result["overview"]["affected_files"]}
    assert "src/app.py" in affected
    assert any(
        region["path"] == "src/app.py" and region["commit_sha"] == SHA1
        for region in result["code_changes"]
    )
    assert result["development_origin"]["sessions"][0]["session"]["id"] == session["id"]

    # A file that was never recorded is reported as an evidence gap, not guessed.
    unknown = investigate(
        client, headers, {"investigation_type": "file", "file_path": "src/missing.py"}
    )
    gap_codes = {gap["code"] for gap in unknown["evidence_gaps"]}
    assert "missing_commit_evidence_for_file" in gap_codes
    assert unknown["overview"]["relevant_commits"] == []


def test_investigation_by_bug_description_matches_reported_path(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    seed_session(client, headers)

    result = investigate(
        client,
        headers,
        {
            "investigation_type": "bug_description",
            "bug_description": "Login fails in src/app.py during token parsing",
            "error_message": "ValueError: bad token",
        },
    )
    assert "src/app.py" in result["input"]["extracted_path_hints"]
    affected = {item["path"]: item for item in result["overview"]["affected_files"]}
    assert "src/app.py" in affected
    assert "path_reported_in_input" in affected["src/app.py"]["matched_by"]
    commit = next(
        item
        for item in result["overview"]["relevant_commits"]
        if item["commit_sha"] == SHA1
    )
    assert commit["certainty"] == "confirmed"
    assert any(
        finding["statement"] for finding in result["conclusion"]["confirmed_findings"]
    )
    assert result["conclusion"]["unresolved_questions"]


def test_bug_description_without_matching_evidence_reports_gap(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    seed_session(client, headers)

    result = investigate(
        client,
        headers,
        {
            "investigation_type": "bug_description",
            "bug_description": "Completely unrelated zzzqqq behavior in some other module",
        },
    )
    gap_codes = {gap["code"] for gap in result["evidence_gaps"]}
    assert "no_matching_evidence" in gap_codes
    assert result["conclusion"]["confirmed_findings"] == []
    assert result["conclusion"]["unresolved_questions"]


def test_commit_session_correlation_uses_evidence_not_timestamp_proximity(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    linked = seed_session(client, headers, repo="acme/passport")

    # A second session with the same time window but no evidence reference to
    # the commit must never be linked to it.
    other = create_session(
        client, headers, repo="acme/other", branch="feature/x", start=SHA2
    )
    submit_events(
        client,
        headers,
        other["id"],
        [
            file_event(
                other["id"], event_id="evt-other-0001", commit_sha=SHA2, path="lib/x.py"
            ),
        ],
    )

    result = investigate(
        client, headers, {"investigation_type": "commit", "commit_sha": SHA1}
    )
    session_ids = [
        item["session"]["id"] for item in result["development_origin"]["sessions"]
    ]
    assert session_ids == [linked["id"]]
    assert other["id"] not in session_ids
    limitations = " ".join(result["development_origin"]["limitations"])
    assert "timestamp" in limitations.lower()
    assert (
        any(
            "timestamp" in question.lower()
            for question in result["conclusion"]["unresolved_questions"]
        )
        is False
    )  # session was linked by evidence, so this is not unresolved


def test_session_agent_correlation_keeps_categories_and_model_separate(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    session = create_session(client, headers)
    submit_events(
        client,
        headers,
        session["id"],
        [
            file_event(session["id"]),
            commit_event(session["id"], sha=SHA1, parent=SHA0),
            agent_event(
                session["id"],
                event_id="evt-agent-0001",
                agent_name="cursor-agent",
                classification="DIRECT_AGENT_EVENT",
                event_kind="tool-execution",
                model_id="provider/model-alpha",
                occurred_at="2026-12-29T09:52:00Z",
            ),
            agent_event(
                session["id"],
                event_id="evt-agent-0002",
                agent_name="github-copilot",
                classification="USER_CONFIRMED_AGENT_ACTIVITY",
                event_kind="file-edit-confirmed",
                model_id=None,
                occurred_at="2026-12-29T09:56:00Z",
            ),
        ],
    )

    result = investigate(
        client, headers, {"investigation_type": "commit", "commit_sha": SHA1}
    )
    entries = {
        entry["evidence_event_id"]: entry
        for entry in result["ai_contribution"]["entries"]
    }
    observed = entries["evt-agent-0001"]
    confirmed = entries["evt-agent-0002"]
    assert observed["classification"] == "DIRECT_AGENT_EVENT"
    assert observed["directly_observed"] is True
    assert observed["user_confirmed"] is False
    assert observed["model_id"] == "provider/model-alpha"
    assert observed["model_identification_provenance"] == "reported_in_agent_event"
    assert observed["link_certainty"] == "probable"
    assert confirmed["classification"] == "USER_CONFIRMED_AGENT_ACTIVITY"
    assert confirmed["directly_observed"] is False
    assert confirmed["user_confirmed"] is True
    assert confirmed["model_id"] is None
    assert confirmed["model_identification_provenance"] == "unknown"
    assert result["ai_contribution"]["human_ai_attribution"] == "inconclusive"
    assert result["ai_contribution"]["agent_identities"] == [
        "cursor-agent",
        "github-copilot",
    ]
    model_ids = [
        item["model_id"] for item in result["ai_contribution"]["model_evidence"]
    ]
    assert model_ids == ["provider/model-alpha"]
    assert result["ai_contribution"]["entries_without_model"] == 1
    gaps = {gap["code"] for gap in result["evidence_gaps"]}
    assert "unknown_model" in gaps
    # One directly observed agent event exists, so attribution is not flagged
    # as fully unverified; the user-confirmed entry stays separate.
    assert "unverified_attribution" not in gaps


def test_test_evidence_retrieval_and_unknown_coverage(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    session = seed_session(client, headers)

    result = investigate(
        client, headers, {"investigation_type": "commit", "commit_sha": SHA1}
    )
    executions = result["tests"]["executions"]
    assert len(executions) == 1
    execution = executions[0]
    assert execution["command_label"] == "pytest -q"
    assert execution["success"] is True
    assert execution["exit_status"] == 0
    assert execution["association"] == "same_commit"
    assert execution["association_certainty"] == "confirmed"
    assert execution["subsequent_to_target_commit"] is True
    assert execution["coverage_certainty"] == "unknown"
    assert result["tests"]["missing_test_evidence"] is False
    assert any("coverage" in note.lower() for note in result["tests"]["notes"])

    # A session with the commit but no test runs reports missing test evidence.
    other = create_session(client, headers, repo="acme/no-tests", start=SHA0)
    submit_events(
        client,
        headers,
        other["id"],
        [
            file_event(other["id"], event_id="evt-f-0002", commit_sha=SHA3),
            commit_event(
                other["id"],
                event_id="evt-commit-0002",
                sha=SHA3,
                parent=SHA0,
                changed_paths=[{"path": "src/other.py", "change_type": "modified"}],
            ),
        ],
    )
    missing = investigate(
        client, headers, {"investigation_type": "commit", "commit_sha": SHA3}
    )
    assert missing["tests"]["missing_test_evidence"] is True
    assert {gap["code"] for gap in missing["evidence_gaps"]} >= {
        "missing_test_evidence"
    }


def test_review_and_owner_attestation_history_retrieval(client):
    token = make_user(client, "dev@example.com", "dev")
    reviewer_token = make_user(client, "reviewer@example.com", "reviewer", "reviewer")
    headers = auth(token)
    reviewer_headers = auth(reviewer_token)
    client.app.state.provenance_service = StubProvenanceService()
    session = seed_session(client, headers)
    pause_session(client, headers, session["id"])

    created = client.post(
        "/api/development-passports",
        headers=headers,
        json={"title": "Login fix", "session_ids": [session["id"]]},
    )
    assert created.status_code == 201, created.text
    passport = created.json()["data"]
    submitted = client.post(
        f"/api/development-passports/{passport['id']}/submit", headers=headers
    )
    assert submitted.status_code == 200, submitted.text
    artifact_id = submitted.json()["data"]["artifact_id"]
    assert artifact_id is not None

    approved = client.post(
        f"/api/artifacts/{artifact_id}/approve",
        headers=reviewer_headers,
        json={"reason": "evidence coherent"},
    )
    assert approved.status_code == 200, approved.text
    attested = client.post(
        f"/api/artifacts/{artifact_id}/attest", headers=headers, json={}
    )
    assert attested.status_code == 201, attested.text

    result = investigate(
        client, headers, {"investigation_type": "commit", "commit_sha": SHA1}
    )
    review = result["review"]
    assert [
        ref["development_passport_id"] for ref in review["development_passports"]
    ] == [passport["id"]]
    record = next(
        item for item in review["artifacts"] if item["artifact_id"] == artifact_id
    )
    assert record["approval_status"] == "approved"
    assert record["reviewer_approval_status"] == "approved"
    assert len(record["review_decisions"]) == 1
    decision = record["review_decisions"][0]
    assert decision["decision"] == "approved"
    assert decision["reviewer_username"] == "reviewer"
    assert decision["reason"] == "evidence coherent"
    assert record["owner_attestation_status"] == "attested"
    assert len(record["attestations"]) == 1
    assert record["attestations"][0]["rekor_verified"] is False
    assert (
        "separation" in record["separation_note"].lower()
        or "owner" in record["separation_note"].lower()
    )
    confirmed_statements = " ".join(
        finding["statement"] for finding in result["conclusion"]["confirmed_findings"]
    )
    assert "reviewer decision 'approved'" in confirmed_statements
    assert "owner attestation" in confirmed_statements


def test_missing_evidence_handling(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)

    result = investigate(
        client, headers, {"investigation_type": "commit", "commit_sha": SHA_UNKNOWN}
    )
    assert result["overview"]["relevant_commits"][0]["certainty"] == "unknown"
    assert result["development_origin"]["linkage_status"] == "not_linked"
    assert result["code_changes"] == []
    assert result["ai_contribution"]["entries"] == []
    assert result["tests"]["executions"] == []
    gaps = {gap["code"] for gap in result["evidence_gaps"]}
    assert {
        "commit_not_found_in_evidence",
        "missing_session_linkage",
        "unavailable_agent_activity",
        "missing_test_evidence",
        "missing_review_evidence",
        "diff_content_unavailable",
    } <= gaps
    assert result["conclusion"]["confirmed_findings"] == []
    assert result["conclusion"]["probable_correlations"] == []
    assert result["conclusion"]["unresolved_questions"]


def test_uncertain_correlations_remain_explicitly_probable(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    session = create_session(client, headers, start=SHA0)
    submit_events(
        client,
        headers,
        session["id"],
        [
            file_event(session["id"]),
            commit_event(session["id"], sha=SHA1, parent=SHA0),
        ],
    )
    # Another session records a commit that touches the same file and descends
    # from the requested commit: both are probable, not confirmed origins.
    other = create_session(client, headers, repo="acme/other", start=SHA1)
    submit_events(
        client,
        headers,
        other["id"],
        [
            commit_event(
                other["id"],
                event_id="evt-commit-0002",
                sha=SHA2,
                parent=SHA1,
                changed_paths=[{"path": "src/app.py", "change_type": "modified"}],
            )
        ],
    )
    result = investigate(
        client, headers, {"investigation_type": "commit", "commit_sha": SHA1}
    )
    commits = {
        item["commit_sha"]: item for item in result["overview"]["relevant_commits"]
    }
    assert commits[SHA1]["certainty"] == "confirmed"
    assert SHA2 in commits
    assert commits[SHA2]["certainty"] == "probable"
    assert commits[SHA2]["relation"] in {"shared_file", "ancestor"}
    probable_statements = " ".join(
        finding["statement"]
        for finding in result["conclusion"]["probable_correlations"]
    )
    confirmed_statements = " ".join(
        finding["statement"] for finding in result["conclusion"]["confirmed_findings"]
    )
    assert "potentially related" in probable_statements
    assert "Commit 3" not in confirmed_statements.replace("Commit 33", "")
    assert any(
        "potentially related" in question
        for question in result["conclusion"]["unresolved_questions"]
    )


def test_unauthorized_and_cross_account_investigation_access(client):
    owner_token = make_user(client, "owner@example.com", "owner")
    other_token = make_user(client, "other@example.com", "other")
    owner_headers = auth(owner_token)
    other_headers = auth(other_token)
    session = seed_session(client, owner_headers)

    # Unauthenticated access is rejected.
    assert (
        client.post(
            "/api/investigations",
            json={"investigation_type": "commit", "commit_sha": SHA1},
        ).status_code
        == 401
    )

    # Another account gets an empty, evidence-gap result and never sees the
    # owner's session, events or artifacts.
    result = investigate(
        client, other_headers, {"investigation_type": "commit", "commit_sha": SHA1}
    )
    assert result["development_origin"]["linkage_status"] == "not_linked"
    assert result["development_origin"]["sessions"] == []
    assert result["code_changes"] == []
    assert result["ai_contribution"]["entries"] == []
    assert result["tests"]["executions"] == []
    assert result["review"]["artifacts"] == []
    assert {gap["code"] for gap in result["evidence_gaps"]} >= {
        "commit_not_found_in_evidence"
    }
    serialized = str(result)
    assert session["id"] not in serialized
    assert "evt-commit-0001" not in serialized


def test_investigation_graph_relationships_and_navigation(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    session = create_session(client, headers)
    submit_events(
        client,
        headers,
        session["id"],
        [
            file_event(session["id"]),
            commit_event(session["id"], sha=SHA1, parent=SHA0),
            make_test_event(session["id"], commit_sha=SHA1),
            agent_event(
                session["id"],
                event_id="evt-agent-0001",
                agent_name="cursor-agent",
                classification="DIRECT_AGENT_EVENT",
                event_kind="tool-execution",
                model_id="provider/model-alpha",
            ),
        ],
    )

    result = investigate(
        client, headers, {"investigation_type": "commit", "commit_sha": SHA1}
    )
    graph = result["graph"]
    nodes = {node["node_id"]: node for node in graph["nodes"]}
    assert len(nodes) == len(graph["nodes"])
    assert f"investigation:{result['investigation_id']}" in nodes
    assert f"commit:{SHA1}" in nodes
    assert "file:src/app.py" in nodes
    assert f"session:{session['id']}" in nodes
    assert "agent:cursor-agent" in nodes
    assert "model:provider/model-alpha" in nodes
    assert "test:evt-test-0001" in nodes
    assert "event:evt-commit-0001" in nodes

    assert nodes[f"commit:{SHA1}"]["navigation"]["commit_sha"] == SHA1
    assert (
        nodes[f"session:{session['id']}"]["navigation"]["session_id"] == session["id"]
    )
    assert nodes["test:evt-test-0001"]["navigation"]["event_id"] == "evt-test-0001"
    assert nodes["event:evt-commit-0001"]["navigation"]["event_id"] == "evt-commit-0001"

    edges = {
        (edge["source"], edge["target"], edge["relationship"]): edge
        for edge in graph["edges"]
    }
    for edge in graph["edges"]:
        assert edge["source"] in nodes
        assert edge["target"] in nodes
        assert edge["certainty"] in {"confirmed", "probable", "unknown"}
    assert (
        edges[
            (
                f"investigation:{result['investigation_id']}",
                f"commit:{SHA1}",
                "investigates_commit",
            )
        ]["certainty"]
        == "confirmed"
    )
    assert (
        edges[(f"commit:{SHA1}", "file:src/app.py", "changes_file")]["certainty"]
        == "confirmed"
    )
    assert (
        edges[(f"commit:{SHA1}", f"session:{session['id']}", "linked_to_session")][
            "basis"
        ]
        == "commit_created_event"
    )
    assert (
        edges[
            (
                f"session:{session['id']}",
                "agent:cursor-agent",
                "contains_agent_activity",
            )
        ]["certainty"]
        == "probable"
    )
    assert (
        edges[("agent:cursor-agent", "model:provider/model-alpha", "reports_model")][
            "certainty"
        ]
        == "confirmed"
    )
    assert (
        edges[
            (
                f"session:{session['id']}",
                "test:evt-test-0001",
                "contains_test_execution",
            )
        ]["certainty"]
        == "confirmed"
    )
    assert (
        edges[(f"commit:{SHA1}", "test:evt-test-0001", "test_references_commit")][
            "certainty"
        ]
        == "confirmed"
    )
    assert graph["reused_evidence_identifiers"]
    assert graph["notes"]


def test_offline_or_incomplete_evidence_scenarios(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)

    # Recorded chain: SHA0 <- SHA1 <- SHA2.
    session_one = create_session(client, headers, start=SHA0)
    submit_events(
        client,
        headers,
        session_one["id"],
        [commit_event(session_one["id"], sha=SHA1, parent=SHA0)],
    )
    pause_session(client, headers, session_one["id"])
    session_two = create_session(client, headers, start=SHA1)
    submit_events(
        client,
        headers,
        session_two["id"],
        [
            commit_event(
                session_two["id"],
                event_id="evt-commit-0002",
                sha=SHA2,
                parent=SHA1,
                changed_paths=[{"path": "src/routes.py", "change_type": "modified"}],
            )
        ],
    )

    regression = investigate(
        client,
        headers,
        {
            "investigation_type": "regression",
            "base_commit": SHA0,
            "head_commit": SHA2,
        },
    )
    assert regression["input"]["resolved_base_commit"] == SHA0
    assert regression["input"]["resolved_head_commit"] == SHA2
    range_shas = [
        item["commit_sha"]
        for item in regression["overview"]["relevant_commits"]
        if item["relation"] == "regression_range"
    ]
    assert range_shas == [SHA1, SHA2]
    assert {
        item["session"]["id"] for item in regression["development_origin"]["sessions"]
    } == {session_one["id"], session_two["id"]}
    assert any(
        "diff content" in question.lower() or "regression range" in question.lower()
        for question in regression["conclusion"]["unresolved_questions"]
    )

    # Missing parent chain: the range cannot be established from evidence.
    broken = investigate(
        client,
        headers,
        {
            "investigation_type": "regression",
            "base_commit": SHA_UNKNOWN,
            "head_commit": SHA2,
        },
    )
    gap_codes = {gap["code"] for gap in broken["evidence_gaps"]}
    assert "commit_not_found_in_evidence" in gap_codes
    assert "insufficient_ancestry_evidence" in gap_codes
    assert not any(
        item["relation"] == "regression_range"
        for item in broken["overview"]["relevant_commits"]
    )
    assert broken["conclusion"]["unresolved_questions"]

    # Deterministic investigation identifier for the same input.
    again = investigate(
        client,
        headers,
        {"investigation_type": "commit", "commit_sha": SHA1},
    )
    first = investigate(
        client,
        headers,
        {"investigation_type": "commit", "commit_sha": SHA1},
    )
    assert again["investigation_id"] == first["investigation_id"]
    assert first["investigation_id"].startswith("INV-")
    _ = uuid4, UUID, SimpleNamespace
