"""Bug-to-origin investigation tests.

Covers commit/file/bug-description/regression resolution, evidence-based
commit-to-session correlation (never timestamp proximity), agent activity and
model evidence separation, test evidence without coverage claims, review and
owner attestation history, evidence gaps, cross-account authorization and
investigation graph relationships.
"""

import hashlib
from types import SimpleNamespace

import pytest
from uuid import UUID, uuid4

from sqlalchemy import select

from app.models import User
from app.services import investigation as investigation_service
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
    extra_parents=None,
    is_merge=None,
):
    paths = changed_paths or [
        {"path": "src/app.py", "change_type": "modified"},
        {"path": "src/util.py", "change_type": "created"},
    ]
    details = {
        "changed_paths": paths,
        "stats": {
            "files_changed": len(paths),
            "insertions": 12,
            "deletions": 3,
        },
        "is_merge": bool(extra_parents) if is_merge is None else is_merge,
    }
    if extra_parents:
        details["parent_shas"] = (
            [parent, *extra_parents] if parent else list(extra_parents)
        )
    return {
        "event_id": event_id,
        "session_id": session_id,
        "event_type": "commit_created",
        "relative_path": ".",
        "git_branch": "main",
        "commit_sha": sha,
        "parent_sha": parent,
        "occurred_at": occurred_at,
        "details": details,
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


# ---------------------------------------------------------------------------
# Regression tests: file activity vs. code origin (Issue 1)
# ---------------------------------------------------------------------------


def _finding_statements(findings):
    return " ".join(finding["statement"] for finding in findings)


def test_file_activity_is_confirmed_without_establishing_code_origin(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    start = "5" * 40
    editor = create_session(client, headers, repo="acme/edit", start=start)
    submit_events(
        client,
        headers,
        editor["id"],
        [
            file_event(
                editor["id"],
                event_id="evt-edit-0001",
                path="src/app.py",
                commit_sha=None,
            )
        ],
    )
    committer = create_session(client, headers, repo="acme/commit", start=SHA0)
    submit_events(
        client,
        headers,
        committer["id"],
        [
            commit_event(
                committer["id"],
                event_id="evt-commit-0001",
                sha=SHA1,
                parent=SHA0,
                changed_paths=[{"path": "src/app.py", "change_type": "modified"}],
            )
        ],
    )

    result = investigate(
        client, headers, {"investigation_type": "file", "file_path": "src/app.py"}
    )
    origins = {
        item["session"]["id"]: item for item in result["development_origin"]["sessions"]
    }
    editor_origin = origins[editor["id"]]
    committer_origin = origins[committer["id"]]
    # Confirmed file activity, but only a probable origin candidate.
    assert editor_origin["file_activity_confirmed"] is True
    assert editor_origin["certainty"] == "probable"
    assert editor_origin["code_introduction_established"] is False
    assert any(
        basis["basis"] == "file_activity_path_match"
        and basis["establishes"] == "file_activity"
        and basis["certainty"] == "confirmed"
        and basis["evidence_event_ids"] == ["evt-edit-0001"]
        for basis in editor_origin["correlation_basis"]
    )
    assert not any(
        basis["establishes"] == "commit_link"
        for basis in editor_origin["correlation_basis"]
    )
    # Directly recorded commit-to-session relationship is confirmed.
    assert committer_origin["certainty"] == "confirmed"
    assert any(
        basis["basis"] == "commit_created_event"
        and basis["establishes"] == "commit_link"
        and basis["certainty"] == "confirmed"
        and basis["evidence_event_ids"] == ["evt-commit-0001"]
        for basis in committer_origin["correlation_basis"]
    )
    gap_codes = {gap["code"] for gap in result["evidence_gaps"]}
    assert {"code_introduction_unavailable", "diff_content_unavailable"} <= gap_codes

    confirmed = _finding_statements(result["conclusion"]["confirmed_findings"])
    probable = _finding_statements(result["conclusion"]["probable_correlations"])
    editor_short = editor["id"][:8]
    assert (
        f"Development session {editor_short} recorded confirmed file activity"
        in confirmed
    )
    assert "does not establish code introduction" in confirmed
    assert (
        f"Development session {editor_short} is a probable origin candidate" in probable
    )
    assert (
        f"Development session {editor_short} is linked to relevant commit evidence"
        not in confirmed
    )
    assert "introduced the bug" not in confirmed

    graph = result["graph"]
    nodes = {node["node_id"]: node for node in graph["nodes"]}
    assert nodes[f"session:{editor['id']}"]["certainty"] == "probable"
    assert (
        nodes[f"session:{editor['id']}"]["attributes"]["file_activity_confirmed"]
        is True
    )
    assert (
        nodes[f"session:{editor['id']}"]["attributes"]["code_introduction_established"]
        is False
    )
    edges = {
        (edge["source"], edge["target"], edge["relationship"]): edge
        for edge in graph["edges"]
    }
    assert (
        f"commit:{SHA1}",
        f"session:{committer['id']}",
        "linked_to_session",
    ) in edges
    assert (
        f"commit:{SHA1}",
        f"session:{editor['id']}",
        "linked_to_session",
    ) not in edges


def test_direct_commit_session_link_is_confirmed(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    session = seed_session(client, headers)
    result = investigate(
        client, headers, {"investigation_type": "commit", "commit_sha": SHA1}
    )
    commit = result["overview"]["relevant_commits"][0]
    assert commit["certainty"] == "confirmed"
    assert commit["evidence_status"] == "independently_recorded"
    origin = result["development_origin"]["sessions"][0]
    assert origin["session"]["id"] == session["id"]
    assert origin["certainty"] == "confirmed"
    assert origin["code_introduction_established"] is False
    assert any(
        basis["basis"] == "commit_created_event"
        and basis["establishes"] == "commit_link"
        and basis["certainty"] == "confirmed"
        for basis in origin["correlation_basis"]
    )
    assert result["development_origin"]["linkage_status"] == "linked_confirmed"


def test_file_activity_only_session_is_probable_origin_not_confirmed(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    session = create_session(client, headers, start="5" * 40)
    submit_events(
        client,
        headers,
        session["id"],
        [file_event(session["id"], event_id="evt-only-file", commit_sha=None)],
    )
    result = investigate(
        client, headers, {"investigation_type": "file", "file_path": "src/app.py"}
    )
    assert result["development_origin"]["linkage_status"] == "linked_probable"
    origin = result["development_origin"]["sessions"][0]
    assert origin["certainty"] == "probable"
    assert origin["file_activity_confirmed"] is True
    gap_codes = {gap["code"] for gap in result["evidence_gaps"]}
    assert "probable_origin_only" in gap_codes
    assert "code_introduction_unavailable" in gap_codes
    assert "missing_commit_evidence_for_file" in gap_codes
    assert result["overview"]["relevant_commits"] == []
    confirmed = _finding_statements(result["conclusion"]["confirmed_findings"])
    probable = _finding_statements(result["conclusion"]["probable_correlations"])
    assert "recorded confirmed file activity" in confirmed
    assert "does not establish code introduction" in confirmed
    assert "probable origin candidate only" in probable


def test_shared_file_activity_across_sessions_does_not_select_origin(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    first = create_session(client, headers, repo="acme/one", start="5" * 40)
    submit_events(
        client,
        headers,
        first["id"],
        [file_event(first["id"], event_id="evt-one-file", commit_sha=None)],
    )
    second = create_session(client, headers, repo="acme/two", start="6" * 40)
    submit_events(
        client,
        headers,
        second["id"],
        [file_event(second["id"], event_id="evt-two-file", commit_sha=None)],
    )
    result = investigate(
        client, headers, {"investigation_type": "file", "file_path": "src/app.py"}
    )
    origins = result["development_origin"]["sessions"]
    assert {item["session"]["id"] for item in origins} == {first["id"], second["id"]}
    assert all(item["certainty"] == "probable" for item in origins)
    assert all(item["file_activity_confirmed"] is True for item in origins)
    assert result["development_origin"]["linkage_status"] == "linked_probable"
    confirmed = _finding_statements(result["conclusion"]["confirmed_findings"])
    assert "is linked to relevant commit evidence" not in confirmed
    assert "introduced" not in confirmed.replace(
        "does not establish code introduction", ""
    )


def test_timestamp_proximity_never_establishes_origin(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    seed_session(client, headers, repo="acme/passport")
    # Same time window as the linked session, but a different file and no
    # commit or path evidence connecting it to the investigation.
    bystander = create_session(client, headers, repo="acme/other", start="7" * 40)
    submit_events(
        client,
        headers,
        bystander["id"],
        [
            file_event(
                bystander["id"],
                event_id="evt-bystander",
                path="unrelated/other.py",
                commit_sha=None,
                occurred_at="2026-12-29T10:00:00Z",
            )
        ],
    )
    result = investigate(
        client, headers, {"investigation_type": "commit", "commit_sha": SHA1}
    )
    session_ids = [
        item["session"]["id"] for item in result["development_origin"]["sessions"]
    ]
    assert bystander["id"] not in session_ids
    assert len(session_ids) == 1


def test_missing_code_introduction_evidence_reported(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    seed_session(client, headers)
    result = investigate(
        client, headers, {"investigation_type": "commit", "commit_sha": SHA1}
    )
    gaps = {gap["code"]: gap for gap in result["evidence_gaps"]}
    assert "code_introduction_unavailable" in gaps
    assert (
        "line-level code-introduction evidence is unavailable"
        in gaps["code_introduction_unavailable"]["message"].lower()
    )
    assert "diff_content_unavailable" in gaps
    assert any(
        "code-introduction evidence is unavailable" in question.lower()
        for question in result["conclusion"]["unresolved_questions"]
    )
    assert (
        result["development_origin"]["sessions"][0]["code_introduction_established"]
        is False
    )


# ---------------------------------------------------------------------------
# Regression tests: explicit file path in bug descriptions (Issue 2)
# ---------------------------------------------------------------------------


def _bug_session(client, headers, *, repo="acme/passport"):
    session = create_session(client, headers, repo=repo, start=SHA0)
    submit_events(
        client,
        headers,
        session["id"],
        [
            file_event(session["id"], commit_sha=SHA1),
            commit_event(
                session["id"],
                event_id="evt-commit-0001",
                sha=SHA1,
                parent=SHA0,
                changed_paths=[
                    {"path": "src/app.py", "change_type": "modified"},
                    {"path": "src/util.py", "change_type": "created"},
                ],
            ),
        ],
    )
    return session


def test_bug_description_explicit_file_path_matches_and_correlates(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    session = _bug_session(client, headers)
    result = investigate(
        client,
        headers,
        {
            "investigation_type": "bug_description",
            "bug_description": "Login fails while parsing the session token",
            "file_path": "src/app.py",
        },
    )
    assert result["input"]["file_path"] == "src/app.py"
    assert result["input"]["extracted_path_hints"] == []
    affected = {item["path"]: item for item in result["overview"]["affected_files"]}
    assert "src/app.py" in affected
    assert "explicit_file_path" in affected["src/app.py"]["matched_by"]
    commit = next(
        item
        for item in result["overview"]["relevant_commits"]
        if item["commit_sha"] == SHA1
    )
    assert commit["relation"] == "changed_file"
    assert commit["certainty"] == "confirmed"
    assert commit["basis"] == "explicit_file_path_changed_path_match"
    origin = result["development_origin"]["sessions"][0]
    assert origin["session"]["id"] == session["id"]
    assert origin["file_activity_confirmed"] is True
    assert any(
        basis["basis"] == "path_activity_match"
        and basis["establishes"] == "file_activity"
        and basis["certainty"] == "confirmed"
        for basis in origin["correlation_basis"]
    )
    assert any(
        "explicit file path matches recorded evidence" in question
        for question in result["conclusion"]["unresolved_questions"]
    )
    assert "introduced the bug" not in _finding_statements(
        result["conclusion"]["confirmed_findings"]
    )


def test_bug_description_explicit_path_outranks_keyword_match(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    _bug_session(client, headers, repo="acme/app")
    keyword_session = create_session(client, headers, repo="acme/widgets", start=SHA0)
    submit_events(
        client,
        headers,
        keyword_session["id"],
        [
            file_event(
                keyword_session["id"],
                event_id="evt-widget-file",
                path="src/widget_parser.py",
                commit_sha=SHA2,
            ),
            commit_event(
                keyword_session["id"],
                event_id="evt-widget-commit",
                sha=SHA2,
                parent=SHA0,
                changed_paths=[
                    {"path": "src/widget_parser.py", "change_type": "modified"}
                ],
            ),
        ],
    )
    result = investigate(
        client,
        headers,
        {
            "investigation_type": "bug_description",
            "bug_description": "The widget parser crashes",
            "file_path": "src/app.py",
        },
    )
    affected_paths = [item["path"] for item in result["overview"]["affected_files"]]
    assert affected_paths[0] == "src/app.py"
    affected = {item["path"]: item for item in result["overview"]["affected_files"]}
    assert affected["src/app.py"]["matched_by"][0] == "explicit_file_path"
    assert "keyword_token_match" in affected["src/widget_parser.py"]["matched_by"]
    commits = {
        item["commit_sha"]: item for item in result["overview"]["relevant_commits"]
    }
    assert commits[SHA1]["relation"] == "changed_file"
    assert commits[SHA1]["certainty"] == "confirmed"
    assert commits[SHA1]["basis"] == "explicit_file_path_changed_path_match"
    assert commits[SHA2]["relation"] == "keyword_match"
    assert commits[SHA2]["certainty"] == "probable"
    assert commits[SHA2]["basis"] == "keyword_matched_commit_changed_path"


def test_bug_description_explicit_path_without_evidence_reports_gap(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    _bug_session(client, headers)
    result = investigate(
        client,
        headers,
        {
            "investigation_type": "bug_description",
            "bug_description": "Completely unrelated qqqzzz failure",
            "file_path": "src/does_not_exist.py",
        },
    )
    gap_codes = {gap["code"] for gap in result["evidence_gaps"]}
    assert "explicit_file_path_not_found" in gap_codes
    affected_paths = [item["path"] for item in result["overview"]["affected_files"]]
    assert "src/does_not_exist.py" not in affected_paths
    assert result["conclusion"]["confirmed_findings"] == []
    assert result["conclusion"]["unresolved_questions"]


# ---------------------------------------------------------------------------
# Regression tests: artifact-to-session graph relationships (Issue 3)
# ---------------------------------------------------------------------------


def _submit_passport(client, headers, session_id, title):
    pause_session(client, headers, session_id)
    created = client.post(
        "/api/development-passports",
        headers=headers,
        json={"title": title, "session_ids": [session_id]},
    )
    assert created.status_code == 201, created.text
    passport = created.json()["data"]
    submitted = client.post(
        f"/api/development-passports/{passport['id']}/submit", headers=headers
    )
    assert submitted.status_code == 200, submitted.text
    return passport, submitted.json()["data"]["artifact_id"]


def test_artifact_graph_edges_only_follow_recorded_session_links(client):
    owner_token = make_user(client, "owner@example.com", "owner")
    reviewer_token = make_user(client, "reviewer@example.com", "reviewer", "reviewer")
    headers = auth(owner_token)
    reviewer_headers = auth(reviewer_token)
    client.app.state.provenance_service = StubProvenanceService()

    session_a = create_session(client, headers, repo="acme/a", start=SHA0)
    submit_events(
        client,
        headers,
        session_a["id"],
        [
            file_event(session_a["id"], event_id="evt-a-file", commit_sha=SHA1),
            commit_event(
                session_a["id"],
                event_id="evt-a-commit",
                sha=SHA1,
                parent=SHA0,
                changed_paths=[{"path": "src/app.py", "change_type": "modified"}],
            ),
        ],
    )
    passport_a, artifact_a = _submit_passport(
        client, headers, session_a["id"], "Passport A"
    )

    session_b = create_session(client, headers, repo="acme/b", start="8" * 40)
    submit_events(
        client,
        headers,
        session_b["id"],
        [
            file_event(session_b["id"], event_id="evt-b-file", commit_sha=SHA2),
            commit_event(
                session_b["id"],
                event_id="evt-b-commit",
                sha=SHA2,
                parent="8" * 40,
                changed_paths=[{"path": "src/app.py", "change_type": "modified"}],
            ),
        ],
    )
    passport_b, artifact_b = _submit_passport(
        client, headers, session_b["id"], "Passport B"
    )

    assert (
        client.post(
            f"/api/artifacts/{artifact_a}/approve",
            headers=reviewer_headers,
            json={"reason": "evidence coherent"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/artifacts/{artifact_a}/attest", headers=headers, json={}
        ).status_code
        == 201
    )

    result = investigate(
        client, headers, {"investigation_type": "file", "file_path": "src/app.py"}
    )
    artifacts = {item["artifact_id"]: item for item in result["review"]["artifacts"]}
    assert set(artifacts) == {artifact_a, artifact_b}
    assert artifacts[artifact_a]["linked_session_ids"] == [session_a["id"]]
    assert artifacts[artifact_b]["linked_session_ids"] == [session_b["id"]]

    nodes = {node["node_id"]: node for node in result["graph"]["nodes"]}
    edges = {
        (edge["source"], edge["target"], edge["relationship"]): edge
        for edge in result["graph"]["edges"]
    }
    # Each artifact connects only to its own session.
    assert (
        f"session:{session_a['id']}",
        f"artifact:{artifact_a}",
        "linked_artifact",
    ) in edges
    assert (
        edges[
            (f"session:{session_a['id']}", f"artifact:{artifact_a}", "linked_artifact")
        ]["basis"]
        == "development_passport_session_ids"
    )
    assert (
        f"session:{session_b['id']}",
        f"artifact:{artifact_b}",
        "linked_artifact",
    ) in edges
    assert (
        f"session:{session_a['id']}",
        f"artifact:{artifact_b}",
        "linked_artifact",
    ) not in edges
    assert (
        f"session:{session_b['id']}",
        f"artifact:{artifact_a}",
        "linked_artifact",
    ) not in edges
    # Passport, reviewer decision and owner attestation edges remain intact.
    assert (
        f"passport:{passport_a['id']}",
        f"artifact:{artifact_a}",
        "submitted_as_artifact",
    ) in edges
    assert (
        f"passport:{passport_b['id']}",
        f"artifact:{artifact_b}",
        "submitted_as_artifact",
    ) in edges
    assert (
        f"passport:{passport_a['id']}",
        f"artifact:{artifact_b}",
        "submitted_as_artifact",
    ) not in edges
    artifact_a_node = f"artifact:{artifact_a}"
    assert any(
        source == artifact_a_node and relationship == "reviewed_by"
        for source, _, relationship in edges
    )
    assert any(
        source == artifact_a_node and relationship == "attested_by_owner"
        for source, _, relationship in edges
    )
    record_a = artifacts[artifact_a]
    assert record_a["reviewer_approval_status"] == "approved"
    assert record_a["owner_attestation_status"] == "attested"
    assert f"passport:{passport_a['id']}" in nodes


# ---------------------------------------------------------------------------
# Regression tests: parent-only commit reference resolution (Issue 4)
# ---------------------------------------------------------------------------


def test_parent_only_sha_resolves_as_parent_reference(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    session = create_session(client, headers, start="9" * 40)
    submit_events(
        client,
        headers,
        session["id"],
        [
            commit_event(
                session["id"],
                event_id="evt-commit-child",
                sha=SHA1,
                parent=SHA0,
            )
        ],
    )
    result = investigate(
        client, headers, {"investigation_type": "commit", "commit_sha": SHA0}
    )
    assert result["input"]["resolved_commit_sha"] == SHA0
    assert result["input"]["commit_resolution_kind"] == "parent_reference"
    commit = next(
        item
        for item in result["overview"]["relevant_commits"]
        if item["commit_sha"] == SHA0
    )
    assert commit["certainty"] == "probable"
    assert commit["evidence_status"] == "parent_reference"
    assert commit["basis"] == "parent_commit_reference_only"
    assert commit["parent_reference_child_shas"] == [SHA1]
    assert commit["parent_reference_event_ids"] == ["evt-commit-child"]
    assert "evt-commit-child" in commit["evidence_event_ids"]
    assert result["code_changes"] == []
    gap_codes = {gap["code"] for gap in result["evidence_gaps"]}
    assert "parent_only_commit_reference" in gap_codes
    # It can never become a confirmed originating commit or confirmed origin.
    assert not any(
        item["certainty"] == "confirmed" and item["relation"] == "requested"
        for item in result["overview"]["relevant_commits"]
    )
    for origin in result["development_origin"]["sessions"]:
        assert origin["certainty"] == "probable"
        assert not any(
            basis["establishes"] == "commit_link"
            for basis in origin["correlation_basis"]
        )
    assert "is linked to relevant commit evidence" not in _finding_statements(
        result["conclusion"]["confirmed_findings"]
    )


def test_event_referenced_commit_is_distinguished_from_recorded_commit(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    session = create_session(client, headers, start="9" * 40)
    submit_events(
        client,
        headers,
        session["id"],
        [
            file_event(
                session["id"],
                event_id="evt-file-ref",
                commit_sha=SHA2,
            )
        ],
    )
    result = investigate(
        client, headers, {"investigation_type": "commit", "commit_sha": SHA2}
    )
    assert result["input"]["commit_resolution_kind"] == "event_referenced"
    commit = result["overview"]["relevant_commits"][0]
    assert commit["certainty"] == "probable"
    assert commit["evidence_status"] == "event_referenced"
    assert commit["basis"] == "commit_referenced_by_event_evidence"
    gap_codes = {gap["code"] for gap in result["evidence_gaps"]}
    assert "event_referenced_commit_only" in gap_codes
    origin = result["development_origin"]["sessions"][0]
    assert any(
        basis["basis"] == "event_commit_reference"
        and basis["establishes"] == "commit_link"
        and basis["evidence_event_ids"] == ["evt-file-ref"]
        for basis in origin["correlation_basis"]
    )


def test_ambiguous_commit_prefix_remains_unresolved(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    prefix = "abc1234"
    sha_one = prefix + "0" * 33
    sha_two = prefix + "1" * 33
    first = create_session(client, headers, repo="acme/one", start="9" * 40)
    submit_events(
        client,
        headers,
        first["id"],
        [
            commit_event(
                first["id"], event_id="evt-ambig-one", sha=sha_one, parent="9" * 40
            )
        ],
    )
    second = create_session(client, headers, repo="acme/two", start="9" * 40)
    submit_events(
        client,
        headers,
        second["id"],
        [
            commit_event(
                second["id"], event_id="evt-ambig-two", sha=sha_two, parent="9" * 40
            )
        ],
    )
    result = investigate(
        client, headers, {"investigation_type": "commit", "commit_sha": prefix}
    )
    assert result["input"]["resolved_commit_sha"] is None
    assert result["input"]["commit_resolution_kind"] is None
    assert {gap["code"] for gap in result["evidence_gaps"]} >= {"ambiguous_commit_sha"}
    assert all(
        item["certainty"] == "unknown"
        for item in result["overview"]["relevant_commits"]
    )
    assert result["development_origin"]["linkage_status"] == "not_linked"
    assert result["conclusion"]["confirmed_findings"] == []


def test_regression_parent_reference_endpoint_is_not_a_commit_record(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    start = "9" * 40
    session_one = create_session(client, headers, start=start)
    submit_events(
        client,
        headers,
        session_one["id"],
        [
            commit_event(
                session_one["id"], event_id="evt-commit-c1", sha=SHA1, parent=SHA0
            )
        ],
    )
    pause_session(client, headers, session_one["id"])
    session_two = create_session(client, headers, start=SHA1)
    submit_events(
        client,
        headers,
        session_two["id"],
        [
            commit_event(
                session_two["id"], event_id="evt-commit-c2", sha=SHA2, parent=SHA1
            )
        ],
    )
    # Base SHA0 exists only as a parent reference.
    result = investigate(
        client,
        headers,
        {
            "investigation_type": "regression",
            "base_commit": SHA0,
            "head_commit": SHA2,
        },
    )
    assert result["input"]["resolved_base_commit"] == SHA0
    assert result["input"]["base_resolution_kind"] == "parent_reference"
    assert result["input"]["head_resolution_kind"] == "independently_recorded"
    gap_codes = {gap["code"] for gap in result["evidence_gaps"]}
    assert "parent_only_commit_reference" in gap_codes
    range_commits = [
        item
        for item in result["overview"]["relevant_commits"]
        if item["relation"] == "regression_range"
    ]
    assert [item["commit_sha"] for item in range_commits] == [SHA1, SHA2]
    assert all(item["certainty"] == "confirmed" for item in range_commits)
    assert all(
        item["evidence_status"] == "independently_recorded" for item in range_commits
    )

    # A parent-only head cannot establish a regression range.
    broken = investigate(
        client,
        headers,
        {
            "investigation_type": "regression",
            "base_commit": start,
            "head_commit": SHA0,
        },
    )
    broken_gaps = {gap["code"] for gap in broken["evidence_gaps"]}
    assert "insufficient_ancestry_evidence" in broken_gaps
    assert "parent_only_commit_reference" in broken_gaps
    assert not any(
        item["relation"] == "regression_range"
        for item in broken["overview"]["relevant_commits"]
    )
    head_record = next(
        item
        for item in broken["overview"]["relevant_commits"]
        if item["commit_sha"] == SHA0
    )
    assert head_record["certainty"] == "probable"
    assert head_record["evidence_status"] == "parent_reference"


# ---------------------------------------------------------------------------
# Merge-aware regression analysis and evidence-safe commit attribution
# ---------------------------------------------------------------------------

MB = "a1" * 20
MA1 = "a2" * 20
MA2 = "a3" * 20
MC = "a4" * 20
MM = "a5" * 20
MH = "a6" * 20
MOTHER = "a7" * 20


def _commit_session(
    client,
    headers,
    sha,
    parent,
    *,
    extra_parents=None,
    changed_paths=None,
    event_id=None,
    repo=None,
    occurred_at="2026-12-29T10:00:00Z",
):
    session = create_session(
        client,
        headers,
        repo=repo or f"acme/{sha[:10]}",
        start=parent or sha,
    )
    submit_events(
        client,
        headers,
        session["id"],
        [
            commit_event(
                session["id"],
                event_id=event_id or f"evt-{sha[:12]}",
                sha=sha,
                parent=parent,
                extra_parents=extra_parents,
                changed_paths=changed_paths
                or [{"path": f"src/{sha[:10]}.py", "change_type": "modified"}],
                occurred_at=occurred_at,
            )
        ],
    )
    return session


def _merge_history(client, headers):
    """BASE root -> A1 -> A2 --\\
    BASE -> C --------------- M -> HEAD, where M has parents A2 and C."""
    _commit_session(client, headers, MB, None, event_id="evt-base-0001")
    _commit_session(client, headers, MA1, MB, event_id="evt-a1-0001")
    _commit_session(client, headers, MA2, MA1, event_id="evt-a2-0001")
    _commit_session(client, headers, MC, MB, event_id="evt-c-0001")
    _commit_session(
        client,
        headers,
        MM,
        MA2,
        extra_parents=[MC],
        event_id="evt-merge-0001",
    )
    _commit_session(client, headers, MH, MM, event_id="evt-head-0001")


def _regression_commit_shas(result):
    return [
        item["commit_sha"]
        for item in result["overview"]["relevant_commits"]
        if item["relation"] == "regression_range"
    ]


def test_regression_merge_commit_includes_both_parent_branches(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    _merge_history(client, headers)
    result = investigate(
        client,
        headers,
        {"investigation_type": "regression", "base_commit": MB, "head_commit": MH},
    )
    assert _regression_commit_shas(result) == sorted([MA1, MA2, MC, MM, MH])
    assert result["overview"]["regression_range_complete"] is True
    assert result["overview"]["regression_incomplete_reasons"] == []
    commits = {
        item["commit_sha"]: item for item in result["overview"]["relevant_commits"]
    }
    assert commits[MM]["is_merge"] is True
    assert commits[MM]["parent_shas"] == sorted([MA2, MC])
    assert all(
        commits[sha]["certainty"] == "confirmed"
        and commits[sha]["evidence_status"] == "independently_recorded"
        for sha in (MA1, MA2, MC, MM, MH)
    )
    assert MB not in _regression_commit_shas(result)
    assert "incomplete_ancestry_evidence" not in {
        gap["code"] for gap in result["evidence_gaps"]
    }


def test_regression_base_on_first_parent_chain(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    _merge_history(client, headers)
    result = investigate(
        client,
        headers,
        {"investigation_type": "regression", "base_commit": MA1, "head_commit": MH},
    )
    assert _regression_commit_shas(result) == sorted([MA2, MC, MM, MH])
    assert MA1 not in _regression_commit_shas(result)
    assert MB not in _regression_commit_shas(result)
    assert result["overview"]["regression_range_complete"] is True


def test_regression_base_on_second_parent_chain(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    _merge_history(client, headers)
    result = investigate(
        client,
        headers,
        {"investigation_type": "regression", "base_commit": MC, "head_commit": MH},
    )
    assert _regression_commit_shas(result) == sorted([MA1, MA2, MM, MH])
    assert MC not in _regression_commit_shas(result)
    assert MB not in _regression_commit_shas(result)
    assert result["overview"]["regression_range_complete"] is True


def test_regression_unrelated_histories_not_fabricated(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    base_root = _commit_session(client, headers, MB, None, event_id="evt-base-0001")
    head_root = _commit_session(
        client, headers, MOTHER, None, event_id="evt-other-root"
    )
    head_child = "a8" * 20
    _commit_session(client, headers, head_child, MOTHER, event_id="evt-other-child")
    assert base_root["id"] != head_root["id"]
    result = investigate(
        client,
        headers,
        {
            "investigation_type": "regression",
            "base_commit": MB,
            "head_commit": head_child,
        },
    )
    gap_codes = {gap["code"] for gap in result["evidence_gaps"]}
    assert "insufficient_ancestry_evidence" in gap_codes
    assert _regression_commit_shas(result) == []
    assert result["overview"]["regression_range_complete"] is False
    assert result["overview"]["regression_incomplete_reasons"]


def test_regression_missing_parent_evidence_is_reported_as_incomplete(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    missing_parent = "a9" * 20
    _commit_session(client, headers, MB, None, event_id="evt-base-0001")
    _commit_session(
        client,
        headers,
        MA1,
        MB,
        extra_parents=[missing_parent],
        event_id="evt-merge-missing",
    )
    _commit_session(client, headers, MH, MA1, event_id="evt-head-0001")
    result = investigate(
        client,
        headers,
        {"investigation_type": "regression", "base_commit": MB, "head_commit": MH},
    )
    gap_codes = {gap["code"] for gap in result["evidence_gaps"]}
    assert "incomplete_ancestry_evidence" in gap_codes
    assert result["overview"]["regression_range_complete"] is False
    reasons = " ".join(result["overview"]["regression_incomplete_reasons"])
    assert missing_parent[:10] in reasons
    assert "incomplete" in reasons.lower()
    # The partial range is returned explicitly, with the missing parent kept as
    # a parent reference rather than an independently recorded commit.
    shas = _regression_commit_shas(result)
    assert MA1 in shas
    assert MH in shas
    assert missing_parent in shas
    commits = {
        item["commit_sha"]: item for item in result["overview"]["relevant_commits"]
    }
    assert commits[missing_parent]["certainty"] == "probable"
    assert commits[missing_parent]["evidence_status"] == "parent_reference"
    assert "parent_only_commit_reference" in gap_codes


def test_regression_depth_limit_is_not_silently_complete(client, monkeypatch):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    _commit_session(client, headers, MB, None, event_id="evt-base-0001")
    _commit_session(client, headers, MA1, MB, event_id="evt-a1-0001")
    _commit_session(client, headers, MA2, MA1, event_id="evt-a2-0001")
    _commit_session(client, headers, MH, MA2, event_id="evt-head-0001")
    monkeypatch.setattr(investigation_service, "_MAX_ANCESTOR_DEPTH", 1)
    result = investigate(
        client,
        headers,
        {"investigation_type": "regression", "base_commit": MB, "head_commit": MH},
    )
    assert result["overview"]["regression_range_complete"] is False
    reasons = " ".join(result["overview"]["regression_incomplete_reasons"])
    assert "depth limit" in reasons.lower()
    assert "incomplete_ancestry_evidence" in {
        gap["code"] for gap in result["evidence_gaps"]
    }


def test_regression_results_are_deterministic_across_insertion_order(client):
    first_token = make_user(client, "first@example.com", "first")
    second_token = make_user(client, "second@example.com", "second")
    first_headers = auth(first_token)
    second_headers = auth(second_token)

    _merge_history(client, first_headers)

    # Same evidence, opposite insertion order, for the second account.
    events = [
        (MH, MM, None, "evt-head-0001"),
        (MM, MA2, [MC], "evt-merge-0001"),
        (MC, MB, None, "evt-c-0001"),
        (MA2, MA1, None, "evt-a2-0001"),
        (MA1, MB, None, "evt-a1-0001"),
        (MB, None, None, "evt-base-0001"),
    ]
    for sha, parent, extra, event_id in events:
        _commit_session(
            client,
            second_headers,
            sha,
            parent,
            extra_parents=extra,
            event_id=event_id,
            repo=f"acme/rev-{sha[:8]}",
        )

    first = investigate(
        client,
        first_headers,
        {"investigation_type": "regression", "base_commit": MB, "head_commit": MH},
    )
    second = investigate(
        client,
        second_headers,
        {"investigation_type": "regression", "base_commit": MB, "head_commit": MH},
    )
    first_shas = _regression_commit_shas(first)
    second_shas = _regression_commit_shas(second)
    assert first_shas == second_shas == sorted([MA1, MA2, MC, MM, MH])
    assert first["overview"]["regression_range_complete"] is True
    assert second["overview"]["regression_range_complete"] is True


# --- Evidence-safe commit attribution (Issue 2) ----------------------------


def test_bug_file_activity_with_commit_reference_is_not_confirmed_changed_file(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    session = create_session(client, headers, start=SHA0)
    submit_events(
        client,
        headers,
        session["id"],
        [
            file_event(
                session["id"],
                event_id="evt-file-0001",
                path="src/app.py",
                commit_sha=SHA1,
            ),
            commit_event(
                session["id"],
                event_id="evt-commit-0001",
                sha=SHA1,
                parent=SHA0,
                changed_paths=[{"path": "src/other.py", "change_type": "modified"}],
            ),
        ],
    )
    result = investigate(
        client,
        headers,
        {
            "investigation_type": "bug_description",
            "bug_description": "Application fails while processing a request",
            "file_path": "src/app.py",
        },
    )
    commit = next(
        item
        for item in result["overview"]["relevant_commits"]
        if item["commit_sha"] == SHA1
    )
    assert commit["relation"] == "file_activity_reference"
    assert commit["certainty"] == "probable"
    assert commit["basis"] == "file_activity_commit_reference"
    assert commit["evidence_status"] == "independently_recorded"
    assert "evt-file-0001" in commit["evidence_event_ids"]
    assert not any(
        change["commit_sha"] == SHA1 and change["path"] == "src/app.py"
        for change in result["code_changes"]
    )
    assert result["code_changes"] == []
    # File activity remains confirmed and keeps the session link.
    affected = {item["path"]: item for item in result["overview"]["affected_files"]}
    assert "evt-file-0001" in affected["src/app.py"]["evidence_event_ids"]
    origin = result["development_origin"]["sessions"][0]
    assert origin["session"]["id"] == session["id"]
    assert origin["file_activity_confirmed"] is True
    assert any(
        basis["basis"] == "path_activity_match"
        and basis["establishes"] == "file_activity"
        and basis["evidence_event_ids"] == ["evt-file-0001"]
        for basis in origin["correlation_basis"]
    )
    assert origin["certainty"] == "probable"
    gap_codes = {gap["code"] for gap in result["evidence_gaps"]}
    assert "commit_file_relationship_unverified" in gap_codes
    confirmed = _finding_statements(result["conclusion"]["confirmed_findings"])
    assert "recorded confirmed file activity" in confirmed
    assert "changed:" not in confirmed
    assert "introduced the bug" not in confirmed
    assert any(
        "potentially related" in finding["statement"]
        for finding in result["conclusion"]["probable_correlations"]
    )
    # Graph never links the commit to the file without recorded changed-path evidence.
    edges = {
        (edge["source"], edge["target"], edge["relationship"])
        for edge in result["graph"]["edges"]
    }
    assert (f"commit:{SHA1}", "file:src/app.py", "changes_file") not in edges
    commit_node = next(
        node for node in result["graph"]["nodes"] if node["node_id"] == f"commit:{SHA1}"
    )
    assert commit_node["attributes"]["relation"] == "file_activity_reference"
    assert commit_node["certainty"] == "probable"


def test_bug_commit_with_recorded_changed_path_is_confirmed(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    session = _bug_session(client, headers)
    result = investigate(
        client,
        headers,
        {
            "investigation_type": "bug_description",
            "bug_description": "Application fails while processing a request",
            "file_path": "src/app.py",
        },
    )
    commit = next(
        item
        for item in result["overview"]["relevant_commits"]
        if item["commit_sha"] == SHA1
    )
    assert commit["relation"] == "changed_file"
    assert commit["certainty"] == "confirmed"
    assert commit["basis"] == "explicit_file_path_changed_path_match"
    assert any(
        change["commit_sha"] == SHA1
        and change["path"] == "src/app.py"
        and change["certainty"] == "confirmed"
        for change in result["code_changes"]
    )
    assert "commit_file_relationship_unverified" not in {
        gap["code"] for gap in result["evidence_gaps"]
    }
    origin = result["development_origin"]["sessions"][0]
    assert origin["session"]["id"] == session["id"]
    assert origin["certainty"] == "confirmed"


def test_event_referenced_commit_only_stays_event_referenced(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    session = create_session(client, headers, start=SHA0)
    submit_events(
        client,
        headers,
        session["id"],
        [
            file_event(
                session["id"],
                event_id="evt-file-ref",
                path="src/app.py",
                commit_sha=SHA2,
            )
        ],
    )
    result = investigate(
        client,
        headers,
        {
            "investigation_type": "bug_description",
            "bug_description": "Application fails while processing a request",
            "file_path": "src/app.py",
        },
    )
    commit = next(
        item
        for item in result["overview"]["relevant_commits"]
        if item["commit_sha"] == SHA2
    )
    assert commit["certainty"] == "probable"
    assert commit["evidence_status"] == "event_referenced"
    assert commit["relation"] == "file_activity_reference"
    assert commit["basis"] == "file_activity_commit_reference"
    assert result["code_changes"] == []
    gap_codes = {gap["code"] for gap in result["evidence_gaps"]}
    assert "event_referenced_commit_only" in gap_codes
    confirmed = _finding_statements(result["conclusion"]["confirmed_findings"])
    assert "changed:" not in confirmed
    assert not any(
        item["certainty"] == "confirmed"
        for item in result["overview"]["relevant_commits"]
    )


def test_recorded_rename_establishes_alias_relationship_only_when_recorded(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    session = create_session(client, headers, start=SHA0)
    submit_events(
        client,
        headers,
        session["id"],
        [
            commit_event(
                session["id"],
                event_id="evt-rename-commit",
                sha=SHA1,
                parent=SHA0,
                changed_paths=[
                    {
                        "path": "src/new_name.py",
                        "change_type": "renamed",
                        "previous_path": "src/old_name.py",
                    }
                ],
            )
        ],
    )
    file_result = investigate(
        client,
        headers,
        {"investigation_type": "file", "file_path": "src/old_name.py"},
    )
    commit = next(
        item
        for item in file_result["overview"]["relevant_commits"]
        if item["commit_sha"] == SHA1
    )
    assert commit["relation"] == "changed_file"
    assert commit["certainty"] == "confirmed"
    assert any(
        region["path"] == "src/new_name.py"
        and region["previous_path"] == "src/old_name.py"
        and region["change_type"] == "renamed"
        and region["certainty"] == "confirmed"
        for region in file_result["code_changes"]
    )

    # A file activity event for an unrelated path that references a recorded
    # commit whose changed paths do not establish that path is not confirmed.
    other_session = create_session(client, headers, repo="acme/other", start=SHA0)
    submit_events(
        client,
        headers,
        other_session["id"],
        [
            file_event(
                other_session["id"],
                event_id="evt-unrelated-file",
                path="src/legacy.py",
                commit_sha=SHA2,
            ),
            commit_event(
                other_session["id"],
                event_id="evt-unrelated-commit",
                sha=SHA2,
                parent=SHA0,
                changed_paths=[{"path": "src/new_name.py", "change_type": "modified"}],
            ),
        ],
    )
    bug_result = investigate(
        client,
        headers,
        {
            "investigation_type": "bug_description",
            "bug_description": "Legacy module crashes",
            "file_path": "src/legacy.py",
        },
    )
    legacy_commit = next(
        item
        for item in bug_result["overview"]["relevant_commits"]
        if item["commit_sha"] == SHA2
    )
    assert legacy_commit["relation"] == "file_activity_reference"
    assert legacy_commit["certainty"] == "probable"
    assert bug_result["code_changes"] == []


def test_keyword_only_bug_description_remains_probable(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    _bug_session(client, headers)
    result = investigate(
        client,
        headers,
        {
            "investigation_type": "bug_description",
            "bug_description": "util helper fails during request parsing",
        },
    )
    assert result["overview"]["relevant_commits"]
    assert all(
        item["certainty"] == "probable"
        for item in result["overview"]["relevant_commits"]
    )
    affirmative = _finding_statements(result["conclusion"]["confirmed_findings"])
    assert "changed:" not in affirmative


def test_long_punctuation_input_does_not_break_path_extraction(client):
    token = make_user(client, "dev@example.com", "dev")
    headers = auth(token)
    _bug_session(client, headers)
    description = ("-" * 3000) + " crash in src/app.py while parsing"
    result = investigate(
        client,
        headers,
        {"investigation_type": "bug_description", "bug_description": description},
    )
    assert "src/app.py" in result["input"]["extracted_path_hints"]
    assert "src/app.py" in {
        item["path"] for item in result["overview"]["affected_files"]
    }
