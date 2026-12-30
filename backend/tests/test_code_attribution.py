"""Human-AI code attribution tests.

Covers evidence-backed capture (AI-generated, human-written, human-modified,
collaborative), deterministic attribution preservation across edits, commits and
renames, deletion/replacement handling, missing/conflicting evidence, unknown
staying unknown, and the no-promotion guarantee for provenance.
"""

import hashlib
import json

from app.models import CodeAttribution, GenerationRecord, User
from app.services.code_attribution import (
    PROVENANCE_ORDER,
    EvidenceClaim,
    weakest_provenance,
    compute_revision_attribution,
)
from app.services.code_attribution import (
    PreviousRevision,
    AttributionRegion,
    provenance_conflict,
)

PASSWORD = "correct-horse-battery"

SHA_A = "a" * 64
COMMIT_1 = "1" * 40
COMMIT_2 = "2" * 40
COMMIT_3 = "3" * 40
COMMIT_4 = "4" * 40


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


def line_hash(line):
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def file_hashes(lines):
    return [line_hash(line) for line in lines]


def file_digest(lines):
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


def create_session(client, headers, repo="repo-attribution"):
    response = client.post(
        "/api/development-sessions",
        headers=headers,
        json={"repository_identifier": repo, "git_branch": "main"},
    )
    assert response.status_code == 201, response.text
    return response.json()["data"]


def submit_events(client, headers, session_id, events, check=True):
    response = client.post(
        f"/api/development-sessions/{session_id}/evidence",
        headers=headers,
        json={"events": events},
    )
    if check:
        assert response.status_code == 201, response.text
    return response.json()["data"] if check else response


def file_event(session_id, event_id, path, digest, event_type="file_modified"):
    return {
        "event_id": event_id,
        "session_id": session_id,
        "event_type": event_type,
        "relative_path": path,
        "content_sha256": digest,
        "git_branch": "main",
        "occurred_at": "2026-12-29T10:00:00Z",
    }


def line_scopes(path, lines, start_line=1):
    """Occurrence-aware scope: 1-based range plus one digest per line."""
    end_line = start_line + len(lines) - 1
    return {
        path: [
            {
                "start_line": start_line,
                "end_line": end_line,
                "line_hashes": file_hashes(lines),
            }
        ]
    }


def agent_event(
    session_id,
    event_id,
    path,
    lines=None,
    *,
    agent_name="github-copilot",
    classification="USER_CONFIRMED_AGENT_ACTIVITY",
    digest=None,
    model_id="gpt-5.1",
    scopes=None,
):
    details = {
        "agent_name": agent_name,
        "event_kind": "file-edit-confirmed",
        "affected_paths": [path],
        "classification": classification,
        "started_at": "2026-12-29T10:04:00Z",
        "completed_at": "2026-12-29T10:05:00Z",
    }
    if model_id is not None:
        details["model_id"] = model_id
    if scopes is None and lines is not None:
        scopes = line_scopes(path, lines)
    if scopes is not None:
        details["line_scopes_by_path"] = scopes
    if digest is not None:
        details["affected_content_sha256"] = digest
    return {
        "event_id": event_id,
        "session_id": session_id,
        "event_type": "agent_activity",
        "relative_path": path,
        "git_branch": "main",
        "occurred_at": "2026-12-29T10:05:00Z",
        "evidence_source": f"agent-adapter.{agent_name}",
        "details": details,
    }


def confirmation_event(
    session_id,
    event_id,
    path,
    lines,
    *,
    attribution="human",
    agent_name=None,
    model_id=None,
    start_line=1,
    digest=None,
    scopes=None,
):
    """Developer-confirmed authorship for specific line range(s)."""
    line_scopes = scopes or [
        {
            "start_line": start_line,
            "end_line": start_line + len(lines) - 1,
            "line_hashes": file_hashes(lines),
        }
    ]
    details = {
        "attribution": attribution,
        "line_scopes": line_scopes,
        "content_sha256": digest or file_digest(lines),
    }
    if agent_name:
        details["agent_name"] = agent_name
    if model_id:
        details["model_id"] = model_id
    return {
        "event_id": event_id,
        "session_id": session_id,
        "event_type": "authorship_confirmed",
        "relative_path": path,
        "git_branch": "main",
        "occurred_at": "2026-12-29T10:06:00Z",
        "evidence_source": "vscode-extension",
        "details": details,
    }


def commit_event(session_id, event_id, path, commit_sha, parent_sha=None):
    details = {
        "changed_paths": [{"path": path, "change_type": "modified"}],
        "stats": {"files_changed": 1, "insertions": 1, "deletions": 0},
    }
    return {
        "event_id": event_id,
        "session_id": session_id,
        "event_type": "commit_created",
        "relative_path": ".",
        "commit_sha": commit_sha,
        "parent_sha": parent_sha,
        "git_branch": "main",
        "occurred_at": "2026-12-29T10:30:00Z",
        "details": details,
    }


def capture(client, headers, session_id, path, lines, **overrides):
    payload = {
        "repository_identifier": "repo-attribution",
        "relative_path": path,
        "session_id": session_id,
        "file_digest": file_digest(lines),
        "line_hashes": file_hashes(lines),
    }
    payload.update(overrides)
    return client.post("/api/attribution/revisions", headers=headers, json=payload)


def region_types(data):
    return [region["contribution_type"] for region in data["regions"]]


def region_for_line(data, line_number):
    for region in data["regions"]:
        if region["start_line"] <= line_number <= region["end_line"]:
            return region
    raise AssertionError(f"no region covers line {line_number}")


# --- Evidence-backed capture ----------------------------------------------


def test_ai_generated_contribution_with_user_confirmed_evidence(client):
    register(client, "ai@example.com", "aiouser")
    headers = auth(client, "ai@example.com")
    session = create_session(client, headers)
    lines = ["def add(a, b):", "    return a + b"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-0001",
                "src/math.py",
                lines,
            )
        ],
    )
    response = capture(client, headers, session["id"], "src/math.py", lines)
    assert response.status_code == 201, response.text
    data = response.json()["data"]
    assert data["summary"]["classification"] == "ai_generated"
    assert region_types(data) == ["ai_generated"]
    region = data["regions"][0]
    assert region["contributor_type"] == "ai_agent"
    # Developer-confirmed evidence is never promoted to verified.
    assert region["provenance"] == "user_confirmed"
    assert region["agent_identity"] == "github-copilot"
    assert region["model_identifier"] == "gpt-5.1"
    assert "evt-agent-0001" in region["evidence_event_ids"]


def test_verified_provenance_requires_server_generation_record(client):
    register(client, "verified@example.com", "verifieduser")
    headers = auth(client, "verified@example.com")
    session = create_session(client, headers)
    lines = ["print('generated')"]
    digest = file_digest(lines)
    db = client.app.state.test_session()
    owner = db.query(User).filter(User.email == "verified@example.com").one()
    record = GenerationRecord(
        owner_id=owner.id,
        ai_model="openai/gpt-5.1",
        requested_model="openai/gpt-5.1",
        content_hash=digest,
        prompt_hash="b" * 64,
    )
    db.add(record)
    db.commit()
    generation_id = str(record.id)
    db.close()
    response = capture(
        client,
        headers,
        session["id"],
        "src/gen.py",
        lines,
        generation_record_id=generation_id,
    )
    assert response.status_code == 201, response.text
    region = response.json()["data"]["regions"][0]
    assert region["contribution_type"] == "ai_generated"
    assert region["provenance"] == "verified"
    assert region["model_identifier"] == "openai/gpt-5.1"


def test_human_written_contribution(client):
    register(client, "human@example.com", "humanuser")
    headers = auth(client, "human@example.com")
    session = create_session(client, headers)
    lines = ["def double(x):", "    return x * 2"]
    submit_events(
        client,
        headers,
        session["id"],
        [confirmation_event(session["id"], "evt-confirm-0001", "src/util.py", lines)],
    )
    response = capture(client, headers, session["id"], "src/util.py", lines)
    assert response.status_code == 201, response.text
    data = response.json()["data"]
    region = data["regions"][0]
    assert region["contribution_type"] == "human_written"
    assert region["contributor_type"] == "human"
    assert region["provenance"] == "user_confirmed"
    assert data["summary"]["classification"] == "human_written"


def test_human_modification_of_ai_generated_code(client):
    register(client, "mod@example.com", "moduser")
    headers = auth(client, "mod@example.com")
    session = create_session(client, headers)
    original = [
        "def greet(name):",
        '    message = "Hello " + name',
        "    return message",
    ]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-0010",
                "src/greet.py",
                original,
            )
        ],
    )
    first = capture(
        client, headers, session["id"], "src/greet.py", original, commit_sha=COMMIT_1
    )
    assert first.status_code == 201, first.text

    edited = [
        "def greet(name):",
        '    message = "Hello, " + name.strip()',
        "    return message",
    ]
    submit_events(
        client,
        headers,
        session["id"],
        [
            confirmation_event(
                session["id"],
                "evt-confirm-0011",
                "src/greet.py",
                [edited[1]],
                start_line=2,
                digest=file_digest(edited),
            )
        ],
    )
    second = capture(
        client,
        headers,
        session["id"],
        "src/greet.py",
        edited,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
    )
    assert second.status_code == 201, second.text
    data = second.json()["data"]
    # Untouched lines keep their AI attribution; the confirmed line is
    # human-modified and keeps the earlier contribution history.
    assert region_for_line(data, 1)["contribution_type"] == "ai_generated"
    assert region_for_line(data, 1)["provenance"] == "user_confirmed"
    modified = region_for_line(data, 2)
    assert modified["contribution_type"] == "human_modified"
    assert modified["contributor_type"] == "human"
    assert modified["provenance"] == "user_confirmed"
    assert modified["source_attribution_id"] is not None
    assert region_for_line(data, 3)["contribution_type"] == "ai_generated"
    # The original AI region id is preserved as the lineage anchor.
    preserved = region_for_line(data, 1)
    assert (
        preserved["source_attribution_id"] == first.json()["data"]["regions"][0]["id"]
    )


def test_collaborative_contribution_within_same_file(client):
    register(client, "collab@example.com", "collabuser")
    headers = auth(client, "collab@example.com")
    session = create_session(client, headers)
    # Developer confirms human authorship of both lines, then a confirmed
    # agent rewrites one of them.
    human_lines = ["def parse(value):", "    return value.split(',')"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            confirmation_event(
                session["id"], "evt-confirm-0100", "src/parse.py", human_lines
            )
        ],
    )
    capture(
        client,
        headers,
        session["id"],
        "src/parse.py",
        human_lines,
        commit_sha=COMMIT_1,
        change_kind="created",
    )

    agent_line = "    return [part.strip() for part in value.split(',')]"
    rewritten = ["def parse(value):", agent_line]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-0101",
                "src/parse.py",
                scopes={
                    "src/parse.py": [
                        {
                            "start_line": 2,
                            "end_line": 2,
                            "line_hashes": [line_hash(agent_line)],
                        }
                    ]
                },
            )
        ],
    )
    response = capture(
        client,
        headers,
        session["id"],
        "src/parse.py",
        rewritten,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
    )
    assert response.status_code == 201, response.text
    data = response.json()["data"]
    # Agent modifying human-written code is collaborative, not plain AI code.
    assert region_for_line(data, 2)["contribution_type"] == "collaborative"
    assert region_for_line(data, 2)["contributor_type"] == "mixed"
    assert region_for_line(data, 1)["contribution_type"] == "human_written"
    assert data["summary"]["classification"] == "collaborative"


# --- Preservation across edits, commits and renames ------------------------


def test_attribution_preserved_across_subsequent_edits(client):
    register(client, "preserve@example.com", "preserveuser")
    headers = auth(client, "preserve@example.com")
    session = create_session(client, headers)
    original = ["alpha", "beta", "gamma", "delta"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-0200",
                "src/seq.py",
                original,
            )
        ],
    )
    first = capture(
        client, headers, session["id"], "src/seq.py", original, commit_sha=COMMIT_1
    )
    assert first.status_code == 201, first.text

    # New lines inserted between existing attributed lines; no evidence covers
    # the inserted lines, so they stay unknown instead of being guessed.
    inserted = ["alpha", "beta", "inserted line", "gamma", "delta"]
    second = capture(
        client,
        headers,
        session["id"],
        "src/seq.py",
        inserted,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
    )
    assert second.status_code == 201, second.text
    data = second.json()["data"]
    assert region_for_line(data, 1)["contribution_type"] == "ai_generated"
    assert region_for_line(data, 2)["contribution_type"] == "ai_generated"
    inserted_region = region_for_line(data, 3)
    assert inserted_region["contribution_type"] == "unknown"
    assert inserted_region["provenance"] == "unknown"
    assert inserted_region["basis"] == "no_recorded_evidence_for_lines"
    assert region_for_line(data, 4)["contribution_type"] == "ai_generated"
    assert region_for_line(data, 5)["contribution_type"] == "ai_generated"
    event_types = [event["event_type"] for event in data["history_events"]]
    assert "preserved" in event_types


def test_attribution_mapping_across_git_commits(client):
    register(client, "commits@example.com", "commituser")
    headers = auth(client, "commits@example.com")
    session = create_session(client, headers)
    lines = ["line one", "line two"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-0300",
                "src/commit.py",
                lines,
            ),
            commit_event(session["id"], "evt-commit-0300", "src/commit.py", COMMIT_1),
        ],
    )
    capture(client, headers, session["id"], "src/commit.py", lines, commit_sha=COMMIT_1)

    # A commit that adds one unattributed line and keeps the rest.
    changed = ["line one", "line two", "line three"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            commit_event(
                session["id"], "evt-commit-0301", "src/commit.py", COMMIT_2, COMMIT_1
            )
        ],
    )
    second = capture(
        client,
        headers,
        session["id"],
        "src/commit.py",
        changed,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
    )
    assert second.status_code == 201, second.text
    data = second.json()["data"]
    assert region_for_line(data, 1)["commit_sha"] == COMMIT_2
    assert region_for_line(data, 1)["parent_commit_sha"] == COMMIT_1
    assert region_for_line(data, 3)["contribution_type"] == "unknown"
    # History records moves between commits.
    preserved_events = [
        event for event in data["history_events"] if event["event_type"] == "preserved"
    ]
    assert preserved_events
    assert preserved_events[0]["from_commit_sha"] == COMMIT_1
    assert preserved_events[0]["to_commit_sha"] == COMMIT_2

    graph = client.get(
        "/api/attribution/graph?repository_identifier=repo-attribution",
        headers=headers,
    )
    assert graph.status_code == 200, graph.text
    graph_data = graph.json()["data"]
    assert graph_data["total_files"] == 1
    assert any(
        change["event_type"] == "preserved" for change in graph_data["commit_changes"]
    )


def test_file_rename_handling(client):
    register(client, "rename@example.com", "renameuser")
    headers = auth(client, "rename@example.com")
    session = create_session(client, headers)
    lines = ["def renamed_a():", "    pass", "def renamed_b():", "    pass"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-0400",
                "src/old_name.py",
                lines,
            )
        ],
    )
    first = capture(
        client, headers, session["id"], "src/old_name.py", lines, commit_sha=COMMIT_1
    )
    assert first.status_code == 201, first.text
    second = capture(
        client,
        headers,
        session["id"],
        "src/new_name.py",
        lines,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
        previous_relative_path="src/old_name.py",
        change_kind="renamed",
    )
    assert second.status_code == 201, second.text
    data = second.json()["data"]
    assert data["relative_path"] == "src/new_name.py"
    assert region_types(data) == ["ai_generated"]
    assert region_for_line(data, 1)["provenance"] == "user_confirmed"
    assert region_for_line(data, 1)["source_attribution_id"] is not None
    event_types = [event["event_type"] for event in data["history_events"]]
    assert "preserved" in event_types
    renamed = [
        event
        for event in data["history_events"]
        if event["event_type"] in {"preserved", "renamed"}
    ]
    assert any(
        (event["detail"] or {}).get("renamed_from") == "src/old_name.py"
        for event in renamed
    )


def test_deleted_and_replaced_code(client):
    register(client, "delete@example.com", "deleteuser")
    headers = auth(client, "delete@example.com")
    session = create_session(client, headers)
    original = ["def keep():", "    return 1", "def drop():", "    return 2"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-0500",
                "src/drop.py",
                original,
            )
        ],
    )
    capture(
        client, headers, session["id"], "src/drop.py", original, commit_sha=COMMIT_1
    )

    # The last two lines are deleted.
    shortened = ["def keep():", "    return 1"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            file_event(
                session["id"],
                "evt-file-0501",
                "src/drop.py",
                file_digest(shortened),
            )
        ],
    )
    response = capture(
        client,
        headers,
        session["id"],
        "src/drop.py",
        shortened,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
    )
    assert response.status_code == 201, response.text
    data = response.json()["data"]
    assert region_for_line(data, 1)["contribution_type"] == "ai_generated"
    assert region_for_line(data, 2)["contribution_type"] == "ai_generated"
    # Deletion is recorded as history rather than silently dropped.
    event_types = [event["event_type"] for event in data["history_events"]]
    assert "deleted" in event_types
    deleted = [
        event for event in data["history_events"] if event["event_type"] == "deleted"
    ]
    assert deleted[0]["detail"]["start_line"] == 3
    assert len(data["regions"]) == 1

    # Replacing code: a confirmed human rewrite of the kept line is
    # human-modified and records the replacement in history.
    replaced = ["def keep():", "    return 100"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            confirmation_event(
                session["id"],
                "evt-confirm-0502",
                "src/drop.py",
                [replaced[1]],
                start_line=2,
                digest=file_digest(replaced),
            )
        ],
    )
    third = capture(
        client,
        headers,
        session["id"],
        "src/drop.py",
        replaced,
        commit_sha=COMMIT_3,
        parent_commit_sha=COMMIT_2,
    )
    assert third.status_code == 201, third.text
    third_data = third.json()["data"]
    assert region_for_line(third_data, 1)["contribution_type"] == "ai_generated"
    assert region_for_line(third_data, 2)["contribution_type"] == "human_modified"
    assert any(
        event["event_type"] == "modified" for event in third_data["history_events"]
    )


def test_major_rewrite_marks_attribution_uncertain(client):
    register(client, "rewrite@example.com", "rewriteuser")
    headers = auth(client, "rewrite@example.com")
    session = create_session(client, headers)
    original = [
        "def a():",
        "    return 1",
        "def b():",
        "    return 2",
        "def c():",
        "    return 3",
    ]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-0600",
                "src/rewrite.py",
                original,
            )
        ],
    )
    capture(
        client, headers, session["id"], "src/rewrite.py", original, commit_sha=COMMIT_1
    )
    rewritten = [
        "import os",
        "def totally_new(value):",
        "    result = value * 2",
        "    return result",
    ]
    response = capture(
        client,
        headers,
        session["id"],
        "src/rewrite.py",
        rewritten,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
    )
    assert response.status_code == 201, response.text
    data = response.json()["data"]
    assert data["uncertain_regions"] >= 1
    assert region_types(data) == ["unknown"]
    assert any(event["event_type"] == "uncertain" for event in data["history_events"])


# --- Missing, conflicting and non-promotable evidence ----------------------


def test_missing_model_metadata_stays_empty(client):
    register(client, "nomodel@example.com", "nomodeluser")
    headers = auth(client, "nomodel@example.com")
    session = create_session(client, headers)
    lines = ["value = 1"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-0700",
                "src/nomodel.py",
                lines,
                model_id=None,
            )
        ],
    )
    response = capture(client, headers, session["id"], "src/nomodel.py", lines)
    assert response.status_code == 201, response.text
    region = response.json()["data"]["regions"][0]
    assert region["contribution_type"] == "ai_generated"
    assert region["model_identifier"] is None
    assert region["agent_identity"] == "github-copilot"


def test_conflicting_agent_evidence_stays_unknown(client):
    register(client, "conflict@example.com", "conflictuser")
    headers = auth(client, "conflict@example.com")
    session = create_session(client, headers)
    lines = ["shared = compute()"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-0800",
                "src/conflict.py",
                lines,
                agent_name="github-copilot",
            ),
            agent_event(
                session["id"],
                "evt-agent-0801",
                "src/conflict.py",
                lines,
                agent_name="cursor",
                classification="DIRECT_AGENT_EVENT",
            ),
        ],
    )
    response = capture(client, headers, session["id"], "src/conflict.py", lines)
    assert response.status_code == 201, response.text
    region = response.json()["data"]["regions"][0]
    assert region["contribution_type"] == "unknown"
    assert region["provenance"] == "unknown"
    assert region["basis"] == "conflicting_evidence"


def test_unknown_attribution_remains_unknown(client):
    register(client, "unknown@example.com", "unknownuser")
    headers = auth(client, "unknown@example.com")
    session = create_session(client, headers)
    # A commit event alone never establishes authorship — only who committed.
    lines = ["pasted_line = 1", "another_pasted_line = 2"]
    submit_events(
        client,
        headers,
        session["id"],
        [commit_event(session["id"], "evt-commit-0900", "src/copy.py", COMMIT_1)],
    )
    first = capture(
        client, headers, session["id"], "src/copy.py", lines, commit_sha=COMMIT_1
    )
    assert first.status_code == 201, first.text
    data = first.json()["data"]
    assert region_types(data) == ["unknown"]
    assert region_for_line(data, 1)["provenance"] == "unknown"
    assert data["summary"]["classification"] == "unknown"
    assert data["summary"]["coverage"]["attributed_lines"] == 0

    # Carrying unknown lines into the next commit keeps them unknown.
    second = capture(
        client,
        headers,
        session["id"],
        "src/copy.py",
        lines + ["one_more = 3"],
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
    )
    assert second.status_code == 201, second.text
    data2 = second.json()["data"]
    assert region_for_line(data2, 1)["contribution_type"] == "unknown"
    assert region_for_line(data2, 3)["contribution_type"] == "unknown"


def test_user_confirmed_evidence_is_never_promoted_to_verified(client):
    register(client, "promote@example.com", "promoteuser")
    headers = auth(client, "promote@example.com")
    session = create_session(client, headers)
    lines = ["confirmed_line = True"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-1000",
                "src/promote.py",
                lines,
            ),
            commit_event(session["id"], "evt-commit-1000", "src/promote.py", COMMIT_1),
        ],
    )
    response = capture(
        client, headers, session["id"], "src/promote.py", lines, commit_sha=COMMIT_1
    )
    assert response.status_code == 201, response.text
    region = response.json()["data"]["regions"][0]
    assert region["provenance"] == "user_confirmed"
    assert region["provenance"] != "verified"

    # A client cannot supply a stronger provenance than its evidence.
    forged = capture(
        client,
        headers,
        session["id"],
        "src/promote.py",
        lines,
        commit_sha=COMMIT_2,
        provenance="verified",
    )
    assert forged.status_code == 422

    # Re-capturing the same content under a new commit label never promotes.
    again = capture(
        client,
        headers,
        session["id"],
        "src/promote.py",
        lines,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
    )
    assert again.status_code == 201, again.text
    assert region_for_line(again.json()["data"], 1)["provenance"] == "user_confirmed"


# --- Service-level invariants ---------------------------------------------


def test_weakest_provenance_never_promotes():
    assert weakest_provenance("verified", "user_confirmed") == "user_confirmed"
    assert weakest_provenance("observed", "inferred") == "inferred"
    assert weakest_provenance("user_confirmed", "unknown") == "unknown"
    assert weakest_provenance() == "unknown"
    assert provenance_conflict("verified", ["user_confirmed"]) is True
    assert provenance_conflict("observed", ["user_confirmed"]) is False
    assert PROVENANCE_ORDER.index("verified") == len(PROVENANCE_ORDER) - 1


def test_service_mapping_is_deterministic():
    previous_lines = ["a", "b", "c"]
    previous_regions = [
        AttributionRegion(
            start_line=1,
            end_line=3,
            line_hashes=file_hashes(previous_lines),
            contribution_type="ai_generated",
            contributor_type="ai_agent",
            provenance="user_confirmed",
            confidence=0.8,
            basis="user_confirmed_agent_activity",
            agent_identity="github-copilot",
        )
    ]
    new_lines = ["a", "b", "c", "d"]
    human_claim = EvidenceClaim(
        kind="human",
        contribution_type="human_written",
        contributor_type="human",
        provenance="user_confirmed",
        basis="user_confirmed_human_authorship",
        confidence=0.8,
        scope="positions",
        line_positions=frozenset({3}),
        evidence_event_id="evt-confirm-1",
    )
    first = compute_revision_attribution(
        new_line_hashes=file_hashes(new_lines),
        claims=[human_claim],
        previous=[
            PreviousRevision(
                revision_id="rev-1",
                line_hashes=file_hashes(previous_lines),
                regions=previous_regions,
                relative_path="src/a.py",
            )
        ],
    )
    second = compute_revision_attribution(
        new_line_hashes=file_hashes(new_lines),
        claims=[human_claim],
        previous=[
            PreviousRevision(
                revision_id="rev-1",
                line_hashes=file_hashes(previous_lines),
                regions=previous_regions,
                relative_path="src/a.py",
            )
        ],
    )
    assert [
        (r.start_line, r.end_line, r.contribution_type, r.provenance)
        for r in first.regions
    ] == [
        (r.start_line, r.end_line, r.contribution_type, r.provenance)
        for r in second.regions
    ]
    # The appended line is human-written per the confirmed line scope; the
    # original three lines keep their AI attribution.
    assert first.regions[0].contribution_type == "ai_generated"
    assert first.regions[-1].contribution_type == "human_written"
    assert first.regions[-1].start_line == 4


def test_empty_file_revision_is_supported(client):
    register(client, "empty@example.com", "emptyuser")
    headers = auth(client, "empty@example.com")
    session = create_session(client, headers)
    response = capture(client, headers, session["id"], "src/empty.py", [])
    assert response.status_code == 201, response.text
    data = response.json()["data"]
    assert data["regions"] == []
    assert data["summary"]["classification"] == "unknown"


def test_attribution_is_owner_scoped(client):
    register(client, "owner-a@example.com", "ownera")
    register(client, "owner-b@example.com", "ownerb")
    headers_a = auth(client, "owner-a@example.com")
    headers_b = auth(client, "owner-b@example.com")
    session = create_session(client, headers_a)
    lines = ["secret = 1"]
    capture(client, headers_a, session["id"], "src/secret.py", lines)

    other = client.get(
        "/api/attribution/file?repository_identifier=repo-attribution&relative_path=src/secret.py",
        headers=headers_b,
    )
    assert other.status_code == 404
    listing = client.get("/api/attribution/files", headers=headers_b)
    assert listing.status_code == 200
    assert listing.json()["data"]["total"] == 0


def test_revision_capture_is_idempotent(client):
    register(client, "idem@example.com", "idemuser")
    headers = auth(client, "idem@example.com")
    session = create_session(client, headers)
    lines = ["x = 1"]
    first = capture(
        client, headers, session["id"], "src/x.py", lines, commit_sha=COMMIT_1
    )
    assert first.status_code == 201, first.text
    second = capture(
        client, headers, session["id"], "src/x.py", lines, commit_sha=COMMIT_1
    )
    assert second.status_code == 201, second.text
    assert second.json()["data"]["revision_id"] == first.json()["data"]["revision_id"]
    different = capture(
        client, headers, session["id"], "src/x.py", ["x = 2"], commit_sha=COMMIT_1
    )
    assert different.status_code == 409


def test_attribution_history_persists_across_revisions(client):
    register(client, "history@example.com", "historyuser")
    headers = auth(client, "history@example.com")
    session = create_session(client, headers)
    lines = ["one", "two"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-1100",
                "src/history.py",
                lines,
            )
        ],
    )
    capture(
        client, headers, session["id"], "src/history.py", lines, commit_sha=COMMIT_1
    )
    edited = ["one", "two edited"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            file_event(
                session["id"], "evt-file-1101", "src/history.py", file_digest(edited)
            )
        ],
    )
    capture(
        client,
        headers,
        session["id"],
        "src/history.py",
        edited,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
    )
    # The original (commit 1) attribution is still present as history, not
    # overwritten: the latest revision's modified region points at it.
    db = client.app.state.test_session()
    rows = db.query(CodeAttribution).order_by(CodeAttribution.start_line).all()
    assert any(row.commit_sha == COMMIT_1 for row in rows)
    modified = [
        row for row in rows if row.commit_sha == COMMIT_2 and row.start_line == 2
    ]
    assert modified
    assert modified[0].source_attribution_id is not None
    db.close()
    detail = client.get(
        "/api/attribution/file?repository_identifier=repo-attribution&relative_path=src/history.py",
        headers=headers,
    )
    assert detail.status_code == 200, detail.text
    detail_data = detail.json()["data"]
    assert len(detail_data["revisions"]) == 2
    types = [event["event_type"] for event in detail_data["history"]]
    assert "modified" in types
    assert json.dumps(detail_data["file"]["summary"]["coverage"])


# --- Ambiguity, merges and branch switches --------------------------------


def test_duplicate_lines_with_conflicting_history_stay_unknown():
    from app.services.code_attribution import (
        AttributionRegion,
        PreviousRevision,
        compute_revision_attribution,
    )

    def hashes(lines):
        return [line_hash(line) for line in lines]

    previous_lines = ["alpha", "pass", "beta", "gamma", "pass", "delta"]
    regions = [
        AttributionRegion(
            start_line=1,
            end_line=3,
            line_hashes=hashes(previous_lines[:3]),
            contribution_type="ai_generated",
            contributor_type="ai_agent",
            provenance="user_confirmed",
            confidence=0.8,
            basis="user_confirmed_agent_activity",
            agent_identity="github-copilot",
        ),
        AttributionRegion(
            start_line=4,
            end_line=6,
            line_hashes=hashes(previous_lines[3:]),
            contribution_type="human_written",
            contributor_type="human",
            provenance="observed",
            confidence=0.7,
            basis="observed_editor_file_activity",
        ),
    ]
    result = compute_revision_attribution(
        new_line_hashes=hashes(["alpha", "pass", "beta", "gamma", "delta"]),
        claims=[],
        previous=[
            PreviousRevision(
                revision_id="rev-1",
                line_hashes=hashes(previous_lines),
                regions=regions,
                relative_path="src/dup.py",
            )
        ],
    )
    by_line = {}
    for region in result.regions:
        for line in range(region.start_line, region.end_line + 1):
            by_line[line] = region

    # "pass" exists twice with different attribution history: after one copy
    # is removed, the surviving line may not inherit either origin.
    assert by_line[2].contribution_type == "unknown"
    assert by_line[2].basis == "ambiguous_duplicate_line"
    assert by_line[2].provenance == "unknown"
    # Unambiguous lines keep their attribution.
    assert by_line[1].contribution_type == "ai_generated"
    assert by_line[3].contribution_type == "ai_generated"
    assert by_line[4].contribution_type == "human_written"
    assert by_line[5].contribution_type == "human_written"


def _created_revision(client, headers, session_id, path, lines, sha, **overrides):
    """Capture a revision of a newly created file that ignores prior history."""
    payload = {
        "repository_identifier": "repo-attribution",
        "relative_path": path,
        "session_id": session_id,
        "file_digest": file_digest(lines),
        "line_hashes": file_hashes(lines),
        "commit_sha": sha,
        "change_kind": "created",
    }
    payload.update(overrides)
    return client.post("/api/attribution/revisions", headers=headers, json=payload)


def test_merge_with_conflicting_parents_stays_unknown(client):
    register(client, "merge@example.com", "mergeuser")
    headers = auth(client, "merge@example.com")
    session = create_session(client, headers)
    lines = ["x = 1", "y = 2"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-2000",
                "src/merged.py",
                lines,
            )
        ],
    )
    # Parent A (branch main): confirmed AI activity.
    parent_a = _created_revision(
        client, headers, session["id"], "src/merged.py", lines, COMMIT_1
    )
    assert parent_a.status_code == 201, parent_a.text
    assert (
        region_for_line(parent_a.json()["data"], 1)["contribution_type"]
        == "ai_generated"
    )

    # Parent B (branch feat): same content, human-observed edit only, recorded
    # in a separate session so no agent evidence applies to it.
    completed = client.post(
        f"/api/development-sessions/{session['id']}/complete", headers=headers
    )
    assert completed.status_code == 200, completed.text
    other_session = create_session(client, headers)
    submit_events(
        client,
        headers,
        other_session["id"],
        [
            confirmation_event(
                other_session["id"], "evt-confirm-2001", "src/merged.py", lines
            )
        ],
    )
    parent_b = _created_revision(
        client,
        headers,
        other_session["id"],
        "src/merged.py",
        lines,
        COMMIT_2,
        git_branch="feat/branch",
    )
    assert parent_b.status_code == 201, parent_b.text
    # The recreated file did not inherit the AI history of the earlier file.
    assert (
        region_for_line(parent_b.json()["data"], 1)["contribution_type"]
        == "human_written"
    )

    merged = capture(
        client,
        headers,
        other_session["id"],
        "src/merged.py",
        lines + ["z = 3"],
        commit_sha=COMMIT_3,
        parent_commit_shas=[COMMIT_1, COMMIT_2],
    )
    assert merged.status_code == 201, merged.text
    data = merged.json()["data"]
    # The two parents disagree about the same lines: no history is inherited.
    assert region_for_line(data, 1)["contribution_type"] == "unknown"
    assert region_for_line(data, 1)["basis"] == "conflicting_parent_attributions"
    assert region_for_line(data, 2)["contribution_type"] == "unknown"
    assert region_for_line(data, 3)["contribution_type"] == "unknown"
    assert any(event["event_type"] == "conflict" for event in data["history_events"])


def test_merge_with_agreeing_parents_preserves_attribution(client):
    register(client, "mergeok@example.com", "mergeokuser")
    headers = auth(client, "mergeok@example.com")
    session = create_session(client, headers)
    lines = ["x = 1", "y = 2"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-2100",
                "src/agree.py",
                lines,
            )
        ],
    )
    first = _created_revision(
        client, headers, session["id"], "src/agree.py", lines, COMMIT_1
    )
    assert first.status_code == 201, first.text
    second = _created_revision(
        client, headers, session["id"], "src/agree.py", lines, COMMIT_2
    )
    assert second.status_code == 201, second.text

    merged = capture(
        client,
        headers,
        session["id"],
        "src/agree.py",
        lines,
        commit_sha=COMMIT_3,
        parent_commit_shas=[COMMIT_1, COMMIT_2],
    )
    assert merged.status_code == 201, merged.text
    data = merged.json()["data"]
    region = region_for_line(data, 1)
    assert region["contribution_type"] == "ai_generated"
    assert region["provenance"] == "user_confirmed"
    assert region["basis"] == "preserved_across_merge"


def test_branch_switch_reports_uncertain_instead_of_guessing(client):
    register(client, "branch@example.com", "branchuser")
    headers = auth(client, "branch@example.com")
    session = create_session(client, headers)
    main_lines = ["def main_a():", "    return 1", "def main_b():", "    return 2"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-2200",
                "src/branchy.py",
                scopes=line_scopes("src/branchy.py", main_lines[:2]),
            )
        ],
    )
    first = capture(
        client,
        headers,
        session["id"],
        "src/branchy.py",
        main_lines,
        commit_sha=COMMIT_1,
        git_branch="main",
        change_kind="created",
    )
    assert first.status_code == 201, first.text

    # Switching to another branch with a largely different file version: the
    # similarity is below the rewrite threshold, so line mapping is not used.
    # The two lines that are still present remain attributed only because they
    # still match the validated agent-evidence scope (and the exact preserved
    # region); every other line is reported uncertain and stays unknown.
    feature_lines = [
        "def main_a():",
        "    return 1",
        "import os",
        "import sys",
        "VALUE = 3",
        "OTHER = 4",
        "THIRD = 5",
    ]
    switched = capture(
        client,
        headers,
        session["id"],
        "src/branchy.py",
        feature_lines,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
        git_branch="feature/branchy",
    )
    assert switched.status_code == 201, switched.text
    data = switched.json()["data"]
    assert data["uncertain_regions"] >= 1
    assert any(event["event_type"] == "uncertain" for event in data["history_events"])
    assert region_for_line(data, 1)["contribution_type"] == "ai_generated"
    assert region_for_line(data, 1)["provenance"] == "user_confirmed"
    for line_number in (3, 4, 5, 6, 7):
        unknown = region_for_line(data, line_number)
        assert unknown["contribution_type"] == "unknown"
        assert unknown["basis"] == "no_recorded_evidence_for_lines"

    # A branch switch that keeps the file content intact keeps attribution.
    same = capture(
        client,
        headers,
        session["id"],
        "src/branchy.py",
        feature_lines,
        commit_sha=COMMIT_3,
        parent_commit_sha=COMMIT_2,
        git_branch="feature/other",
    )
    assert same.status_code == 201, same.text
    # Unknown lines stay unknown across the branch switch as well.
    assert region_for_line(same.json()["data"], 3)["contribution_type"] == "unknown"
    assert region_for_line(same.json()["data"], 7)["contribution_type"] == "unknown"


def test_created_file_does_not_inherit_prior_history(client):
    register(client, "recreate@example.com", "recreateuser")
    headers = auth(client, "recreate@example.com")
    session = create_session(client, headers)
    first_lines = ["old = 1", "old_two = 2"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-2300",
                "src/replaced.py",
                first_lines,
            )
        ],
    )
    first = capture(
        client,
        headers,
        session["id"],
        "src/replaced.py",
        first_lines,
        commit_sha=COMMIT_1,
    )
    assert first.status_code == 201, first.text

    # The file is deleted and a new file is created at the same path with no
    # evidence: it starts a fresh history and stays unknown.
    recreated = _created_revision(
        client,
        headers,
        session["id"],
        "src/replaced.py",
        ["new = 1", "new_two = 2"],
        COMMIT_2,
    )
    assert recreated.status_code == 201, recreated.text
    data = recreated.json()["data"]
    assert region_types(data) == ["unknown"]
    assert region_for_line(data, 1)["source_attribution_id"] is None
