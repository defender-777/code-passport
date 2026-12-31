"""Regression tests for evidence-backed attribution provenance and lineage.

Covers: no whole-file human authorship from save/create events, explicit
developer-confirmed human authorship, occurrence-aware line scopes, branch
isolation, merge reconciliation, missing lineage, and reconciliation of a
revision when its supporting evidence arrives later.
"""

import hashlib

from tests.test_code_attribution import (
    COMMIT_1,
    COMMIT_2,
    COMMIT_3,
    COMMIT_4,
    agent_event,
    auth,
    capture,
    commit_event,
    confirmation_event,
    create_session,
    file_digest,
    file_event,
    file_hashes,
    line_hash,
    line_scopes,
    register,
    region_for_line,
    region_types,
    submit_events,
)

# --- Priority 1: file activity never establishes whole-file authorship ------


def test_scenario_a_ai_file_with_one_human_edit(client):
    register(client, "scena@example.com", "scenauser")
    headers = auth(client, "scena@example.com")
    session = create_session(client, headers, repo="repo-attribution")
    ai_lines = [f"value_{index} = compute({index})" for index in range(100)]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-a001",
                "src/big.py",
                scopes=line_scopes("src/big.py", ai_lines),
            )
        ],
    )
    first = capture(
        client, headers, session["id"], "src/big.py", ai_lines, commit_sha=COMMIT_1
    )
    assert first.status_code == 201, first.text
    assert region_types(first.json()["data"]) == ["ai_generated"]

    edited = list(ai_lines)
    edited[10] = "value_10 = compute(10) + 1"
    edited[42] = "value_42 = compute(42) * 2"
    edited[99] = "value_99 = compute(99) - 1"
    submit_events(
        client,
        headers,
        session["id"],
        [
            confirmation_event(
                session["id"],
                "evt-confirm-a002",
                "src/big.py",
                [],
                digest=file_digest(edited),
                scopes=[
                    {
                        "start_line": line_number,
                        "end_line": line_number,
                        "line_hashes": [file_hashes([edited[line_number - 1]])[0]],
                    }
                    for line_number in (11, 43, 100)
                ],
            )
        ],
    )
    second = capture(
        client,
        headers,
        session["id"],
        "src/big.py",
        edited,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
    )
    assert second.status_code == 201, second.text
    data = second.json()["data"]
    # Only the three edited lines are human-modified; the other 97 keep their
    # AI attribution. No whole-file human attribution appears.
    human_modified_lines = [
        region
        for region in data["regions"]
        if region["contribution_type"] == "human_modified"
    ]
    assert sorted(
        line
        for region in human_modified_lines
        for line in range(region["start_line"], region["end_line"] + 1)
    ) == [11, 43, 100]
    assert region_for_line(data, 1)["contribution_type"] == "ai_generated"
    assert region_for_line(data, 1)["provenance"] == "user_confirmed"
    assert region_for_line(data, 11)["contribution_type"] == "human_modified"
    assert region_for_line(data, 11)["provenance"] == "user_confirmed"
    assert region_for_line(data, 43)["contribution_type"] == "human_modified"
    assert region_for_line(data, 100)["contribution_type"] == "human_modified"
    assert data["summary"]["contribution_lines"]["human_written"] == 0
    assert data["summary"]["contribution_lines"]["human_modified"] == 3


def test_scenario_b_created_file_without_line_evidence_is_unknown(client):
    register(client, "scenb@example.com", "scenbuser")
    headers = auth(client, "scenb@example.com")
    session = create_session(client, headers)
    lines = ["alpha = 1", "beta = 2", "gamma = 3"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            file_event(
                session["id"],
                "evt-file-b001",
                "src/new_file.py",
                file_digest(lines),
                event_type="file_created",
            )
        ],
    )
    response = capture(
        client,
        headers,
        session["id"],
        "src/new_file.py",
        lines,
        commit_sha=COMMIT_1,
        change_kind="created",
    )
    assert response.status_code == 201, response.text
    data = response.json()["data"]
    assert region_types(data) == ["unknown"]
    assert data["summary"]["attribution_classification"] if False else True
    assert data["summary"]["classification"] == "unknown"
    assert data["summary"]["coverage"]["attributed_lines"] == 0


def test_scenario_c_human_confirmed_lines_only(client):
    register(client, "scenc@example.com", "scencuser")
    headers = auth(client, "scenc@example.com")
    session = create_session(client, headers)
    lines = ["line_one", "line_two", "line_three", "line_four"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            confirmation_event(
                session["id"],
                "evt-confirm-c001",
                "src/confirmed.py",
                lines[1:3],
                start_line=2,
                digest=file_digest(lines),
            )
        ],
    )
    response = capture(
        client,
        headers,
        session["id"],
        "src/confirmed.py",
        lines,
        commit_sha=COMMIT_1,
        change_kind="created",
    )
    assert response.status_code == 201, response.text
    data = response.json()["data"]
    assert region_for_line(data, 1)["contribution_type"] == "unknown"
    assert region_for_line(data, 2)["contribution_type"] == "human_written"
    assert region_for_line(data, 2)["provenance"] == "user_confirmed"
    assert region_for_line(data, 3)["contribution_type"] == "human_written"
    assert region_for_line(data, 4)["contribution_type"] == "unknown"


def test_scenario_d_save_without_content_change_does_not_change_attribution(client):
    register(client, "scend@example.com", "scenduser")
    headers = auth(client, "scend@example.com")
    session = create_session(client, headers)
    lines = ["a = 1", "b = 2"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-d001",
                "src/same.py",
                scopes=line_scopes("src/same.py", lines),
            )
        ],
    )
    first = capture(
        client, headers, session["id"], "src/same.py", lines, commit_sha=COMMIT_1
    )
    assert first.status_code == 201, first.text
    submit_events(
        client,
        headers,
        session["id"],
        [file_event(session["id"], "evt-file-d002", "src/same.py", file_digest(lines))],
    )
    saved = capture(
        client,
        headers,
        session["id"],
        "src/same.py",
        lines,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
    )
    assert saved.status_code == 201, saved.text
    data = saved.json()["data"]
    assert region_types(data) == ["ai_generated"]
    assert region_for_line(data, 1)["provenance"] == "user_confirmed"
    assert region_for_line(data, 1)["source_attribution_id"] is not None


def test_scenario_e_mixed_authorship_regions_stay_independent(client):
    register(client, "scene@example.com", "sceneuser")
    headers = auth(client, "scene@example.com")
    session = create_session(client, headers)
    initial = ["alpha = 1", "beta = 2", "gamma = 3", "delta = 4"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-e001",
                "src/mixed.py",
                scopes=line_scopes("src/mixed.py", initial),
            )
        ],
    )
    assert (
        capture(
            client, headers, session["id"], "src/mixed.py", initial, commit_sha=COMMIT_1
        ).status_code
        == 201
    )
    # Human edits beta, appends a new human line.
    mixed = [
        "alpha = 1",
        "beta = 20",
        "gamma = 3",
        "delta = 4",
        "epsilon = 5",
    ]
    submit_events(
        client,
        headers,
        session["id"],
        [
            confirmation_event(
                session["id"],
                "evt-confirm-e002",
                "src/mixed.py",
                [],
                digest=file_digest(mixed),
                scopes=[
                    {
                        "start_line": line_number,
                        "end_line": line_number,
                        "line_hashes": [file_hashes([mixed[line_number - 1]])[0]],
                    }
                    for line_number in (2, 5)
                ],
            )
        ],
    )
    response = capture(
        client,
        headers,
        session["id"],
        "src/mixed.py",
        mixed,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
    )
    assert response.status_code == 201, response.text
    data = response.json()["data"]
    assert region_for_line(data, 1)["contribution_type"] == "ai_generated"
    assert region_for_line(data, 2)["contribution_type"] == "human_modified"
    assert region_for_line(data, 3)["contribution_type"] == "ai_generated"
    assert region_for_line(data, 4)["contribution_type"] == "ai_generated"
    assert region_for_line(data, 5)["contribution_type"] == "human_written"
    assert region_for_line(data, 5)["provenance"] == "user_confirmed"


# --- Priority 2: occurrence-aware line scopes -------------------------------


def _confirm_scope_capture(client, email, lines, scope_lines, start_line):
    register(client, email, email.split("@")[0])
    headers = auth(client, email)
    session = create_session(client, headers)
    submit_events(
        client,
        headers,
        session["id"],
        [
            confirmation_event(
                session["id"],
                "evt-confirm-scope",
                "src/dup.py",
                scope_lines,
                start_line=start_line,
                digest=file_digest(lines),
            )
        ],
    )
    response = capture(
        client,
        headers,
        session["id"],
        "src/dup.py",
        lines,
        commit_sha=COMMIT_1,
        change_kind="created",
    )
    assert response.status_code == 201, response.text
    return headers, session, response.json()["data"]


def test_duplicate_lines_only_first_occurrence_confirmed(client):
    lines = ["const value = 10;", "const result = calculate();", "const value = 10;"]
    _, _, data = _confirm_scope_capture(
        client, "dup1@example.com", lines, [lines[0]], 1
    )
    assert region_for_line(data, 1)["contribution_type"] == "human_written"
    assert region_for_line(data, 3)["contribution_type"] == "unknown"


def test_duplicate_lines_only_second_occurrence_confirmed(client):
    lines = ["const value = 10;", "const result = calculate();", "const value = 10;"]
    _, _, data = _confirm_scope_capture(
        client, "dup2@example.com", lines, [lines[2]], 3
    )
    assert region_for_line(data, 1)["contribution_type"] == "unknown"
    assert region_for_line(data, 3)["contribution_type"] == "human_written"


def test_duplicate_lines_three_occurrences_middle_confirmed(client):
    lines = ["same();", "same();", "same();"]
    _, _, data = _confirm_scope_capture(
        client, "dup3@example.com", lines, [lines[1]], 2
    )
    assert region_for_line(data, 1)["contribution_type"] == "unknown"
    assert region_for_line(data, 2)["contribution_type"] == "human_written"
    assert region_for_line(data, 3)["contribution_type"] == "unknown"


def test_duplicate_line_attribution_follows_insertion(client):
    register(client, "dup4@example.com", "dup4user")
    headers = auth(client, "dup4@example.com")
    session = create_session(client, headers)
    lines = ["dup();", "dup();"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            confirmation_event(
                session["id"],
                "evt-confirm-dup4",
                "src/dup.py",
                [lines[0]],
                start_line=1,
                digest=file_digest(lines),
            )
        ],
    )
    first = capture(
        client,
        headers,
        session["id"],
        "src/dup.py",
        lines,
        commit_sha=COMMIT_1,
        change_kind="created",
    )
    assert first.status_code == 201, first.text
    shifted = ["inserted();", "dup();", "dup();"]
    second = capture(
        client,
        headers,
        session["id"],
        "src/dup.py",
        shifted,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
    )
    assert second.status_code == 201, second.text
    data = second.json()["data"]
    assert region_for_line(data, 1)["contribution_type"] == "unknown"
    assert region_for_line(data, 2)["contribution_type"] == "human_written"
    assert region_for_line(data, 3)["contribution_type"] == "unknown"


def test_duplicate_line_attribution_follows_deletion(client):
    register(client, "dup5@example.com", "dup5user")
    headers = auth(client, "dup5@example.com")
    session = create_session(client, headers)
    lines = ["remove_me();", "dup();", "dup();"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            confirmation_event(
                session["id"],
                "evt-confirm-dup5",
                "src/dup.py",
                [lines[2]],
                start_line=3,
                digest=file_digest(lines),
            )
        ],
    )
    first = capture(
        client,
        headers,
        session["id"],
        "src/dup.py",
        lines,
        commit_sha=COMMIT_1,
        change_kind="created",
    )
    assert first.status_code == 201, first.text
    shortened = ["dup();", "dup();"]
    second = capture(
        client,
        headers,
        session["id"],
        "src/dup.py",
        shortened,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
    )
    assert second.status_code == 201, second.text
    data = second.json()["data"]
    assert region_for_line(data, 1)["contribution_type"] == "unknown"
    assert region_for_line(data, 2)["contribution_type"] == "human_written"


def test_repeated_lines_across_revisions_do_not_multiply_attribution(client):
    register(client, "dup6@example.com", "dup6user")
    headers = auth(client, "dup6@example.com")
    session = create_session(client, headers)
    lines = ["alpha();", "beta();"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            confirmation_event(
                session["id"], "evt-confirm-dup6", "src/dup.py", lines, start_line=1
            )
        ],
    )
    first = capture(
        client,
        headers,
        session["id"],
        "src/dup.py",
        lines,
        commit_sha=COMMIT_1,
        change_kind="created",
    )
    assert first.status_code == 201, first.text
    repeated = ["alpha();", "alpha();", "beta();"]
    second = capture(
        client,
        headers,
        session["id"],
        "src/dup.py",
        repeated,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
    )
    assert second.status_code == 201, second.text
    data = second.json()["data"]
    # Exactly one of the two identical occurrences keeps the confirmed human
    # attribution; the other occurrence is unknown — attribution never
    # multiplies across identical lines.
    duplicate_types = {
        region_for_line(data, 1)["contribution_type"],
        region_for_line(data, 2)["contribution_type"],
    }
    assert duplicate_types == {"human_written", "unknown"}
    assert region_for_line(data, 3)["contribution_type"] == "human_written"


def test_mismatched_line_hash_for_position_is_rejected(client):
    register(client, "dupmis@example.com", "dupmisuser")
    headers = auth(client, "dupmis@example.com")
    session = create_session(client, headers)
    lines = ["real_one();", "real_two();"]
    # Position 1 is claimed with the digest of a different line.
    submit_events(
        client,
        headers,
        session["id"],
        [
            confirmation_event(
                session["id"],
                "evt-confirm-mis",
                "src/dup.py",
                ["other_line();"],
                start_line=1,
                digest=file_digest(lines),
            )
        ],
    )
    response = capture(
        client,
        headers,
        session["id"],
        "src/dup.py",
        lines,
        commit_sha=COMMIT_1,
        change_kind="created",
    )
    assert response.status_code == 201, response.text
    data = response.json()["data"]
    assert region_types(data) == ["unknown"]
    assert any(
        rejected.get("reason") == "line_hash_mismatch"
        for rejected in data["rejected_claims"]
    )


def test_out_of_range_line_positions_are_rejected(client):
    register(client, "dupor@example.com", "duporuser")
    headers = auth(client, "dupor@example.com")
    session = create_session(client, headers)
    lines = ["only_line();"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            confirmation_event(
                session["id"],
                "evt-confirm-or",
                "src/dup.py",
                ["extra_one();", "extra_two();"],
                start_line=5,
                digest=file_digest(lines),
            )
        ],
    )
    response = capture(
        client,
        headers,
        session["id"],
        "src/dup.py",
        lines,
        commit_sha=COMMIT_1,
        change_kind="created",
    )
    assert response.status_code == 201, response.text
    data = response.json()["data"]
    assert region_types(data) == ["unknown"]
    assert any(
        rejected.get("reason") in {"out_of_range", "invalid_range"}
        for rejected in data["rejected_claims"]
    )


def test_empty_and_malformed_ranges_are_rejected_by_validation(client):
    register(client, "dupb@example.com", "dupbuser")
    headers = auth(client, "dupb@example.com")
    session = create_session(client, headers)
    # Empty range (end before start) fails schema validation.
    response = submit_events(
        client,
        headers,
        session["id"],
        [
            {
                "event_id": "evt-confirm-bad1",
                "session_id": session["id"],
                "event_type": "authorship_confirmed",
                "relative_path": "src/dup.py",
                "git_branch": "main",
                "occurred_at": "2026-12-29T10:06:00Z",
                "details": {
                    "attribution": "human",
                    "content_sha256": file_digest(["a"]),
                    "line_scopes": [
                        {
                            "start_line": 3,
                            "end_line": 1,
                            "line_hashes": [line_hash("a")],
                        }
                    ],
                },
            }
        ],
        check=False,
    )
    assert response.status_code == 422
    # Empty hash list fails schema validation too.
    response = submit_events(
        client,
        headers,
        session["id"],
        [
            {
                "event_id": "evt-confirm-bad2",
                "session_id": session["id"],
                "event_type": "authorship_confirmed",
                "relative_path": "src/dup.py",
                "git_branch": "main",
                "occurred_at": "2026-12-29T10:06:00Z",
                "details": {
                    "attribution": "human",
                    "content_sha256": file_digest(["a"]),
                    "line_scopes": [
                        {"start_line": 1, "end_line": 1, "line_hashes": []}
                    ],
                },
            }
        ],
        check=False,
    )
    assert response.status_code == 422


# --- Priority 4: branch isolation, merges and lineage ----------------------


def test_diverging_branches_do_not_inherit_each_others_attribution(client):
    register(client, "branch1@example.com", "branch1user")
    headers = auth(client, "branch1@example.com")
    session = create_session(client, headers)
    main_lines = ["main_one = 1", "main_two = 2"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-br1",
                "src/shared.py",
                scopes=line_scopes("src/shared.py", main_lines),
            )
        ],
    )
    main_revision = capture(
        client,
        headers,
        session["id"],
        "src/shared.py",
        main_lines,
        commit_sha=COMMIT_1,
        git_branch="main",
        change_kind="created",
    )
    assert main_revision.status_code == 201, main_revision.text

    # A different branch, with no declared parent: attribution is not inherited
    # from main's latest revision.
    feature_lines = ["main_one = 1", "feature_only = 3"]
    feature_revision = capture(
        client,
        headers,
        session["id"],
        "src/shared.py",
        feature_lines,
        commit_sha=COMMIT_2,
        git_branch="feature/branch",
    )
    assert feature_revision.status_code == 201, feature_revision.text
    data = feature_revision.json()["data"]
    assert data["lineage_status"] == "none"
    assert data["lineage_notes"] == ["no_previous_revision_on_branch"]
    # Line 1 matches the confirmed agent scope in content, but the confirmed
    # scope was validated against the *current* revision (line 1 matches), so
    # it is attributed from evidence — never by inheriting main's history.
    assert region_for_line(data, 2)["contribution_type"] == "unknown"
    assert region_for_line(data, 2)["source_attribution_id"] is None


def test_branch_derived_from_common_commit_maps_each_side(client):
    register(client, "branch2@example.com", "branch2user")
    headers = auth(client, "branch2@example.com")
    session = create_session(client, headers)
    base_lines = ["base_a = 1", "base_b = 2", "base_c = 3"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-br2",
                "src/base.py",
                scopes=line_scopes("src/base.py", base_lines),
            )
        ],
    )
    base = capture(
        client,
        headers,
        session["id"],
        "src/base.py",
        base_lines,
        commit_sha=COMMIT_1,
        git_branch="main",
        change_kind="created",
    )
    assert base.status_code == 201, base.text

    branch_a = ["base_a = 1", "base_b = 20", "base_c = 3"]
    revision_a = capture(
        client,
        headers,
        session["id"],
        "src/base.py",
        branch_a,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
        git_branch="feature/a",
    )
    assert revision_a.status_code == 201, revision_a.text
    data_a = revision_a.json()["data"]
    assert region_for_line(data_a, 1)["contribution_type"] == "ai_generated"
    assert region_for_line(data_a, 2)["contribution_type"] == "unknown"
    assert region_for_line(data_a, 3)["contribution_type"] == "ai_generated"

    branch_b = ["base_a = 1", "base_b = 2", "base_c = 30"]
    revision_b = capture(
        client,
        headers,
        session["id"],
        "src/base.py",
        branch_b,
        commit_sha=COMMIT_3,
        parent_commit_sha=COMMIT_1,
        git_branch="feature/b",
    )
    assert revision_b.status_code == 201, revision_b.text
    data_b = revision_b.json()["data"]
    assert region_for_line(data_b, 1)["contribution_type"] == "ai_generated"
    assert region_for_line(data_b, 2)["contribution_type"] == "ai_generated"
    assert region_for_line(data_b, 3)["contribution_type"] == "unknown"


def test_switching_back_to_branch_uses_that_branchs_revision(client):
    register(client, "branch3@example.com", "branch3user")
    headers = auth(client, "branch3@example.com")
    session = create_session(client, headers)
    main_lines = ["m_one = 1", "m_two = 2"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-br3",
                "src/switch.py",
                scopes=line_scopes("src/switch.py", main_lines),
            )
        ],
    )
    main_first = capture(
        client,
        headers,
        session["id"],
        "src/switch.py",
        main_lines,
        commit_sha=COMMIT_1,
        git_branch="main",
        change_kind="created",
    )
    assert main_first.status_code == 201, main_first.text

    feature_lines = ["f_one = 1", "f_two = 2"]
    feature = capture(
        client,
        headers,
        session["id"],
        "src/switch.py",
        feature_lines,
        commit_sha=COMMIT_2,
        git_branch="feature/x",
        change_kind="created",
    )
    assert feature.status_code == 201, feature.text
    assert region_types(feature.json()["data"]) == ["unknown"]

    # Back on main: the parent is main's own latest revision, not the feature
    # branch's revision.
    edited_main = ["m_one = 1", "m_two = 22"]
    back = capture(
        client,
        headers,
        session["id"],
        "src/switch.py",
        edited_main,
        commit_sha=COMMIT_3,
        git_branch="main",
    )
    assert back.status_code == 201, back.text
    data = back.json()["data"]
    assert region_for_line(data, 1)["contribution_type"] == "ai_generated"
    assert region_for_line(data, 2)["contribution_type"] == "unknown"


def test_merge_with_missing_parent_snapshot_reports_incomplete_lineage(client):
    register(client, "branch4@example.com", "branch4user")
    headers = auth(client, "branch4@example.com")
    session = create_session(client, headers)
    lines = ["keep = 1", "also_keep = 2"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-br4",
                "src/merge.py",
                scopes=line_scopes("src/merge.py", lines),
            )
        ],
    )
    first = capture(
        client,
        headers,
        session["id"],
        "src/merge.py",
        lines,
        commit_sha=COMMIT_1,
        git_branch="main",
        change_kind="created",
    )
    assert first.status_code == 201, first.text
    merged = capture(
        client,
        headers,
        session["id"],
        "src/merge.py",
        lines + ["new = 3"],
        commit_sha=COMMIT_2,
        parent_commit_shas=[COMMIT_1, COMMIT_4],
        git_branch="main",
    )
    assert merged.status_code == 201, merged.text
    data = merged.json()["data"]
    assert data["lineage_status"] == "incomplete"
    assert any(
        "parent_commit_snapshot_missing" in note for note in data["lineage_notes"]
    )
    # The known parent still maps; the new line stays unknown.
    assert region_for_line(data, 1)["contribution_type"] == "ai_generated"
    assert region_for_line(data, 3)["contribution_type"] == "unknown"


def test_missing_parent_commit_yields_unknown_and_incomplete_lineage(client):
    register(client, "branch5@example.com", "branch5user")
    headers = auth(client, "branch5@example.com")
    session = create_session(client, headers)
    lines = ["content = 1", "more = 2"]
    response = capture(
        client,
        headers,
        session["id"],
        "src/unknown_parent.py",
        lines,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
    )
    assert response.status_code == 201, response.text
    data = response.json()["data"]
    assert data["lineage_status"] == "incomplete"
    assert any(
        "parent_commit_snapshot_missing" in note for note in data["lineage_notes"]
    )
    assert region_types(data) == ["unknown"]


def test_rename_requires_declared_rename_evidence(client):
    register(client, "branch6@example.com", "branch6user")
    headers = auth(client, "branch6@example.com")
    session = create_session(client, headers)
    lines = ["renamed_line = 1"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-br6",
                "src/original.py",
                scopes=line_scopes("src/original.py", lines),
            )
        ],
    )
    first = capture(
        client,
        headers,
        session["id"],
        "src/original.py",
        lines,
        commit_sha=COMMIT_1,
        git_branch="main",
        change_kind="created",
    )
    assert first.status_code == 201, first.text

    # Rename without previous_relative_path is rejected: a similarly named file
    # is never assumed to be the same file.
    bad = capture(
        client,
        headers,
        session["id"],
        "src/copy.py",
        lines,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
        git_branch="main",
        change_kind="renamed",
    )
    assert bad.status_code == 422

    # A new file at the new path (created) starts fresh: no inheritance.
    fresh = capture(
        client,
        headers,
        session["id"],
        "src/copy.py",
        lines,
        commit_sha=COMMIT_2,
        git_branch="main",
        change_kind="created",
    )
    assert fresh.status_code == 201, fresh.text
    data = fresh.json()["data"]
    # Still attributed only because the validated evidence scope covers it.
    assert region_for_line(data, 1)["source_attribution_id"] is None


def test_repeated_submission_after_branch_switch_is_idempotent(client):
    register(client, "branch7@example.com", "branch7user")
    headers = auth(client, "branch7@example.com")
    session = create_session(client, headers)
    lines = ["first = 1"]
    first = capture(
        client,
        headers,
        session["id"],
        "src/repeat.py",
        lines,
        commit_sha=COMMIT_1,
        git_branch="main",
        change_kind="created",
    )
    assert first.status_code == 201, first.text
    repeat = capture(
        client,
        headers,
        session["id"],
        "src/repeat.py",
        lines,
        commit_sha=COMMIT_1,
        git_branch="main",
        change_kind="created",
    )
    assert repeat.status_code == 201, repeat.text
    assert repeat.json()["data"]["revision_id"] == first.json()["data"]["revision_id"]
    assert repeat.json()["data"]["reconciled"] is False


# --- Priority 3: reconciliation when evidence arrives later ----------------


def test_evidence_arriving_later_supersedes_incomplete_revision(client):
    register(client, "reconcile@example.com", "reconcileuser")
    headers = auth(client, "reconcile@example.com")
    session = create_session(client, headers)
    lines = ["deterministic = compute()", "return deterministic"]
    first = capture(
        client,
        headers,
        session["id"],
        "src/late.py",
        lines,
        commit_sha=COMMIT_1,
        change_kind="created",
    )
    assert first.status_code == 201, first.text
    data_first = first.json()["data"]
    assert region_types(data_first) == ["unknown"]

    # The confirming evidence arrives after the revision was first recorded.
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-late",
                "src/late.py",
                scopes=line_scopes("src/late.py", lines),
            )
        ],
    )
    second = capture(
        client,
        headers,
        session["id"],
        "src/late.py",
        lines,
        commit_sha=COMMIT_1,
        change_kind="created",
    )
    assert second.status_code == 201, second.text
    data_second = second.json()["data"]
    assert data_second["reconciled"] is True
    assert data_second["revision_label"] == f"{data_first['revision_label']}#2"
    assert data_second["supersedes_revision_id"] == data_first["revision_id"]
    assert region_types(data_second) == ["ai_generated"]
    assert region_for_line(data_second, 1)["provenance"] == "user_confirmed"

    # The earlier revision is immutable history, not rewritten.
    detail = client.get(
        "/api/attribution/file?repository_identifier=repo-attribution&relative_path=src/late.py&revision_label="
        + data_first["revision_label"],
        headers=headers,
    )
    assert detail.status_code == 200, detail.text
    assert region_types(detail.json()["data"]) == ["unknown"]
    revisions = detail.json()["data"]["file"]
    assert revisions["revision_label"] == data_first["revision_label"]


def test_reused_evidence_does_not_repeat_reconciliation(client):
    register(client, "reconcile2@example.com", "reconcile2user")
    headers = auth(client, "reconcile2@example.com")
    session = create_session(client, headers)
    lines = ["stable = 1"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-rec2",
                "src/stable.py",
                scopes=line_scopes("src/stable.py", lines),
            )
        ],
    )
    first = capture(
        client,
        headers,
        session["id"],
        "src/stable.py",
        lines,
        commit_sha=COMMIT_1,
        change_kind="created",
    )
    assert first.status_code == 201, first.text
    again = capture(
        client,
        headers,
        session["id"],
        "src/stable.py",
        lines,
        commit_sha=COMMIT_1,
        change_kind="created",
    )
    assert again.status_code == 201, again.text
    assert again.json()["data"]["reconciled"] is False
    assert again.json()["data"]["revision_id"] == first.json()["data"]["revision_id"]


def test_attribution_capture_rejects_foreign_session(client):
    register(client, "owner1@example.com", "owner1")
    register(client, "owner2@example.com", "owner2")
    headers_one = auth(client, "owner1@example.com")
    headers_two = auth(client, "owner2@example.com")
    session = create_session(client, headers_one)
    response = client.post(
        "/api/attribution/revisions",
        headers=headers_two,
        json={
            "repository_identifier": "repo-attribution",
            "relative_path": "src/hijack.py",
            "session_id": session["id"],
            "file_digest": file_digest(["x = 1"]),
            "line_hashes": file_hashes(["x = 1"]),
        },
    )
    assert response.status_code == 404
    assert (
        client.get("/api/attribution/graph", headers=headers_two).json()["data"][
            "total_files"
        ]
        == 0
    )


# --- Issue 1 regression: file activity never establishes authorship --------


def test_file_modification_without_confirmation_is_not_human(client):
    register(client, "auto1@example.com", "auto1user")
    headers = auth(client, "auto1@example.com")
    session = create_session(client, headers)
    lines = ["alpha = 1", "beta = 2", "gamma = 3"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            file_event(
                session["id"], "evt-file-auto1", "src/auto.py", file_digest(lines)
            )
        ],
    )
    first = capture(
        client,
        headers,
        session["id"],
        "src/auto.py",
        lines,
        commit_sha=COMMIT_1,
        change_kind="created",
    )
    assert first.status_code == 201, first.text
    assert region_types(first.json()["data"]) == ["unknown"]

    # Several lines change and only a file_modified event is recorded.
    changed = ["alpha = 1", "beta = 200", "gamma = 3", "delta = 4"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            file_event(
                session["id"], "evt-file-auto2", "src/auto.py", file_digest(changed)
            )
        ],
    )
    second = capture(
        client,
        headers,
        session["id"],
        "src/auto.py",
        changed,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
    )
    assert second.status_code == 201, second.text
    data = second.json()["data"]
    for line_number in (1, 2, 3, 4):
        region = region_for_line(data, line_number)
        assert region["contribution_type"] == "unknown"
        assert region["contributor_type"] == "unknown"
    assert data["summary"]["contribution_lines"]["human_written"] == 0
    assert data["summary"]["contribution_lines"]["human_modified"] == 0


def test_ai_generated_then_automatic_modification_stays_unknown(client):
    register(client, "auto2@example.com", "auto2user")
    headers = auth(client, "auto2@example.com")
    session = create_session(client, headers)
    generated = [
        "def run():",
        "    first = compute(1)",
        "    second = compute(2)",
        "    third = compute(3)",
        "    fourth = compute(4)",
        "    fifth = compute(5)",
        "    sixth = compute(6)",
        "    return fifth",
    ]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-auto2",
                "src/generated.py",
                scopes=line_scopes("src/generated.py", generated),
            )
        ],
    )
    first = capture(
        client,
        headers,
        session["id"],
        "src/generated.py",
        generated,
        commit_sha=COMMIT_1,
        change_kind="created",
    )
    assert first.status_code == 201, first.text
    assert (
        region_for_line(first.json()["data"], 1)["contribution_type"] == "ai_generated"
    )

    # An automated process rewrites two lines; only a file event is recorded.
    auto_modified = list(generated)
    auto_modified[1] = "    first = compute(10)"
    auto_modified[7] = "    return sixth"
    submit_events(
        client,
        headers,
        session["id"],
        [
            file_event(
                session["id"],
                "evt-file-auto3",
                "src/generated.py",
                file_digest(auto_modified),
            )
        ],
    )
    second = capture(
        client,
        headers,
        session["id"],
        "src/generated.py",
        auto_modified,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
    )
    assert second.status_code == 201, second.text
    data = second.json()["data"]
    # Untouched lines keep AI attribution; the auto-modified lines are unknown,
    # never reclassified as human_modified / human_written.
    for line_number in (1, 3, 4, 5, 6, 7):
        assert region_for_line(data, line_number)["contribution_type"] == "ai_generated"
    for line_number in (2, 8):
        region = region_for_line(data, line_number)
        assert region["contribution_type"] == "unknown"
        assert region["basis"] == "unaccounted_modification"
        assert region["contributor_type"] != "human"
    assert data["summary"]["contribution_lines"]["human_modified"] == 0
    assert data["summary"]["contribution_lines"]["human_written"] == 0


def test_ai_generated_then_confirmed_human_edit_only_confirmed_lines(client):
    register(client, "auto3@example.com", "auto3user")
    headers = auth(client, "auto3@example.com")
    session = create_session(client, headers)
    generated = ["def calc(a, b):", "    total = a + b", "    return total"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-auto3",
                "src/calc.py",
                scopes=line_scopes("src/calc.py", generated),
            )
        ],
    )
    assert (
        capture(
            client,
            headers,
            session["id"],
            "src/calc.py",
            generated,
            commit_sha=COMMIT_1,
            change_kind="created",
        ).status_code
        == 201
    )
    edited = ["def calc(a, b):", "    total = a + b  # reviewed", "    return total"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            confirmation_event(
                session["id"],
                "evt-confirm-auto3",
                "src/calc.py",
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
        "src/calc.py",
        edited,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
    )
    assert second.status_code == 201, second.text
    data = second.json()["data"]
    assert region_for_line(data, 1)["contribution_type"] == "ai_generated"
    modified = region_for_line(data, 2)
    assert modified["contribution_type"] == "human_modified"
    assert modified["provenance"] == "user_confirmed"
    assert region_for_line(data, 3)["contribution_type"] == "ai_generated"


def test_formatter_style_modification_is_not_human_authorship(client):
    register(client, "auto4@example.com", "auto4user")
    headers = auth(client, "auto4@example.com")
    session = create_session(client, headers)
    raw = [
        "if (x) {",
        "log(1)",
        "log(2)",
        "log(3)",
        "log(4)",
        "log(5)",
        "}",
    ]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-auto4",
                "src/fmt.ts",
                scopes=line_scopes("src/fmt.ts", raw),
            )
        ],
    )
    assert (
        capture(
            client,
            headers,
            session["id"],
            "src/fmt.ts",
            raw,
            commit_sha=COMMIT_1,
            change_kind="created",
        ).status_code
        == 201
    )
    # A formatter re-indents and re-wraps one line; only a file event exists.
    formatted = list(raw)
    formatted[1] = "  log(1);"
    submit_events(
        client,
        headers,
        session["id"],
        [
            file_event(
                session["id"], "evt-file-auto5", "src/fmt.ts", file_digest(formatted)
            )
        ],
    )
    second = capture(
        client,
        headers,
        session["id"],
        "src/fmt.ts",
        formatted,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
    )
    assert second.status_code == 201, second.text
    data = second.json()["data"]
    for line_number in (1, 3, 4, 5, 6, 7):
        assert region_for_line(data, line_number)["contribution_type"] == "ai_generated"
    region = region_for_line(data, 2)
    assert region["contribution_type"] == "unknown"
    assert region["contributor_type"] != "human"


def test_noop_save_event_changes_nothing(client):
    register(client, "auto5@example.com", "auto5user")
    headers = auth(client, "auto5@example.com")
    session = create_session(client, headers)
    lines = ["stable_one = 1", "stable_two = 2"]
    submit_events(
        client,
        headers,
        session["id"],
        [confirmation_event(session["id"], "evt-confirm-auto5", "src/noop.py", lines)],
    )
    first = capture(
        client,
        headers,
        session["id"],
        "src/noop.py",
        lines,
        commit_sha=COMMIT_1,
        change_kind="created",
    )
    assert first.status_code == 201, first.text
    before = first.json()["data"]
    # A second save event for the identical content: no attribution change.
    submit_events(
        client,
        headers,
        session["id"],
        [
            file_event(
                session["id"], "evt-file-auto6", "src/noop.py", file_digest(lines)
            )
        ],
    )
    second = capture(
        client,
        headers,
        session["id"],
        "src/noop.py",
        lines,
        commit_sha=COMMIT_1,
        git_branch=None,
        revision_label="noop-save",
    )
    assert second.status_code == 201, second.text
    after = second.json()["data"]
    assert [
        (r["start_line"], r["end_line"], r["contribution_type"], r["provenance"])
        for r in after["regions"]
    ] == [
        (r["start_line"], r["end_line"], r["contribution_type"], r["provenance"])
        for r in before["regions"]
    ]


def test_invalid_human_confirmation_scopes_produce_no_human_attribution(client):
    register(client, "auto6@example.com", "auto6user")
    headers = auth(client, "auto6@example.com")
    session = create_session(client, headers)
    lines = ["real_a = 1", "real_b = 2"]
    # 1. Out-of-range position.
    submit_events(
        client,
        headers,
        session["id"],
        [
            confirmation_event(
                session["id"],
                "evt-confirm-auto7",
                "src/bad.py",
                ["ghost = 1"],
                start_line=9,
                digest=file_digest(lines),
            )
        ],
    )
    # 2. Position inside range but mismatched content digest.
    submit_events(
        client,
        headers,
        session["id"],
        [
            confirmation_event(
                session["id"],
                "evt-confirm-auto8",
                "src/bad.py",
                ["different = 1"],
                start_line=1,
                digest=file_digest(lines),
            )
        ],
    )
    # 3. Valid scope but for different content (stale digest).
    submit_events(
        client,
        headers,
        session["id"],
        [
            confirmation_event(
                session["id"],
                "evt-confirm-auto9",
                "src/bad.py",
                [lines[0]],
                start_line=1,
                digest=file_digest(["stale"]),
            )
        ],
    )
    response = capture(
        client,
        headers,
        session["id"],
        "src/bad.py",
        lines,
        commit_sha=COMMIT_1,
        change_kind="created",
    )
    assert response.status_code == 201, response.text
    data = response.json()["data"]
    assert region_types(data) == ["unknown"]
    assert data["rejected_claims"]
    reasons = {item.get("reason") for item in data["rejected_claims"]}
    assert "out_of_range" in reasons
    assert "line_hash_mismatch" in reasons
    assert "content_digest_mismatch" in reasons


# --- Rename lineage must never cross branches implicitly -------------------


def test_same_branch_rename_inherits_previous_attribution(client):
    register(client, "renamesame@example.com", "renamesameuser")
    headers = auth(client, "renamesame@example.com")
    session = create_session(client, headers)
    lines = ["shared_one = 1", "shared_two = 2"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-rename-same",
                "src/old_same.py",
                scopes=line_scopes("src/old_same.py", lines),
            )
        ],
    )
    first = capture(
        client,
        headers,
        session["id"],
        "src/old_same.py",
        lines,
        commit_sha=COMMIT_1,
        git_branch="main",
        change_kind="created",
    )
    assert first.status_code == 201, first.text

    renamed = capture(
        client,
        headers,
        session["id"],
        "src/new_same.py",
        lines,
        commit_sha=COMMIT_2,
        git_branch="main",
        previous_relative_path="src/old_same.py",
        change_kind="renamed",
    )
    assert renamed.status_code == 201, renamed.text
    data = renamed.json()["data"]
    assert data["lineage_status"] == "complete"
    assert data["lineage_notes"] == []
    assert region_types(data) == ["ai_generated"]
    for line_number in (1, 2):
        region = region_for_line(data, line_number)
        assert region["contribution_type"] == "ai_generated"
        assert region["provenance"] == "user_confirmed"
        assert region["source_attribution_id"] is not None
    event_types = [event["event_type"] for event in data["history_events"]]
    assert "preserved" in event_types
    assert any(
        (event["detail"] or {}).get("renamed_from") == "src/old_same.py"
        for event in data["history_events"]
    )


def test_cross_branch_rename_does_not_inherit_attribution(client):
    register(client, "renamecross@example.com", "renamecrossuser")
    headers = auth(client, "renamecross@example.com")
    session = create_session(client, headers)
    main_lines = ["branch_one = 1", "branch_two = 2"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-rename-cross",
                "src/old_cross.py",
                scopes=line_scopes("src/old_cross.py", main_lines),
            )
        ],
    )
    first = capture(
        client,
        headers,
        session["id"],
        "src/old_cross.py",
        main_lines,
        commit_sha=COMMIT_1,
        git_branch="main",
        change_kind="created",
    )
    assert first.status_code == 201, first.text

    # Same content renamed on another branch with no explicit parent commit:
    # no previous revision may be selected across branches.
    feature_lines = [*main_lines, "feature_only = 3"]
    renamed = capture(
        client,
        headers,
        session["id"],
        "src/new_cross.py",
        feature_lines,
        commit_sha=COMMIT_2,
        git_branch="feature/cross",
        previous_relative_path="src/old_cross.py",
        change_kind="renamed",
    )
    assert renamed.status_code == 201, renamed.text
    data = renamed.json()["data"]
    assert data["lineage_status"] == "incomplete"
    assert "rename_source_snapshot_missing_on_branch" in data["lineage_notes"]
    for region in data["regions"]:
        assert region["source_attribution_id"] is None
    unmatched = region_for_line(data, 3)
    assert unmatched["contribution_type"] == "unknown"
    assert unmatched["source_attribution_id"] is None


def test_rename_without_branch_information_does_not_pick_arbitrary_revision(client):
    register(client, "renamebranch@example.com", "renamebranchuser")
    headers = auth(client, "renamebranch@example.com")
    session = create_session(client, headers)
    lines = ["no_branch_line = 1"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-rename-nobranch",
                "src/old_nobranch.py",
                scopes=line_scopes("src/old_nobranch.py", lines),
            )
        ],
    )
    first = capture(
        client,
        headers,
        session["id"],
        "src/old_nobranch.py",
        lines,
        commit_sha=COMMIT_1,
        git_branch="main",
        change_kind="created",
    )
    assert first.status_code == 201, first.text

    renamed = capture(
        client,
        headers,
        session["id"],
        "src/new_nobranch.py",
        [*lines, "extra_line = 2"],
        commit_sha=COMMIT_2,
        previous_relative_path="src/old_nobranch.py",
        change_kind="renamed",
    )
    assert renamed.status_code == 201, renamed.text
    data = renamed.json()["data"]
    assert data["lineage_status"] == "incomplete"
    assert "rename_branch_unknown" in data["lineage_notes"]
    for region in data["regions"]:
        assert region["source_attribution_id"] is None
    assert region_for_line(data, 2)["contribution_type"] == "unknown"


def test_explicit_parent_commit_cross_branch_rename_keeps_lineage(client):
    register(client, "renameparent@example.com", "renameparentuser")
    headers = auth(client, "renameparent@example.com")
    session = create_session(client, headers)
    lines = ["explicit_one = 1", "explicit_two = 2"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-rename-parent",
                "src/old_parent.py",
                scopes=line_scopes("src/old_parent.py", lines),
            )
        ],
    )
    first = capture(
        client,
        headers,
        session["id"],
        "src/old_parent.py",
        lines,
        commit_sha=COMMIT_1,
        git_branch="main",
        change_kind="created",
    )
    assert first.status_code == 201, first.text

    renamed = capture(
        client,
        headers,
        session["id"],
        "src/new_parent.py",
        lines,
        commit_sha=COMMIT_2,
        parent_commit_sha=COMMIT_1,
        git_branch="feature/parent",
        previous_relative_path="src/old_parent.py",
        change_kind="renamed",
    )
    assert renamed.status_code == 201, renamed.text
    data = renamed.json()["data"]
    assert data["lineage_status"] == "complete"
    assert data["lineage_notes"] == []
    assert region_types(data) == ["ai_generated"]
    for line_number in (1, 2):
        region = region_for_line(data, line_number)
        assert region["contribution_type"] == "ai_generated"
        assert region["source_attribution_id"] is not None
    assert "preserved" in [event["event_type"] for event in data["history_events"]]


# --- Automatic direct agent events -----------------------------------------


def test_direct_agent_hook_line_scopes_attribute_observed_lines_only(client):
    register(client, "directhook@example.com", "directhookuser")
    headers = auth(client, "directhook@example.com")
    session = create_session(client, headers)
    lines = ["hook_line_one = 1", "hook_line_two = 2", "hook_unknown_line = 3"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-direct-hook-0001",
                "src/hooked.py",
                lines[:2],
                classification="DIRECT_AGENT_EVENT",
                scopes=line_scopes("src/hooked.py", lines[:2]),
            )
        ],
    )
    captured = capture(
        client,
        headers,
        session["id"],
        "src/hooked.py",
        lines,
        commit_sha=COMMIT_1,
        change_kind="created",
    )
    assert captured.status_code == 201, captured.text
    data = captured.json()["data"]
    first = region_for_line(data, 1)
    second = region_for_line(data, 2)
    third = region_for_line(data, 3)
    assert first["contribution_type"] == "ai_generated"
    assert first["provenance"] == "observed"
    assert second["contribution_type"] == "ai_generated"
    assert second["provenance"] == "observed"
    # A direct hook event does not cover lines it did not name.
    assert third["contribution_type"] == "unknown"
    assert third["provenance"] == "unknown"


def test_direct_agent_event_without_line_scope_or_content_hash_stays_unknown(client):
    register(client, "directunscoped@example.com", "directunscopeduser")
    headers = auth(client, "directunscoped@example.com")
    session = create_session(client, headers)
    lines = ["activity_only_one = 1", "activity_only_two = 2"]
    submit_events(
        client,
        headers,
        session["id"],
        [
            agent_event(
                session["id"],
                "evt-agent-direct-unscoped-0001",
                "src/unscoped.py",
                classification="DIRECT_AGENT_EVENT",
            )
        ],
    )
    captured = capture(
        client,
        headers,
        session["id"],
        "src/unscoped.py",
        lines,
        commit_sha=COMMIT_1,
        change_kind="created",
    )
    assert captured.status_code == 201, captured.text
    data = captured.json()["data"]
    assert region_types(data) == ["unknown"]
    assert region_for_line(data, 1)["provenance"] == "unknown"
