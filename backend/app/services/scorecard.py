"""Deterministic, evidence-backed evaluation of an AI-assisted contribution.

The evaluator is a pure function of an evidence snapshot: it never reads the
database, never performs verification and never invents evidence. The same
snapshot always produces the same dimension scores, the same overall result
and the same ``result_digest``.

Rules enforced here:

1. A missing evidence category never silently receives full marks.
2. A verified signature never implies the code is correct.
3. Passing tests never imply reviewer approval.
4. Reviewer approval never implies owner attestation.
5. User-confirmed attribution is never promoted to verified attribution.
6. Unknown information stays unknown.
7. Scores are reproducible from the same evidence snapshot.
"""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Any

from app.services.scorecard_definition import (
    AGENT_CLASSIFICATION_PROVENANCE,
    ATTRIBUTION_PROVENANCE_SCORES,
    CLASSIFICATION_BANDS,
    COMPLETENESS_PRECISION,
    DIMENSIONS,
    EVIDENCE_CHAIN_SCORES,
    GATED_CLASSIFICATION_CAP,
    GATING_REQUIREMENTS,
    INSUFFICIENT_EVIDENCE_RULES,
    MAX_EVIDENCE_REFERENCES,
    SCORECARD_SCHEMA_VERSION,
    SCORING_DEFINITION_VERSION,
    TRANSPARENCY_SCORES,
    Criterion,
    Dimension,
)
from app.services.scorecard_evidence import canonical_json, snapshot_digest

_EVIDENCE_STATUSES = {"satisfied", "partial"}


def _evidence(kind: str, reference: str, detail: str) -> dict[str, str]:
    return {"kind": kind, "reference": reference, "detail": detail}


def _criterion(
    definition: Criterion,
    *,
    score: int,
    status: str,
    reason: str,
    evidence: list[dict[str, str]] | None = None,
    missing: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "key": definition.key,
        "title": definition.title,
        "score": score,
        "max_score": definition.max_score,
        "status": status,
        "reason": reason,
        "evidence": (evidence or [])[:MAX_EVIDENCE_REFERENCES],
        "missing_requirements": missing or [],
    }


def _criterion_by_key(dimension: Dimension, key: str) -> Criterion:
    for item in dimension.criteria:
        if item.key == key:
            return item
    raise KeyError(f"Unknown criterion {key} in dimension {dimension.key}")


def _dimension_result(
    definition: Dimension, criteria: list[dict[str, Any]], reason: str
) -> dict[str, Any]:
    score = sum(item["score"] for item in criteria)
    max_score = sum(item["max_score"] for item in criteria)
    evidenced = sum(1 for item in criteria if item["status"] in _EVIDENCE_STATUSES)
    if score == max_score:
        provenance_status = "evidence_backed"
    elif score > 0:
        provenance_status = "partially_evidenced"
    else:
        provenance_status = "missing_evidence"
    missing = [
        requirement for item in criteria for requirement in item["missing_requirements"]
    ]
    evidence = [entry for item in criteria for entry in item["evidence"]]
    return {
        "key": definition.key,
        "title": definition.title,
        "weight": definition.weight,
        "score": score,
        "max_score": max_score,
        "provenance_status": provenance_status,
        "reason": reason,
        "evidence": evidence[:MAX_EVIDENCE_REFERENCES],
        "missing_requirements": missing,
        "criteria_with_evidence": evidenced,
        "criteria_total": len(criteria),
        "criteria": criteria,
    }


def _warning(code: str, severity: str, message: str) -> dict[str, str]:
    return {"code": code, "severity": severity, "message": message}


def _action(code: str, action: str, reason: str) -> dict[str, str]:
    return {"code": code, "action": action, "reason": reason}


def _all(snapshot: dict[str, Any], key: str) -> list[dict[str, Any]]:
    return [item for session in snapshot["sessions"] for item in session[key]]


def _commit_shas(snapshot: dict[str, Any]) -> list[str]:
    return sorted(
        {
            commit["commit_sha"]
            for commit in _all(snapshot, "commits")
            if commit.get("commit_sha")
        }
    )


def _run_sort_key(run: dict[str, Any]) -> tuple[str, str]:
    return (run.get("completed_at") or run.get("occurred_at") or "", run["event_id"])


# ---------------------------------------------------------------------------
# Dimension A - origin traceability
# ---------------------------------------------------------------------------


def _evaluate_origin(snapshot: dict[str, Any]) -> dict[str, Any]:
    definition = next(d for d in DIMENSIONS if d.key == "origin_traceability")
    sessions = snapshot["sessions"]
    commits = _all(snapshot, "commits")
    warnings: list[dict[str, str]] = []
    actions: list[dict[str, str]] = []
    criteria: list[dict[str, Any]] = []

    if sessions:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "session_linked"),
                score=5,
                status="satisfied",
                reason=f"{len(sessions)} development session(s) are linked to this contribution.",
                evidence=[
                    _evidence(
                        "development_session",
                        session["session_id"],
                        f"{session['repository_identifier']} · status {session['status']}",
                    )
                    for session in sessions
                ],
            )
        )
    else:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "session_linked"),
                score=0,
                status="missing",
                reason="No development session is linked to this contribution.",
                missing=["A development session covering this contribution"],
            )
        )
        warnings.append(
            _warning(
                "missing_development_session",
                "warning",
                "No development session evidence is linked to this contribution.",
            )
        )
        actions.append(
            _action(
                "link_development_session",
                "Link this contribution to the development session that produced it.",
                "Origin traceability cannot be evaluated without session evidence.",
            )
        )

    total_events = sum(session["event_count"] for session in sessions)
    if total_events > 0:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "evidence_events_present"),
                score=4,
                status="satisfied",
                reason=f"{total_events} evidence event(s) are recorded for the linked session(s).",
                evidence=[
                    _evidence(
                        "evidence_events",
                        session["session_id"],
                        f"{session['event_count']} event(s); chain integrity "
                        f"{session['integrity']['status']}",
                    )
                    for session in sessions
                ],
            )
        )
    else:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "evidence_events_present"),
                score=0,
                status="missing",
                reason="No evidence events were recorded for the linked session(s).",
                missing=["Recorded development evidence events"],
            )
        )
        if sessions:
            actions.append(
                _action(
                    "record_session_evidence",
                    "Record development evidence events for the linked session.",
                    "The linked session carries no evidence events.",
                )
            )

    if commits:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "git_commit_evidence"),
                score=5,
                status="satisfied",
                reason=f"{len(commits)} commit-created evidence record(s) link this contribution to Git history.",
                evidence=[
                    _evidence(
                        "git_commit",
                        commit["commit_sha"],
                        f"branch {commit.get('git_branch') or 'unknown'} · "
                        f"{commit['changed_path_count']} changed path(s)",
                    )
                    for commit in commits
                ],
            )
        )
    else:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "git_commit_evidence"),
                score=0,
                status="missing",
                reason="No commit-created Git evidence is linked to this contribution.",
                missing=["Commit-created Git evidence for the contribution"],
            )
        )
        actions.append(
            _action(
                "record_git_evidence",
                "Record commit-created Git evidence for this contribution.",
                "No Git commit evidence supports the origin of this contribution.",
            )
        )

    commit_paths = sum(session["correlation"]["commit_paths"] for session in sessions)
    unmatched = sum(
        session["correlation"]["unmatched_commit_paths"] for session in sessions
    )
    truncated = any(commit["changed_paths_truncated"] for commit in commits)
    if commits and commit_paths > 0 and unmatched == 0 and not truncated:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "changed_files_correlated"),
                score=4,
                status="satisfied",
                reason="Every committed path has matching session file activity.",
                evidence=[
                    _evidence(
                        "correlation",
                        session["session_id"],
                        f"{session['correlation']['commit_paths']} committed path(s) "
                        "matched observed file activity",
                    )
                    for session in sessions
                ],
            )
        )
    elif commits and commit_paths > 0:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "changed_files_correlated"),
                score=2,
                status="partial",
                reason=(
                    f"{unmatched} committed path(s) have no matching session file "
                    "activity, or changed-path metadata was truncated."
                ),
                evidence=[
                    _evidence(
                        "correlation",
                        session["session_id"],
                        f"unmatched committed paths: "
                        f"{session['correlation']['unmatched_commit_paths']}",
                    )
                    for session in sessions
                ],
                missing=[
                    "Full correlation between committed paths and session activity"
                ],
            )
        )
        warnings.append(
            _warning(
                "incomplete_path_correlation",
                "warning",
                f"{unmatched} committed path(s) are not corroborated by session file activity.",
            )
        )
    else:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "changed_files_correlated"),
                score=0,
                status="missing",
                reason="No committed path metadata is available to correlate with session activity.",
                missing=["Changed-path metadata correlated with session file activity"],
            )
        )

    passport = snapshot["development_passport"]
    artifact = snapshot["artifact"]
    artifact_linked_events = [
        event_id
        for session in sessions
        for event_id in session["artifact_linked_event_ids"]
    ]
    digest_bound = bool(
        passport
        and artifact
        and passport["artifact_id"] == artifact["id"]
        and passport["evidence_digest"] == artifact["content_hash"]
    )
    if digest_bound or artifact_linked_events:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "artifact_evidence_binding"),
                score=2,
                status="satisfied",
                reason=(
                    "The reviewed artifact is bound to its evidence record by a "
                    "development-passport digest or by evidence events referencing it."
                ),
                evidence=(
                    [
                        _evidence(
                            "development_passport",
                            passport["passport_id"],
                            f"evidence digest {passport['evidence_digest']} matches the artifact content hash",
                        )
                    ]
                    if digest_bound and passport
                    else []
                )
                + [
                    _evidence(
                        "artifact_linked_event",
                        event_id,
                        "Evidence event references this artifact",
                    )
                    for event_id in artifact_linked_events
                ],
            )
        )
    elif passport:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "artifact_evidence_binding"),
                score=1,
                status="partial",
                reason=(
                    "A development passport exists but is not bound to a reviewed "
                    "artifact content hash."
                ),
                evidence=[
                    _evidence(
                        "development_passport",
                        passport["passport_id"],
                        f"evidence digest {passport['evidence_digest']}",
                    )
                ],
                missing=["A submitted development passport bound to this artifact"],
            )
        )
    else:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "artifact_evidence_binding"),
                score=0,
                status="missing",
                reason="No development passport or artifact-linked evidence event binds this contribution to its evidence.",
                missing=["A development passport or artifact-linked evidence event"],
            )
        )
        actions.append(
            _action(
                "bind_evidence_record",
                "Create and submit a development passport so the reviewed artifact is bound to its evidence.",
                "The contribution is not bound to a consolidated evidence record.",
            )
        )

    reason = (
        "Origin links are evaluated from linked development sessions, recorded "
        "evidence events, commit evidence and artifact/evidence binding."
    )
    return {
        "dimension": _dimension_result(definition, criteria, reason),
        "warnings": warnings,
        "actions": actions,
    }


# ---------------------------------------------------------------------------
# Dimension B - human/AI attribution quality
# ---------------------------------------------------------------------------


def _attribution_claim(snapshot: dict[str, Any]) -> dict[str, Any]:
    generation = snapshot["generation_record"]
    agent_events = _all(snapshot, "agent_events")
    file_activity = any(
        session["observed_file_path_count"] > 0 for session in snapshot["sessions"]
    )
    notes: list[str] = []

    if generation and generation.get("present"):
        if generation.get("content_hash_matches_artifact"):
            claim = "ai_generated"
            basis = "server_recorded_generation"
            notes.append(
                "A server-recorded generation record is bound to this exact artifact "
                "content hash; the model identity is provider-reported."
            )
        else:
            claim = "human_modified"
            basis = "server_recorded_generation"
            notes.append(
                "A server-recorded generation record exists but its content hash "
                "differs from the artifact, so the submitted content was modified "
                "after generation."
            )
    elif agent_events:
        classifications = {
            event.get("classification")
            for event in agent_events
            if event.get("classification")
        }
        strong = classifications & {
            "DIRECT_AGENT_EVENT",
            "USER_CONFIRMED_AGENT_ACTIVITY",
        }
        if not strong:
            claim = "unknown"
            basis = "inferred_from_activity"
            notes.append(
                "Only inferred activity classifications were recorded; inferred "
                "activity is not attribution."
            )
        elif file_activity:
            claim = "collaborative"
            basis = "integration_reported_agent_event"
            notes.append(
                "Agent activity and file activity are both recorded; the presence "
                "of an agent session is not proof that all changes were AI-generated."
            )
        else:
            claim = "ai_generated"
            basis = "integration_reported_agent_event"
            notes.append(
                "Agent activity was reported for this contribution; no server "
                "generation record binds the artifact content."
            )
    else:
        claim = "unknown"
        basis = "unknown"
        notes.append(
            "No attribution evidence is available. Human-written authorship cannot "
            "be established from development activity alone."
        )

    if file_activity and claim == "ai_generated":
        notes.append(
            "File activity was recorded alongside the attribution evidence; the "
            "contribution may include human-modified content."
        )

    return {
        "claim": claim,
        "basis": basis,
        "verified": False,
        "notes": notes,
    }


def _evaluate_attribution(snapshot: dict[str, Any]) -> dict[str, Any]:
    definition = next(d for d in DIMENSIONS if d.key == "attribution_quality")
    generation = snapshot["generation_record"]
    artifact = snapshot["artifact"]
    agent_events = _all(snapshot, "agent_events")
    warnings: list[dict[str, str]] = []
    actions: list[dict[str, str]] = []
    criteria: list[dict[str, Any]] = []
    claim = _attribution_claim(snapshot)

    bound_generation = bool(
        generation
        and generation.get("present")
        and generation.get("content_hash_matches_artifact")
        and generation.get("owner_matches_artifact")
    )

    if bound_generation:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "attribution_evidence_present"),
                score=5,
                status="satisfied",
                reason=(
                    "A server-owned generation record is bound to this artifact's "
                    "content hash."
                ),
                evidence=[
                    _evidence(
                        "generation_record",
                        generation["generation_id"],
                        f"content hash matches the artifact; attribution type "
                        f"{generation.get('attribution_type')}",
                    )
                ],
            )
        )
    elif generation and generation.get("present"):
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "attribution_evidence_present"),
                score=0,
                status="missing",
                reason=(
                    "A generation record exists but is not bound to this artifact's "
                    "content hash or owner."
                ),
                evidence=[
                    _evidence(
                        "generation_record",
                        generation["generation_id"],
                        "content hash or owner does not match the artifact",
                    )
                ],
                missing=[
                    "A generation record bound to this exact artifact content hash"
                ],
            )
        )
        warnings.append(
            _warning(
                "incomplete_attribution",
                "warning",
                "The generation record does not match this artifact's content hash.",
            )
        )
    elif agent_events:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "attribution_evidence_present"),
                score=3,
                status="partial",
                reason=(
                    "Classified agent-activity evidence exists, but no server "
                    "generation record binds the artifact content."
                ),
                evidence=[
                    _evidence(
                        "agent_activity",
                        event["event_id"],
                        f"{event.get('agent_name') or 'unknown agent'} · "
                        f"classification {event.get('classification')}",
                    )
                    for event in agent_events
                ],
                missing=["A server-recorded generation record bound to this artifact"],
            )
        )
    else:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "attribution_evidence_present"),
                score=0,
                status="missing",
                reason="No attribution evidence is recorded for this contribution.",
                missing=["Attribution evidence for this contribution"],
            )
        )
        warnings.append(
            _warning(
                "incomplete_attribution",
                "warning",
                "No attribution evidence supports a human or AI attribution claim.",
            )
        )
        actions.append(
            _action(
                "record_attribution_evidence",
                "Record attribution evidence for this contribution (server generation record or classified agent activity).",
                "Attribution cannot be evaluated without attribution evidence.",
            )
        )

    tiers = [
        AGENT_CLASSIFICATION_PROVENANCE.get(
            event.get("classification") or "", "unknown"
        )
        for event in agent_events
    ]
    if bound_generation:
        strongest = "server_recorded_generation"
    elif tiers:
        strongest = max(
            tiers, key=lambda tier: ATTRIBUTION_PROVENANCE_SCORES.get(tier, 0)
        )
    else:
        strongest = "unknown"
    strength_score = ATTRIBUTION_PROVENANCE_SCORES.get(strongest, 0)
    strength_status = (
        "satisfied"
        if strength_score == 5
        else "partial"
        if strength_score
        else "missing"
    )
    strength_reason = {
        "server_recorded_generation": (
            "Attribution rests on a server-recorded generation record bound to the "
            "artifact content hash."
        ),
        "integration_reported_agent_event": (
            "Attribution rests on agent events reported by an integration. This is "
            "not independently verified attribution."
        ),
        "user_confirmed_agent_activity": (
            "Attribution rests on user-confirmed agent activity. User confirmation "
            "is not equivalent to independently verified attribution."
        ),
        "inferred_from_activity": (
            "Attribution is inferred from observed activity and remains inferred."
        ),
        "unknown": "No attribution provenance is available.",
    }[strongest]
    criteria.append(
        _criterion(
            _criterion_by_key(definition, "attribution_provenance_strength"),
            score=strength_score,
            status=strength_status,
            reason=strength_reason,
            evidence=[
                _evidence(
                    "attribution_provenance",
                    strongest,
                    f"provenance tier score {strength_score}/5",
                )
            ],
            missing=(
                []
                if strength_score == 5
                else ["Independently verified attribution evidence"]
            ),
        )
    )
    if strongest in {"user_confirmed_agent_activity", "inferred_from_activity"}:
        warnings.append(
            _warning(
                "unverified_attribution",
                "warning",
                f"Attribution provenance is {strongest}; it is not independently verified.",
            )
        )

    model_id = None
    model_source = None
    if generation and generation.get("present") and generation.get("ai_model"):
        model_id = generation["ai_model"]
        model_source = "server_recorded_generation"
    elif artifact and artifact.get("ai_model"):
        model_id = artifact["ai_model"]
        model_source = "artifact_generation_metadata"
    else:
        for event in agent_events:
            if event.get("model_id"):
                model_id = event["model_id"]
                model_source = f"agent_activity:{event.get('classification')}"
                break
    provider_known = bool(
        (generation and generation.get("present") and generation.get("provider"))
        or (
            generation
            and generation.get("present")
            and generation.get("requested_model")
        )
    )
    if model_id and provider_known:
        model_score = 3
        model_status = "satisfied"
        model_reason = f"Model identity is known from {model_source}, with provider or requested-model metadata."
        model_missing: list[str] = []
    elif model_id:
        model_score = 2
        model_status = "partial"
        model_reason = (
            f"Model identity is known from {model_source}, but provider and "
            "requested-model metadata are missing."
        )
        model_missing = ["Provider or requested-model metadata"]
    else:
        model_score = 0
        model_status = "unknown"
        model_reason = "No AI model identity is recorded; the model remains unknown."
        model_missing = ["AI model identity"]
        warnings.append(
            _warning(
                "unknown_ai_model",
                "warning",
                "No AI model identity is recorded for this contribution.",
            )
        )
        actions.append(
            _action(
                "record_model_metadata",
                "Record the AI model identity for this contribution.",
                "The AI model is unknown, so attribution cannot be evaluated fully.",
            )
        )
    criteria.append(
        _criterion(
            _criterion_by_key(definition, "model_metadata_completeness"),
            score=model_score,
            status=model_status,
            reason=model_reason,
            evidence=(
                [_evidence("ai_model", model_id, f"reported by {model_source}")]
                if model_id
                else []
            ),
            missing=model_missing,
        )
    )

    classified = [
        event
        for event in agent_events
        if event.get("classification") and event.get("affected_paths")
    ]
    if agent_events and len(classified) == len(agent_events):
        coverage_score = 2
        coverage_status = "satisfied"
        coverage_reason = "Every recorded agent event keeps its own classification and affected paths."
        coverage_missing: list[str] = []
    elif agent_events:
        coverage_score = 1
        coverage_status = "partial"
        coverage_reason = (
            "Some agent events lack a classification or affected paths, so "
            "per-change attribution coverage is incomplete."
        )
        coverage_missing = ["Classification and affected paths for every agent event"]
        warnings.append(
            _warning(
                "incomplete_attribution",
                "warning",
                "Agent activity evidence lacks complete per-change classification.",
            )
        )
    else:
        coverage_score = 0
        coverage_status = "missing"
        coverage_reason = (
            "No per-change attribution classification evidence is recorded."
        )
        coverage_missing = ["Per-change attribution classification"]
    criteria.append(
        _criterion(
            _criterion_by_key(definition, "change_classification_coverage"),
            score=coverage_score,
            status=coverage_status,
            reason=coverage_reason,
            evidence=[
                _evidence(
                    "agent_classification",
                    event["event_id"],
                    f"{event.get('classification')} · "
                    f"{len(event.get('affected_paths') or [])} affected path(s)",
                )
                for event in agent_events
            ],
            missing=coverage_missing,
        )
    )

    reason = (
        "Attribution quality is evaluated from attribution evidence, its "
        "provenance tier, model metadata and per-change classification. Claims "
        "are reported with their provenance and are never promoted."
    )
    return {
        "dimension": _dimension_result(definition, criteria, reason),
        "warnings": warnings,
        "actions": actions,
        "attribution": claim,
    }


# ---------------------------------------------------------------------------
# Dimension C - test verification
# ---------------------------------------------------------------------------


def _evaluate_tests(snapshot: dict[str, Any]) -> dict[str, Any]:
    definition = next(d for d in DIMENSIONS if d.key == "test_verification")
    commit_shas = set(_commit_shas(snapshot))
    test_runs = _all(snapshot, "test_runs")
    relevant = sorted(
        (run for run in test_runs if run.get("commit_sha") in commit_shas),
        key=_run_sort_key,
    )
    unrelated = sorted(
        (run for run in test_runs if run.get("commit_sha") not in commit_shas),
        key=_run_sort_key,
    )
    warnings: list[dict[str, str]] = []
    actions: list[dict[str, str]] = []
    criteria: list[dict[str, Any]] = []

    if relevant:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "relevant_tests_exist"),
                score=8,
                status="satisfied",
                reason=(
                    f"{len(relevant)} test execution(s) are linked to commits that "
                    "belong to this contribution."
                ),
                evidence=[
                    _evidence(
                        "test_run",
                        run["event_id"],
                        f"commit {run.get('commit_sha')} · "
                        f"{run.get('command_label') or 'unknown command'} · "
                        f"success={run['success']}",
                    )
                    for run in relevant
                ],
            )
        )
    else:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "relevant_tests_exist"),
                score=0,
                status="missing",
                reason=(
                    "No test execution is linked to a commit of this contribution."
                    + (
                        f" {len(unrelated)} unrelated test execution(s) were recorded "
                        "and are not credited."
                        if unrelated
                        else ""
                    )
                ),
                evidence=[
                    _evidence(
                        "unrelated_test_run",
                        run["event_id"],
                        f"commit {run.get('commit_sha')} is not part of this contribution",
                    )
                    for run in unrelated
                ],
                missing=["Test executions linked to this contribution's commits"],
            )
        )
        warnings.append(
            _warning(
                "missing_tests",
                "warning",
                "No relevant test evidence is linked to this contribution.",
            )
        )
        if unrelated:
            warnings.append(
                _warning(
                    "unrelated_tests_not_credited",
                    "warning",
                    f"{len(unrelated)} passing or failing test run(s) belong to other commits and are not credited.",
                )
            )
        actions.append(
            _action(
                "run_relevant_tests",
                "Run the relevant test suite against this contribution's commits and record the execution as test evidence.",
                "No test execution is linked to a commit of this contribution.",
            )
        )

    latest = relevant[-1] if relevant else None
    if latest is not None and latest["success"] and latest.get("exit_status") == 0:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "latest_relevant_run_passed"),
                score=9,
                status="satisfied",
                reason="The most recent relevant test execution succeeded.",
                evidence=[
                    _evidence(
                        "test_run",
                        latest["event_id"],
                        f"exit status {latest.get('exit_status')} at "
                        f"{latest.get('completed_at') or latest.get('occurred_at')}",
                    )
                ],
            )
        )
    elif latest is not None:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "latest_relevant_run_passed"),
                score=0,
                status="missing",
                reason="The most recent relevant test execution did not pass.",
                evidence=[
                    _evidence(
                        "test_run",
                        latest["event_id"],
                        f"exit status {latest.get('exit_status')} · success="
                        f"{latest['success']}",
                    )
                ],
                missing=["A passing relevant test execution"],
            )
        )
        warnings.append(
            _warning(
                "failed_tests",
                "error",
                "The most recent relevant test execution failed.",
            )
        )
        actions.append(
            _action(
                "resolve_failed_tests",
                "Resolve the failing tests and record a passing relevant test execution.",
                "The latest relevant test execution did not pass.",
            )
        )
    else:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "latest_relevant_run_passed"),
                score=0,
                status="missing",
                reason="No relevant test execution exists to evaluate.",
                missing=["A passing relevant test execution"],
            )
        )

    failures = [run for run in relevant if not run["success"]]
    if not relevant:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "failures_resolved"),
                score=0,
                status="missing",
                reason="No relevant test evidence exists, so failure resolution cannot be evaluated.",
                missing=["Relevant test evidence"],
            )
        )
    elif not failures:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "failures_resolved"),
                score=4,
                status="satisfied",
                reason="No relevant test failures were recorded.",
                evidence=[
                    _evidence(
                        "test_run",
                        run["event_id"],
                        "relevant run recorded as successful",
                    )
                    for run in relevant
                ],
            )
        )
    elif latest is not None and latest["success"]:
        last_failure = failures[-1]
        if _run_sort_key(latest) > _run_sort_key(last_failure):
            criteria.append(
                _criterion(
                    _criterion_by_key(definition, "failures_resolved"),
                    score=4,
                    status="satisfied",
                    reason=(
                        f"{len(failures)} earlier relevant failure(s) were followed by "
                        "a passing relevant run."
                    ),
                    evidence=[
                        _evidence(
                            "test_run",
                            last_failure["event_id"],
                            "earlier relevant failure",
                        ),
                        _evidence(
                            "test_run",
                            latest["event_id"],
                            "later passing relevant run",
                        ),
                    ],
                )
            )
        else:
            criteria.append(
                _criterion(
                    _criterion_by_key(definition, "failures_resolved"),
                    score=0,
                    status="missing",
                    reason="A relevant failure is not followed by a later passing run.",
                    missing=["A passing run after the latest relevant failure"],
                )
            )
    else:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "failures_resolved"),
                score=0,
                status="missing",
                reason=f"{len(failures)} relevant test failure(s) remain unresolved.",
                evidence=[
                    _evidence("test_run", run["event_id"], "relevant failure")
                    for run in failures
                ],
                missing=["Resolution of the recorded relevant test failures"],
            )
        )

    if relevant and latest is not None:
        commits = _all(snapshot, "commits")
        last_commit_at = max(
            (commit.get("occurred_at") or "" for commit in commits), default=""
        )
        latest_at = latest.get("completed_at") or latest.get("occurred_at") or ""
        current_score = 2 if latest_at >= last_commit_at else 0
        if current_score == 0:
            warnings.append(
                _warning(
                    "stale_test_evidence",
                    "warning",
                    "The latest relevant test run predates the final commit of this contribution.",
                )
            )
            actions.append(
                _action(
                    "rerun_tests_on_final_commit",
                    "Re-run the relevant tests on the final commit of this contribution.",
                    "Test evidence predates the last recorded commit.",
                )
            )
        validation_statuses = {run.get("validation_status") for run in relevant}
        if validation_statuses == {"valid"}:
            validation_score = 2
            validation_reason = "All relevant test evidence records validated."
            validation_missing: list[str] = []
        elif "invalid" in validation_statuses or "unverifiable" in validation_statuses:
            validation_score = 0
            validation_reason = (
                "Some relevant test evidence records are invalid or unverifiable."
            )
            validation_missing = ["Valid, verifiable test evidence records"]
        else:
            validation_score = 1
            validation_reason = "Relevant test evidence validated with warnings."
            validation_missing = ["Warning-free test evidence records"]
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "test_evidence_current"),
                score=current_score + validation_score,
                status=(
                    "satisfied"
                    if current_score + validation_score == 4
                    else "partial"
                    if current_score + validation_score > 0
                    else "missing"
                ),
                reason=(
                    f"Latest relevant run at {latest_at or 'unknown time'} versus last "
                    f"commit at {last_commit_at or 'unknown time'}. {validation_reason}"
                ),
                evidence=[
                    _evidence(
                        "test_run",
                        latest["event_id"],
                        f"validation {latest.get('validation_status')}",
                    )
                ],
                missing=(
                    ([] if current_score else ["A test run covering the final commit"])
                    + validation_missing
                ),
            )
        )
    else:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "test_evidence_current"),
                score=0,
                status="missing",
                reason="No relevant test evidence exists to evaluate recency or validity.",
                missing=["Current, validated relevant test evidence"],
            )
        )

    reason = (
        "Test verification is evaluated only from test executions linked to this "
        "contribution's commits. Unrelated passing tests are never credited, and "
        "passing tests are never treated as proof of correctness."
    )
    return {
        "dimension": _dimension_result(definition, criteria, reason),
        "warnings": warnings,
        "actions": actions,
        "test_summary": {
            "relevant_runs": len(relevant),
            "unrelated_runs": len(unrelated),
            "failed_relevant_runs": len(failures),
        },
    }


# ---------------------------------------------------------------------------
# Dimension D - reviewer verification
# ---------------------------------------------------------------------------


def _evaluate_review(snapshot: dict[str, Any]) -> dict[str, Any]:
    definition = next(d for d in DIMENSIONS if d.key == "review_quality")
    review = snapshot["review"]
    artifact = snapshot["artifact"]
    warnings: list[dict[str, str]] = []
    actions: list[dict[str, str]] = []
    criteria: list[dict[str, Any]] = []
    decision = review.get("decision")
    reviewer = review.get("reviewer")
    owner_id = review.get("artifact_owner_id")

    if decision == "approved":
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "approval_recorded"),
                score=6,
                status="satisfied",
                reason="An approval decision is recorded for this artifact.",
                evidence=[
                    _evidence(
                        "review_decision",
                        review.get("reviewer_id") or "unknown reviewer",
                        f"approved at {review.get('decided_at')}",
                    )
                ],
            )
        )
    elif decision == "rejected":
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "approval_recorded"),
                score=0,
                status="missing",
                reason="The recorded review decision is a rejection.",
                evidence=[
                    _evidence(
                        "review_decision",
                        review.get("reviewer_id") or "unknown reviewer",
                        f"rejected at {review.get('decided_at')}",
                    )
                ],
                missing=["An independent reviewer approval"],
            )
        )
        warnings.append(
            _warning(
                "review_rejected",
                "error",
                "The recorded review decision is a rejection.",
            )
        )
        actions.append(
            _action(
                "complete_review",
                "Address the review findings and obtain an independent reviewer approval through the review workflow.",
                "The recorded review decision is a rejection.",
            )
        )
    else:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "approval_recorded"),
                score=0,
                status="missing",
                reason="No reviewer approval is recorded for this artifact.",
                missing=["An independent reviewer approval"],
            )
        )
        warnings.append(
            _warning(
                "missing_reviewer_approval",
                "warning",
                "No reviewer approval is recorded for this artifact.",
            )
        )
        actions.append(
            _action(
                "complete_review",
                "Complete the required independent review through the existing review workflow.",
                "No reviewer approval is recorded.",
            )
        )

    reviewer_valid = bool(
        reviewer
        and reviewer.get("is_active")
        and reviewer.get("role") == "reviewer"
        and reviewer.get("id") != owner_id
    )
    if decision and reviewer_valid:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "reviewer_identity_authorized"),
                score=5,
                status="satisfied",
                reason=(
                    "The recorded reviewer is an active reviewer and is independent "
                    "of the artifact owner."
                ),
                evidence=[
                    _evidence(
                        "reviewer",
                        reviewer["id"],
                        f"role {reviewer['role']} · active · independent of owner",
                    )
                ],
            )
        )
    else:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "reviewer_identity_authorized"),
                score=0,
                status="missing",
                reason=(
                    "No valid, independent reviewer identity is recorded for this decision."
                    if decision
                    else "No review decision exists to validate a reviewer identity."
                ),
                evidence=(
                    [
                        _evidence(
                            "reviewer",
                            reviewer["id"],
                            f"role {reviewer.get('role')} · active="
                            f"{reviewer.get('is_active')}",
                        )
                    ]
                    if reviewer
                    else []
                ),
                missing=["A valid, independent reviewer identity"],
            )
        )
        if decision and not reviewer_valid:
            warnings.append(
                _warning(
                    "reviewer_not_authorized",
                    "error",
                    "The recorded reviewer is not an active, independent reviewer.",
                )
            )

    if decision and review.get("reason") and review.get("decided_at"):
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "review_evidence_available"),
                score=2,
                status="satisfied",
                reason="The review record carries a timestamped decision and reason.",
                evidence=[
                    _evidence(
                        "review_reason",
                        review.get("reviewer_id") or "unknown reviewer",
                        str(review.get("reason")),
                    )
                ],
            )
        )
    elif decision:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "review_evidence_available"),
                score=1,
                status="partial",
                reason="The review decision exists but carries no recorded reason.",
                evidence=[
                    _evidence(
                        "review_decision",
                        review.get("reviewer_id") or "unknown reviewer",
                        f"decided at {review.get('decided_at')}",
                    )
                ],
                missing=["A recorded review reason"],
            )
        )
    else:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "review_evidence_available"),
                score=0,
                status="missing",
                reason="No review evidence is available.",
                missing=["A recorded review decision with a reason"],
            )
        )

    status_matches = bool(
        artifact and decision and artifact.get("approval_status") == decision
    )
    if decision and status_matches:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "workflow_consistency"),
                score=2,
                status="satisfied",
                reason=(
                    "The artifact approval status matches the recorded review decision "
                    "from the existing workflow."
                ),
                evidence=[
                    _evidence(
                        "artifact_state",
                        artifact["id"] if artifact else "unknown",
                        f"approval status {artifact.get('approval_status') if artifact else 'unknown'}",
                    )
                ],
            )
        )
    else:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "workflow_consistency"),
                score=0,
                status="missing",
                reason=(
                    "The artifact approval status does not match a recorded review decision."
                    if decision
                    else "No review decision exists to compare with the artifact state."
                ),
                evidence=(
                    [
                        _evidence(
                            "artifact_state",
                            artifact["id"] if artifact else "unknown",
                            f"approval status {artifact.get('approval_status') if artifact else 'unknown'}",
                        )
                    ]
                    if artifact
                    else []
                ),
                missing=["A review decision consistent with the artifact state"],
            )
        )
        if decision and not status_matches:
            warnings.append(
                _warning(
                    "review_state_mismatch",
                    "error",
                    "The artifact approval status does not match the recorded review decision.",
                )
            )

    reason = (
        "Reviewer verification is evaluated from the persisted review decision, "
        "the reviewer's identity and authorization, the review evidence and its "
        "consistency with the artifact state. Reviewer approval is never treated "
        "as owner attestation."
    )
    return {
        "dimension": _dimension_result(definition, criteria, reason),
        "warnings": warnings,
        "actions": actions,
    }


# ---------------------------------------------------------------------------
# Dimension E - owner attestation
# ---------------------------------------------------------------------------


def _evaluate_attestation(snapshot: dict[str, Any]) -> dict[str, Any]:
    definition = next(d for d in DIMENSIONS if d.key == "owner_attestation")
    attestation = snapshot["attestation"]
    review = snapshot["review"]
    artifact = snapshot["artifact"]
    warnings: list[dict[str, str]] = []
    actions: list[dict[str, str]] = []
    criteria: list[dict[str, Any]] = []

    if attestation:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "attestation_present"),
                score=4,
                status="satisfied",
                reason="An attestation record exists for this artifact.",
                evidence=[
                    _evidence(
                        "attestation",
                        attestation["id"],
                        f"predicate {attestation['predicate_type']} · created "
                        f"{attestation['created_at']}",
                    )
                ],
            )
        )
    else:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "attestation_present"),
                score=0,
                status="missing",
                reason="No owner attestation exists for this artifact.",
                missing=["An owner attestation for this artifact"],
            )
        )
        warnings.append(
            _warning(
                "missing_owner_attestation",
                "warning",
                "No owner attestation exists for this artifact.",
            )
        )
        actions.append(
            _action(
                "obtain_owner_attestation",
                "Obtain owner attestation for this artifact through the existing attestation flow.",
                "The artifact carries no owner attestation.",
            )
        )

    approval = review.get("decision") == "approved"
    independent_reviewer = bool(
        review.get("reviewer")
        and review["reviewer"].get("role") == "reviewer"
        and review["reviewer"].get("id") != review.get("artifact_owner_id")
    )
    lifecycle_valid = bool(
        attestation
        and artifact
        and artifact.get("approval_status") == "approved"
        and approval
        and independent_reviewer
        and (attestation.get("created_at") or "") >= (review.get("decided_at") or "")
    )
    if attestation and lifecycle_valid:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "owner_issued_under_lifecycle"),
                score=4,
                status="satisfied",
                reason=(
                    "The attestation follows an independent reviewer approval on an "
                    "approved artifact, which the existing gate issues only to the "
                    "artifact owner."
                ),
                evidence=[
                    _evidence(
                        "attestation_lifecycle",
                        attestation["id"],
                        f"attested {attestation['created_at']} after approval "
                        f"{review.get('decided_at')}",
                    )
                ],
            )
        )
    else:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "owner_issued_under_lifecycle"),
                score=0,
                status="missing",
                reason=(
                    "The attestation cannot be confirmed as owner-issued under the "
                    "existing lifecycle."
                    if attestation
                    else "No attestation exists to evaluate against the lifecycle."
                ),
                evidence=(
                    [
                        _evidence(
                            "attestation_lifecycle",
                            attestation["id"],
                            "independent approval, artifact state or ordering could not be confirmed",
                        )
                    ]
                    if attestation
                    else []
                ),
                missing=[
                    "An owner attestation issued after an independent reviewer approval"
                ],
            )
        )
        if attestation:
            warnings.append(
                _warning(
                    "attestation_lifecycle_unverified",
                    "error",
                    "The attestation could not be confirmed as owner-issued under the existing lifecycle.",
                )
            )

    statement_approval = (attestation or {}).get("statement_approval") or {}
    if (
        attestation
        and statement_approval.get("required") is True
        and (statement_approval.get("approved") is True)
    ):
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "attestation_statement_approval"),
                score=2,
                status="satisfied",
                reason="The signed in-toto predicate records the required approval.",
                evidence=[
                    _evidence(
                        "signed_statement",
                        attestation["id"],
                        f"approval status {statement_approval.get('status')}",
                    )
                ],
            )
        )
    else:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "attestation_statement_approval"),
                score=0,
                status="missing",
                reason=(
                    "The signed statement does not record the required approval."
                    if attestation
                    else "No signed statement exists for this artifact."
                ),
                missing=["A signed statement recording the required approval"],
            )
        )

    reason = (
        "Owner attestation is evaluated separately from reviewer approval. An "
        "administrator or unrelated reviewer can never substitute for the owner."
    )
    return {
        "dimension": _dimension_result(definition, criteria, reason),
        "warnings": warnings,
        "actions": actions,
    }


# ---------------------------------------------------------------------------
# Dimension F - integrity and provenance verification
# ---------------------------------------------------------------------------


def _evaluate_integrity(snapshot: dict[str, Any]) -> dict[str, Any]:
    definition = next(d for d in DIMENSIONS if d.key == "integrity_provenance")
    verification = snapshot["integrity_verification"]
    attestation = snapshot["attestation"]
    sessions = snapshot["sessions"]
    warnings: list[dict[str, str]] = []
    actions: list[dict[str, str]] = []
    criteria: list[dict[str, Any]] = []

    content = verification["content_hash"]
    if content["status"] == "valid":
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "content_hash_integrity"),
                score=3,
                status="satisfied",
                reason="The stored content hash matches the recomputed artifact digest.",
                evidence=[
                    _evidence(
                        "content_hash", content["stored"], "recomputed digest matches"
                    )
                ],
            )
        )
    else:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "content_hash_integrity"),
                score=0,
                status="missing" if content["status"] == "unavailable" else "partial",
                reason=(
                    "The stored content hash does not match the recomputed artifact digest."
                    if content["status"] == "invalid"
                    else "No artifact content hash is available to verify."
                ),
                evidence=(
                    [
                        _evidence(
                            "content_hash",
                            str(content.get("stored")),
                            f"recomputed {content.get('recomputed')}",
                        )
                    ]
                    if content.get("stored")
                    else []
                ),
                missing=["A matching artifact content hash"],
            )
        )
        if content["status"] == "invalid":
            warnings.append(
                _warning(
                    "content_hash_mismatch",
                    "error",
                    "The artifact content hash does not match the stored source.",
                )
            )
            actions.append(
                _action(
                    "resolve_integrity_failure",
                    "Resolve the content-hash mismatch before relying on this record.",
                    "The stored content hash does not match the artifact source.",
                )
            )

    dsse = verification["dsse"]
    if dsse["status"] == "verified":
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "dsse_signature_verified"),
                score=5,
                status="satisfied",
                reason=(
                    "The existing DSSE verifier accepted the envelope against the "
                    "configured trusted key. A valid signature does not imply the "
                    "code is correct."
                ),
                evidence=[
                    _evidence(
                        "dsse_signature",
                        str(dsse.get("signer_key_id")),
                        "verified by the existing verification pipeline",
                    )
                ],
            )
        )
    elif dsse["status"] == "invalid":
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "dsse_signature_verified"),
                score=0,
                status="partial",
                reason=f"DSSE signature verification failed: {dsse.get('error')}",
                evidence=[
                    _evidence("dsse_signature", "invalid", str(dsse.get("error")))
                ],
                missing=["A valid DSSE signature"],
            )
        )
        warnings.append(
            _warning(
                "integrity_evidence_invalid",
                "error",
                "DSSE signature verification failed for this artifact.",
            )
        )
        actions.append(
            _action(
                "resolve_invalid_verification",
                "Resolve the invalid signature verification result before relying on this artifact.",
                "The DSSE signature did not verify.",
            )
        )
    else:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "dsse_signature_verified"),
                score=0,
                status="unknown",
                reason=(
                    "Signature verification is unavailable: "
                    f"{dsse.get('reason') or 'no attestation is present'}."
                ),
                missing=["A verifiable DSSE signature"],
            )
        )
        warnings.append(
            _warning(
                "integrity_evidence_unavailable",
                "warning",
                "Signature verification evidence is unavailable for this artifact.",
            )
        )
        if attestation is None:
            actions.append(
                _action(
                    "obtain_owner_attestation",
                    "Obtain owner attestation so the artifact carries verifiable integrity evidence.",
                    "No attestation exists, so signature verification is unavailable.",
                )
            )
        else:
            actions.append(
                _action(
                    "configure_verification_key",
                    "Configure the trusted verification key so stored attestations can be verified.",
                    "Signature verification could not be performed without a trusted key.",
                )
            )

    statement = verification["statement"]
    if statement["status"] == "valid":
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "intoto_statement_valid"),
                score=3,
                status="satisfied",
                reason=(
                    "The existing statement validator accepted the in-toto statement "
                    "and its subject digest matches the artifact content hash."
                ),
                evidence=[
                    _evidence(
                        "intoto_statement",
                        str(statement.get("subject_digest")),
                        "validated and bound to the artifact content hash",
                    )
                ],
            )
        )
    elif statement["status"] == "unbound":
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "intoto_statement_valid"),
                score=0,
                status="partial",
                reason="The statement is valid but its subject digest does not match the artifact.",
                evidence=[
                    _evidence(
                        "intoto_statement",
                        str(statement.get("subject_digest")),
                        "subject digest does not match the artifact content hash",
                    )
                ],
                missing=["A statement bound to this artifact content hash"],
            )
        )
        warnings.append(
            _warning(
                "integrity_evidence_invalid",
                "error",
                "The signed statement is not bound to this artifact's content hash.",
            )
        )
    elif statement["status"] == "invalid":
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "intoto_statement_valid"),
                score=0,
                status="partial",
                reason=f"The in-toto statement is invalid: {statement.get('error')}",
                missing=["A valid in-toto statement"],
            )
        )
        warnings.append(
            _warning(
                "integrity_evidence_invalid",
                "error",
                "The stored in-toto statement failed validation.",
            )
        )
    else:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "intoto_statement_valid"),
                score=0,
                status="unknown",
                reason=(
                    "Statement validation is unavailable: "
                    f"{statement.get('reason') or 'no attestation is present'}."
                ),
                missing=["A valid in-toto statement"],
            )
        )

    rekor = verification["rekor"]
    rekor_status = rekor.get("status") or "rekor_not_configured"
    offline = rekor.get("offline_reverification")
    if offline == "invalid":
        transparency_score = 0
        transparency_status = "partial"
        transparency_reason = (
            f"Stored transparency evidence failed offline re-verification: "
            f"{rekor.get('error')}"
        )
        warnings.append(
            _warning(
                "integrity_evidence_invalid",
                "error",
                "Stored transparency evidence failed offline inclusion verification.",
            )
        )
        actions.append(
            _action(
                "resolve_invalid_verification",
                "Resolve the invalid transparency-log verification result.",
                "Stored Rekor evidence failed offline verification.",
            )
        )
    elif rekor_status == "inclusion_verified" and rekor.get("verified"):
        transparency_score = TRANSPARENCY_SCORES["inclusion_verified"]
        transparency_status = "satisfied"
        transparency_reason = (
            "Stored transparency evidence reports verified inclusion. Inclusion "
            "evidence does not imply the code is correct."
        )
    elif rekor_status in TRANSPARENCY_SCORES:
        transparency_score = TRANSPARENCY_SCORES[rekor_status]
        transparency_status = "partial"
        transparency_reason = f"A transparency entry is recorded ({rekor_status}) but inclusion is not verified."
        actions.append(
            _action(
                "verify_transparency_evidence",
                "Complete transparency-log inclusion verification for this attestation.",
                "A Rekor entry exists but its inclusion proof is not verified.",
            )
        )
    else:
        transparency_score = 0
        transparency_status = "unknown"
        transparency_reason = (
            f"No usable transparency evidence is available ({rekor_status})."
        )
    criteria.append(
        _criterion(
            _criterion_by_key(definition, "transparency_evidence"),
            score=transparency_score,
            status=transparency_status,
            reason=transparency_reason,
            evidence=(
                [
                    _evidence(
                        "rekor_entry",
                        str(rekor.get("uuid") or "none"),
                        f"status {rekor_status} · log index {rekor.get('log_index')}",
                    )
                ]
                if rekor.get("uuid")
                else []
            ),
            missing=(
                []
                if transparency_score == TRANSPARENCY_SCORES["inclusion_verified"]
                else ["Verified transparency-log inclusion evidence"]
            ),
        )
    )

    if sessions:
        statuses = {session["integrity"]["status"] for session in sessions}
        chain_score = min(
            (EVIDENCE_CHAIN_SCORES.get(status, 0) for status in statuses), default=0
        )
        chain_status = (
            "satisfied"
            if chain_score == EVIDENCE_CHAIN_SCORES["valid"]
            else "partial"
            if chain_score
            else "missing"
        )
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "evidence_chain_integrity"),
                score=chain_score,
                status=chain_status,
                reason=(
                    "Existing session evidence hash-chain verification reported: "
                    + ", ".join(sorted(statuses))
                    + ". A valid chain proves recorded-event integrity, not the truth "
                    "of every client-reported event."
                ),
                evidence=[
                    _evidence(
                        "evidence_chain",
                        session["session_id"],
                        f"status {session['integrity']['status']} · "
                        f"{session['integrity']['verified_events']} verified event(s)",
                    )
                    for session in sessions
                ],
                missing=(
                    []
                    if chain_score == EVIDENCE_CHAIN_SCORES["valid"]
                    else ["A fully valid development evidence hash chain"]
                ),
            )
        )
        if any(status in {"broken", "tampered"} for status in statuses):
            warnings.append(
                _warning(
                    "integrity_evidence_invalid",
                    "error",
                    "The development evidence hash chain is broken or tampered.",
                )
            )
    else:
        criteria.append(
            _criterion(
                _criterion_by_key(definition, "evidence_chain_integrity"),
                score=0,
                status="missing",
                reason="No development session evidence chain exists to verify.",
                missing=["A development evidence hash chain"],
            )
        )

    reason = (
        "Integrity results are consumed from the existing verification pipeline. "
        "A verified signature never implies the code is correct."
    )
    return {
        "dimension": _dimension_result(definition, criteria, reason),
        "warnings": warnings,
        "actions": actions,
    }


# ---------------------------------------------------------------------------
# Assembly
# ---------------------------------------------------------------------------


def _classification(score: int, gating_failures: list[str]) -> str:
    classification = "unverified"
    for name, threshold in CLASSIFICATION_BANDS:
        if score >= threshold:
            classification = name
            break
    if gating_failures:
        band_order = [name for name, _ in CLASSIFICATION_BANDS]
        cap_index = band_order.index(GATED_CLASSIFICATION_CAP)
        if band_order.index(classification) < cap_index:
            classification = GATED_CLASSIFICATION_CAP
    return classification


def _dedupe(items: list[dict[str, str]], key: str) -> list[dict[str, str]]:
    seen: set[str] = set()
    result: list[dict[str, str]] = []
    for item in items:
        if item[key] in seen:
            continue
        seen.add(item[key])
        result.append(item)
    return result


def _navigation(snapshot: dict[str, Any]) -> dict[str, Any]:
    artifact = snapshot["artifact"]
    passport = snapshot["development_passport"]
    attestation = snapshot["attestation"]
    review = snapshot["review"]
    return {
        "artifact_id": artifact["id"] if artifact else None,
        "passport_id": snapshot["subject"]["passport_id"],
        "development_passport_id": passport["id"] if passport else None,
        "session_ids": [session["session_id"] for session in snapshot["sessions"]],
        "commit_shas": _commit_shas(snapshot),
        "test_event_ids": [run["event_id"] for run in _all(snapshot, "test_runs")],
        "agent_event_ids": [
            event["event_id"] for event in _all(snapshot, "agent_events")
        ],
        "attestation_id": attestation["id"] if attestation else None,
        "reviewer_id": review.get("reviewer_id"),
        "generation_record_id": (
            snapshot["generation_record"]["generation_id"]
            if snapshot["generation_record"]
            else None
        ),
    }


def evaluate_scorecard(
    snapshot: dict[str, Any], *, evaluated_at: datetime
) -> dict[str, Any]:
    """Evaluate a deterministic scorecard from an evidence snapshot."""

    evaluations = [
        _evaluate_origin(snapshot),
        _evaluate_attribution(snapshot),
        _evaluate_tests(snapshot),
        _evaluate_review(snapshot),
        _evaluate_attestation(snapshot),
        _evaluate_integrity(snapshot),
    ]
    dimensions = [item["dimension"] for item in evaluations]
    warnings = _dedupe(
        [warning for item in evaluations for warning in item["warnings"]], "code"
    )
    actions = _dedupe(
        [action for item in evaluations for action in item["actions"]], "code"
    )

    criteria_total = sum(dimension["criteria_total"] for dimension in dimensions)
    criteria_with_evidence = sum(
        dimension["criteria_with_evidence"] for dimension in dimensions
    )
    dimensions_with_evidence = sum(
        1 for dimension in dimensions if dimension["criteria_with_evidence"] > 0
    )
    completeness = {
        "criteria_total": criteria_total,
        "criteria_with_evidence": criteria_with_evidence,
        "dimensions_with_evidence": dimensions_with_evidence,
        "dimensions_total": len(dimensions),
        "ratio": round(
            criteria_with_evidence / criteria_total if criteria_total else 0.0,
            COMPLETENESS_PRECISION,
        ),
    }

    origin_anchor = bool(snapshot["sessions"]) or bool(_commit_shas(snapshot))
    attestation_anchor = snapshot["attestation"] is not None
    insufficient_reasons: list[str] = []
    minimum = int(INSUFFICIENT_EVIDENCE_RULES["min_dimensions_with_evidence"])  # type: ignore[arg-type]
    if dimensions_with_evidence < minimum:
        insufficient_reasons.append(
            f"Only {dimensions_with_evidence} of {len(dimensions)} dimensions have "
            f"supporting evidence; at least {minimum} are required."
        )
    if INSUFFICIENT_EVIDENCE_RULES.get("require_origin_or_attestation_anchor") and not (
        origin_anchor or attestation_anchor
    ):
        insufficient_reasons.append(
            "Neither development origin evidence nor an attestation exists to anchor this evaluation."
        )

    total_score = sum(dimension["score"] for dimension in dimensions)
    gating_failures: list[str] = []
    review = snapshot["review"]
    if review.get("decision") != "approved":
        gating_failures.append("reviewer_approval_recorded")
    if snapshot["attestation"] is None:
        gating_failures.append("owner_attestation_present")
    if snapshot["integrity_verification"]["dsse"]["status"] != "verified":
        gating_failures.append("dsse_signature_verified")
    gating_failures = [
        failure for failure in GATING_REQUIREMENTS if failure in gating_failures
    ]

    insufficient = bool(insufficient_reasons)
    if insufficient:
        overall_score: int | None = None
        classification = "insufficient_evidence"
        warnings = _dedupe(
            warnings
            + [
                _warning(
                    "insufficient_evidence",
                    "error",
                    "Available evidence is too incomplete to support a meaningful score.",
                )
            ],
            "code",
        )
    else:
        overall_score = total_score
        classification = _classification(total_score, gating_failures)

    deterministic = {
        "schema_version": SCORECARD_SCHEMA_VERSION,
        "scoring_definition_version": SCORING_DEFINITION_VERSION,
        "snapshot_digest": snapshot_digest(snapshot),
        "overall": {
            "score": overall_score,
            "max_score": sum(dimension["max_score"] for dimension in dimensions),
            "classification": classification,
            "evidence_completeness": completeness,
            "insufficient_evidence": insufficient,
            "insufficient_reasons": insufficient_reasons,
            "gating_failures": gating_failures,
        },
        "dimensions": dimensions,
        "warnings": warnings,
        "recommended_actions": actions,
        "attribution": evaluations[1]["attribution"],
        "test_summary": evaluations[2]["test_summary"],
        "navigation": _navigation(snapshot),
        "limitations": [
            "The score measures verification evidence quality, not the volume of AI-generated code.",
            "A verified signature proves envelope integrity, not that the code is correct.",
            "Passing tests are evidence of executed checks, not proof of correctness.",
            "Reviewer approval and owner attestation are separate requirements.",
            "Attribution claims keep their provenance and are never promoted to verified.",
            "Unknown information remains unknown; missing evidence earns no credit.",
        ],
    }
    deterministic["result_digest"] = hashlib.sha256(
        canonical_json(deterministic).encode("utf-8")
    ).hexdigest()
    return {**deterministic, "evaluated_at": evaluated_at.isoformat()}
