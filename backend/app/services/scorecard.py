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

Each scoring requirement is implemented as its own small function so the
reason for every score stays inspectable next to the evidence it uses.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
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

_EVIDENCE_STATUSES = frozenset({"satisfied", "partial"})
_UNKNOWN_REVIEWER = "unknown reviewer"
NO_ATTESTATION_MESSAGE = "No attestation is present."
REJECTION_MESSAGE = "The recorded review decision is a rejection."
TRANSPARENCY_REQUIREMENT = "Verified transparency-log inclusion evidence"
_DIRECT_CLASSIFICATIONS = frozenset({"DIRECT_AGENT_EVENT"})
_CONFIRMED_CLASSIFICATIONS = frozenset({"USER_CONFIRMED_AGENT_ACTIVITY"})


# ---------------------------------------------------------------------------
# Small building blocks
# ---------------------------------------------------------------------------


@dataclass
class _Outcome:
    """One criterion result plus the warnings and actions it raises."""

    criterion: dict[str, Any]
    warnings: list[dict[str, str]] = field(default_factory=list)
    actions: list[dict[str, str]] = field(default_factory=list)


def _evidence(kind: str, reference: str, detail: str) -> dict[str, str]:
    return {"kind": kind, "reference": reference, "detail": detail}


def _warning(code: str, severity: str, message: str) -> dict[str, str]:
    return {"code": code, "severity": severity, "message": message}


def _action(code: str, action: str, reason: str) -> dict[str, str]:
    return {"code": code, "action": action, "reason": reason}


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


def _criterion_by_key(dimension_key: str, criterion_key: str) -> Criterion:
    dimension = next(item for item in DIMENSIONS if item.key == dimension_key)
    for item in dimension.criteria:
        if item.key == criterion_key:
            return item
    raise KeyError(f"Unknown criterion {criterion_key} in dimension {dimension_key}")


def _status_for(score: int, max_score: int) -> str:
    if score == max_score:
        return "satisfied"
    if score > 0:
        return "partial"
    return "missing"


_LINE_PROVENANCE_TIERS: dict[str, str] = {
    "verified": "integration_reported_agent_event",
    "observed": "integration_reported_agent_event",
    "user_confirmed": "user_confirmed_agent_activity",
    "inferred": "inferred_from_activity",
    "unknown": "unknown",
}


def _line_attribution(snapshot: dict[str, Any]) -> dict[str, Any]:
    value = snapshot.get("line_attribution")
    return value if isinstance(value, dict) else {}


def _line_provenance_tier(contribution_type: str, provenance: str) -> str:
    """Map a line-level provenance tier without promoting it.

    A file-level generation match (``verified`` in attribution evidence) is
    not an artifact-level binding, and a developer-confirmed human line is a
    declaration rather than independent verification.
    """

    if contribution_type in {"human_written", "human_modified"}:
        if provenance == "user_confirmed":
            return "declared_human_authorship"
        if provenance in {"verified", "observed"}:
            return "integration_reported_agent_event"
        return _LINE_PROVENANCE_TIERS.get(provenance, "unknown")
    return _LINE_PROVENANCE_TIERS.get(provenance, "unknown")


def _line_provenance_tiers(snapshot: dict[str, Any]) -> list[str]:
    line = _line_attribution(snapshot)
    tiers: list[str] = []
    matrix = line.get("contribution_provenance")
    if not isinstance(matrix, dict):
        return tiers
    for contribution_type, provenance_map in matrix.items():
        if not isinstance(provenance_map, dict):
            continue
        for provenance, lines in provenance_map.items():
            if not lines:
                continue
            tiers.append(_line_provenance_tier(str(contribution_type), str(provenance)))
    return tiers


def _dimension_result(
    definition: Dimension, outcomes: list[_Outcome], reason: str
) -> dict[str, Any]:
    criteria = [outcome.criterion for outcome in outcomes]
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


def _contribution_paths(snapshot: dict[str, Any]) -> set[str]:
    paths: set[str] = set()
    for session in snapshot["sessions"]:
        paths.update(session.get("observed_file_paths") or [])
        for commit in session["commits"]:
            paths.update(commit.get("changed_paths") or [])
    return paths


def _run_sort_key(run: dict[str, Any]) -> tuple[str, str]:
    return (run.get("completed_at") or run.get("occurred_at") or "", run["event_id"])


# ---------------------------------------------------------------------------
# Dimension A - origin traceability
# ---------------------------------------------------------------------------


def _origin_session_linked(snapshot: dict[str, Any]) -> _Outcome:
    definition = _criterion_by_key("origin_traceability", "session_linked")
    sessions = snapshot["sessions"]
    if sessions:
        return _Outcome(
            _criterion(
                definition,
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
    return _Outcome(
        _criterion(
            definition,
            score=0,
            status="missing",
            reason="No development session is linked to this contribution.",
            missing=["A development session covering this contribution"],
        ),
        warnings=[
            _warning(
                "missing_development_session",
                "warning",
                "No development session evidence is linked to this contribution.",
            )
        ],
        actions=[
            _action(
                "link_development_session",
                "Link this contribution to the development session that produced it.",
                "Origin traceability cannot be evaluated without session evidence.",
            )
        ],
    )


def _origin_evidence_events(snapshot: dict[str, Any]) -> _Outcome:
    definition = _criterion_by_key("origin_traceability", "evidence_events_present")
    sessions = snapshot["sessions"]
    total_events = sum(session["event_count"] for session in sessions)
    if total_events > 0:
        return _Outcome(
            _criterion(
                definition,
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
    actions = (
        [
            _action(
                "record_session_evidence",
                "Record development evidence events for the linked session.",
                "The linked session carries no evidence events.",
            )
        ]
        if sessions
        else []
    )
    return _Outcome(
        _criterion(
            definition,
            score=0,
            status="missing",
            reason="No evidence events were recorded for the linked session(s).",
            missing=["Recorded development evidence events"],
        ),
        actions=actions,
    )


def _origin_git_commits(snapshot: dict[str, Any]) -> _Outcome:
    definition = _criterion_by_key("origin_traceability", "git_commit_evidence")
    commits = _all(snapshot, "commits")
    if commits:
        return _Outcome(
            _criterion(
                definition,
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
    return _Outcome(
        _criterion(
            definition,
            score=0,
            status="missing",
            reason="No commit-created Git evidence is linked to this contribution.",
            missing=["Commit-created Git evidence for the contribution"],
        ),
        actions=[
            _action(
                "record_git_evidence",
                "Record commit-created Git evidence for this contribution.",
                "No Git commit evidence supports the origin of this contribution.",
            )
        ],
    )


def _origin_path_correlation(snapshot: dict[str, Any]) -> _Outcome:
    definition = _criterion_by_key("origin_traceability", "changed_files_correlated")
    sessions = snapshot["sessions"]
    commits = _all(snapshot, "commits")
    commit_paths = sum(session["correlation"]["commit_paths"] for session in sessions)
    unmatched = sum(
        session["correlation"]["unmatched_commit_paths"] for session in sessions
    )
    truncated = any(commit["changed_paths_truncated"] for commit in commits)
    evidence = [
        _evidence(
            "correlation",
            session["session_id"],
            f"{session['correlation']['commit_paths']} committed path(s); unmatched "
            f"{session['correlation']['unmatched_commit_paths']}",
        )
        for session in sessions
    ]
    if commits and commit_paths > 0 and unmatched == 0 and not truncated:
        return _Outcome(
            _criterion(
                definition,
                score=4,
                status="satisfied",
                reason="Every committed path has matching session file activity.",
                evidence=evidence,
            )
        )
    if commits and commit_paths > 0:
        return _Outcome(
            _criterion(
                definition,
                score=2,
                status="partial",
                reason=(
                    f"{unmatched} committed path(s) have no matching session file "
                    "activity, or changed-path metadata was truncated."
                ),
                evidence=evidence,
                missing=[
                    "Full correlation between committed paths and session activity"
                ],
            ),
            warnings=[
                _warning(
                    "incomplete_path_correlation",
                    "warning",
                    f"{unmatched} committed path(s) are not corroborated by session file activity.",
                )
            ],
        )
    return _Outcome(
        _criterion(
            definition,
            score=0,
            status="missing",
            reason="No committed path metadata is available to correlate with session activity.",
            missing=["Changed-path metadata correlated with session file activity"],
        )
    )


def _origin_artifact_binding(snapshot: dict[str, Any]) -> _Outcome:
    definition = _criterion_by_key("origin_traceability", "artifact_evidence_binding")
    passport = snapshot["development_passport"]
    artifact = snapshot["artifact"]
    linked_event_ids = [
        event_id
        for session in snapshot["sessions"]
        for event_id in session["artifact_linked_event_ids"]
    ]
    digest_bound = bool(
        passport
        and artifact
        and passport["artifact_id"] == artifact["id"]
        and passport["evidence_digest"] == artifact["content_hash"]
    )
    evidence: list[dict[str, str]] = []
    if digest_bound and passport:
        evidence.append(
            _evidence(
                "development_passport",
                passport["passport_id"],
                f"evidence digest {passport['evidence_digest']} matches the artifact content hash",
            )
        )
    evidence.extend(
        _evidence(
            "artifact_linked_event",
            event_id,
            "Evidence event references this artifact",
        )
        for event_id in linked_event_ids
    )
    if digest_bound or linked_event_ids:
        return _Outcome(
            _criterion(
                definition,
                score=2,
                status="satisfied",
                reason=(
                    "The reviewed artifact is bound to its evidence record by a "
                    "development-passport digest or by evidence events referencing it."
                ),
                evidence=evidence,
            )
        )
    if passport:
        return _Outcome(
            _criterion(
                definition,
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
    return _Outcome(
        _criterion(
            definition,
            score=0,
            status="missing",
            reason="No development passport or artifact-linked evidence event binds this contribution to its evidence.",
            missing=["A development passport or artifact-linked evidence event"],
        ),
        actions=[
            _action(
                "bind_evidence_record",
                "Create and submit a development passport so the reviewed artifact is bound to its evidence.",
                "The contribution is not bound to a consolidated evidence record.",
            )
        ],
    )


def _evaluate_origin(snapshot: dict[str, Any]) -> dict[str, Any]:
    definition = next(item for item in DIMENSIONS if item.key == "origin_traceability")
    outcomes = [
        _origin_session_linked(snapshot),
        _origin_evidence_events(snapshot),
        _origin_git_commits(snapshot),
        _origin_path_correlation(snapshot),
        _origin_artifact_binding(snapshot),
    ]
    return _collect(
        definition,
        outcomes,
        "Origin links are evaluated from linked development sessions, recorded "
        "evidence events, commit evidence and artifact/evidence binding.",
    )


# ---------------------------------------------------------------------------
# Dimension B - human/AI attribution quality
# ---------------------------------------------------------------------------


def _bound_generation(snapshot: dict[str, Any]) -> dict[str, Any] | None:
    """A server-recorded generation record defensibly bound to this artifact."""

    generation = snapshot["generation_record"]
    artifact = snapshot["artifact"]
    if not generation or not generation.get("present") or artifact is None:
        return None
    if not generation.get("owner_matches_artifact"):
        return None
    if not generation.get("content_hash_matches_artifact"):
        return None
    return generation


def _agent_event_linked(
    event: dict[str, Any], artifact_id: str | None, contribution_paths: set[str]
) -> bool:
    """Whether an agent event is tied to this artifact's development evidence."""

    if artifact_id and event.get("artifact_id") == artifact_id:
        return True
    return bool(set(event.get("affected_paths") or []) & contribution_paths)


def _agent_activity_summary(snapshot: dict[str, Any]) -> dict[str, Any]:
    artifact = snapshot["artifact"]
    artifact_id = artifact["id"] if artifact else None
    paths = _contribution_paths(snapshot)
    events = _all(snapshot, "agent_events")
    linked = [
        event for event in events if _agent_event_linked(event, artifact_id, paths)
    ]
    unlinked = [event for event in events if event not in linked]

    def count(events_subset: list[dict[str, Any]], classifications: frozenset) -> int:
        return sum(
            1
            for event in events_subset
            if event.get("classification") in classifications
        )

    return {
        "events": events,
        "linked": linked,
        "unlinked": unlinked,
        "summary": {
            "total_events": len(events),
            "linked_events": len(linked),
            "unlinked_events": len(unlinked),
            "direct_events": count(events, _DIRECT_CLASSIFICATIONS),
            "user_confirmed_events": count(events, _CONFIRMED_CLASSIFICATIONS),
            "inferred_events": len(events)
            - count(events, _DIRECT_CLASSIFICATIONS)
            - count(events, _CONFIRMED_CLASSIFICATIONS),
        },
    }


def _model_evidence(snapshot: dict[str, Any], linked_events: list[dict[str, Any]]):
    """Model identity, preferring server-recorded provenance over agent claims."""

    generation = snapshot["generation_record"]
    artifact = snapshot["artifact"]
    if generation and generation.get("present") and generation.get("ai_model"):
        return generation["ai_model"], "server_recorded_generation"
    if artifact and artifact.get("ai_model"):
        return artifact["ai_model"], "artifact_generation_metadata"
    for event in linked_events:
        if event.get("model_id"):
            return event[
                "model_id"
            ], f"linked_agent_activity:{event.get('classification')}"
    line_models = _line_attribution(snapshot).get("model_identifiers") or []
    if line_models:
        return str(line_models[0]), "line_level_attribution"
    return None, None


def _declared_human_authorship(snapshot: dict[str, Any]) -> dict[str, Any] | None:
    """A human-authorship declaration explicitly recorded in the signed statement."""

    attestation = snapshot.get("attestation")
    if not attestation:
        return None
    authorship = attestation.get("statement_authorship")
    if not isinstance(authorship, dict):
        return None
    if authorship.get("type") == "HUMAN_ONLY" and authorship.get("declared") is True:
        return authorship
    return None


def _attribution_claim(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Classify attribution without ever overstating agent activity.

    ``ai_generated`` requires a server-recorded generation record that is bound
    to the authenticated owner and to this exact artifact content hash. Agent
    activity alone never establishes that the submitted artifact was generated
    by AI, and missing file activity is never treated as proof of AI authorship.
    ``human_authored`` requires an explicit human-authorship declaration in the
    signed statement: recorded file or commit activity without AI evidence is
    never treated as proof of human authorship. Conflicting human and AI
    evidence stays unknown.
    """

    generation = _bound_generation(snapshot)
    declared_human = _declared_human_authorship(snapshot)
    activity = _agent_activity_summary(snapshot)
    linked = activity["linked"]
    unlinked = activity["unlinked"]
    file_activity = any(
        session["observed_file_path_count"] > 0 for session in snapshot["sessions"]
    )
    commit_evidence = bool(_commit_shas(snapshot))
    ai_evidence = generation is not None or bool(linked)
    notes: list[str] = []
    basis = "unknown"
    line = _line_attribution(snapshot)
    line_counts = line.get("contribution_lines") or {}
    line_human = int(line_counts.get("human_written") or 0) + int(
        line_counts.get("human_modified") or 0
    )
    line_ai = int(line_counts.get("ai_generated") or 0)
    line_collaborative = int(line_counts.get("collaborative") or 0)
    line_human_confirmed = int(line.get("human_confirmed_lines") or 0)

    if declared_human is not None and ai_evidence:
        claim = "unknown"
        basis = "conflicting_human_and_ai_evidence"
        notes.append(
            "The signed statement declares human authorship while AI generation or "
            "linked agent-activity evidence also exists for this contribution. "
            "Conflicting evidence leaves authorship unknown."
        )
    elif generation is not None:
        claim = "ai_generated"
        basis = "server_recorded_generation"
        notes.append(
            "A server-recorded generation record owned by the artifact owner is "
            "bound to this exact artifact content hash. The model identity remains "
            "provider-reported, not independently verified."
        )
    elif linked:
        claim = "agent_assisted"
        basis = "linked_agent_activity"
        notes.append(
            "Agent activity is linked to this artifact's development evidence. "
            "Recorded agent activity shows an agent was involved; it does not "
            "establish that the submitted artifact was generated entirely by AI."
        )
    elif declared_human is not None:
        claim = "human_authored"
        basis = "declared_human_authorship_statement"
        notes.append(
            "Human authorship is declared in the signed in-toto statement "
            "(HUMAN_ONLY). The declaration is recorded by the submission workflow "
            "and is not independently verified; it is not inferred from the "
            "absence of AI evidence."
        )
    elif line_human and line_ai:
        claim = "unknown"
        basis = "mixed_line_level_attribution"
        notes.append(
            "Line-level attribution evidence records both human and AI authors "
            "for these lines. A mixed contribution keeps the artifact-level "
            "claim unknown."
        )
    elif (
        line_human
        and not line_ai
        and not line_collaborative
        and line_human_confirmed == line_human
        and not unlinked
    ):
        claim = "human_authored"
        basis = "user_confirmed_human_authorship"
        notes.append(
            "Line-level attribution evidence records developer-confirmed human "
            "authorship for the attributed lines. User confirmation is not "
            "independently verified attribution, and file activity alone is "
            "never treated as human authorship."
        )
    elif line_ai and not line_human and not line_collaborative:
        claim = "agent_assisted"
        basis = "line_level_agent_attribution"
        notes.append(
            "Line-level attribution evidence records explicit line-scoped agent "
            "authorship. It does not establish that the submitted artifact was "
            "generated entirely by AI."
        )
    elif unlinked:
        claim = "unknown"
        basis = "unlinked_agent_activity"
        notes.append(
            "Agent activity was recorded but cannot be linked to this artifact's "
            "development evidence, so no attribution claim is made."
        )
    elif file_activity or commit_evidence:
        claim = "unknown"
        basis = "recorded_development_activity_without_ai_evidence"
        notes.append(
            "Development activity is recorded but no explicit authorship evidence "
            "exists (no bound generation record, linked agent activity or declared "
            "human-authorship statement). Missing AI evidence is not proof of human "
            "authorship, so authorship remains unknown."
        )
    else:
        claim = "unknown"
        notes.append(
            "No attribution evidence is available for this contribution, so no "
            "human or AI attribution claim is made."
        )

    if snapshot["generation_record"] and generation is None:
        notes.append(
            "A generation record exists but is not bound to this artifact's owner "
            "and exact content hash, so it does not support an AI-generated claim."
        )
    if not file_activity and claim != "ai_generated":
        notes.append(
            "No file activity is recorded for this contribution. Missing file "
            "activity is never treated as evidence of AI authorship."
        )
    model_id, model_source = _model_evidence(snapshot, linked)

    return {
        "claim": claim,
        "basis": basis,
        "verified": False,
        "notes": notes,
        "agent_activity": activity["summary"],
        "model": {
            "known": model_id is not None,
            "id": model_id,
            "source": model_source,
        },
        "file_activity_recorded": file_activity,
        "human_authorship_declared": declared_human is not None,
        "artifact_linkage": {
            "bound_generation_record": generation is not None,
            "linked_agent_events": len(linked),
            "artifact_linked_events": sum(
                len(session["artifact_linked_event_ids"])
                for session in snapshot["sessions"]
            ),
        },
        "line_attribution": {
            "present": bool(line.get("present")),
            "classification": line.get("classification", "unknown"),
            "provenance": line.get("provenance", "unknown"),
            "coverage": {
                "total_lines": int(line.get("total_lines") or 0),
                "attributed_lines": int(line.get("attributed_lines") or 0),
                "unknown_lines": int(line.get("unknown_lines") or 0),
            },
            "contribution_lines": dict(line_counts),
            "provenance_counts": dict(line.get("provenance_counts") or {}),
            "evidence_event_ids": list(line.get("evidence_event_ids") or []),
            # Line-level attribution is never independently verified evidence.
            "verified": False,
        },
    }


def _attribution_evidence_outcome(snapshot: dict[str, Any]) -> _Outcome:
    definition = _criterion_by_key(
        "attribution_quality", "attribution_evidence_present"
    )
    generation = snapshot["generation_record"]
    activity = _agent_activity_summary(snapshot)
    bound = _bound_generation(snapshot)
    linked = activity["linked"]
    unlinked = activity["unlinked"]

    if bound is not None:
        return _Outcome(
            _criterion(
                definition,
                score=5,
                status="satisfied",
                reason="A server-owned generation record is bound to this artifact's owner and content hash.",
                evidence=[
                    _evidence(
                        "generation_record",
                        bound["generation_id"],
                        f"content hash matches the artifact; attribution type {bound.get('attribution_type')}",
                    )
                ],
            )
        )
    if generation and generation.get("present"):
        return _Outcome(
            _criterion(
                definition,
                score=0,
                status="missing",
                reason=(
                    "A generation record exists but is not bound to this artifact's "
                    "owner and exact content hash."
                ),
                evidence=[
                    _evidence(
                        "generation_record",
                        generation["generation_id"],
                        "owner or content hash does not match the artifact",
                    )
                ],
                missing=[
                    "A generation record bound to this exact artifact content hash"
                ],
            ),
            warnings=[
                _warning(
                    "incomplete_attribution",
                    "warning",
                    "The generation record is not bound to this artifact's content hash.",
                )
            ],
        )
    declared_human = _declared_human_authorship(snapshot)
    if linked:
        outcome = _Outcome(
            _criterion(
                definition,
                score=3,
                status="partial",
                reason=(
                    "Agent-activity evidence is linked to this artifact's development "
                    "evidence, but no server generation record binds the artifact content."
                ),
                evidence=[
                    _evidence(
                        "agent_activity",
                        event["event_id"],
                        f"{event.get('agent_name') or 'unknown agent'} · classification "
                        f"{event.get('classification')}",
                    )
                    for event in linked
                ],
                missing=["A server-recorded generation record bound to this artifact"],
            )
        )
        if declared_human is not None:
            outcome.warnings.append(
                _warning(
                    "conflicting_attribution_evidence",
                    "warning",
                    "The signed statement declares human authorship while linked "
                    "agent activity is also recorded for this contribution.",
                )
            )
        return outcome
    if declared_human is not None:
        return _Outcome(
            _criterion(
                definition,
                score=2,
                status="partial",
                reason=(
                    "The signed statement declares human authorship for this "
                    "contribution. The declaration is recorded by the submission "
                    "workflow and is not independently verified evidence."
                ),
                evidence=[
                    _evidence(
                        "statement_authorship",
                        (snapshot.get("attestation") or {}).get("id") or "attestation",
                        f"declared authorship type {declared_human.get('type')} · "
                        f"basis {declared_human.get('basis') or 'declared'}",
                    )
                ],
                missing=["Independently verified attribution evidence"],
            ),
            warnings=[
                _warning(
                    "declared_attribution_not_verified",
                    "warning",
                    "Human authorship is declared in the signed statement; it is not "
                    "independently verified.",
                )
            ],
        )
    line = _line_attribution(snapshot)
    line_attributed = int(line.get("attributed_lines") or 0)
    if line.get("present") and line_attributed > 0:
        return _line_attribution_evidence_outcome(definition, line)
    if unlinked:
        return _Outcome(
            _criterion(
                definition,
                score=1,
                status="partial",
                reason=(
                    "Agent activity was recorded but is not linked to this artifact's "
                    "development evidence."
                ),
                evidence=[
                    _evidence(
                        "agent_activity",
                        event["event_id"],
                        f"unlinked · classification {event.get('classification')}",
                    )
                    for event in unlinked
                ],
                missing=[
                    "Evidence linking the recorded agent activity to this artifact"
                ],
            ),
            warnings=[
                _warning(
                    "incomplete_attribution",
                    "warning",
                    "Recorded agent activity cannot be linked to this artifact.",
                )
            ],
        )
    return _Outcome(
        _criterion(
            definition,
            score=0,
            status="missing",
            reason="No attribution evidence is recorded for this contribution.",
            missing=["Attribution evidence for this contribution"],
        ),
        warnings=[
            _warning(
                "incomplete_attribution",
                "warning",
                "No attribution evidence supports a human or AI attribution claim.",
            )
        ],
        actions=[
            _action(
                "record_attribution_evidence",
                "Record attribution evidence for this contribution (server generation record or agent activity linked to this artifact).",
                "Attribution cannot be evaluated without attribution evidence.",
            )
        ],
    )


def _line_attribution_evidence_outcome(definition, line: dict[str, Any]) -> _Outcome:
    """Score line-level attribution evidence without promoting its provenance."""

    provenance = str(line.get("provenance") or "unknown")
    tier = _line_provenance_tier(str(line.get("classification") or ""), provenance)
    if provenance in {"verified", "observed"}:
        tier = "integration_reported_agent_event"
    elif provenance == "user_confirmed":
        tier = "user_confirmed_agent_activity"
    elif provenance == "inferred":
        tier = "inferred_from_activity"
    else:
        tier = "unknown"
    score = min(ATTRIBUTION_PROVENANCE_SCORES.get(tier, 0), 3)
    evidence = [
        _evidence(
            "line_attribution",
            str(event_id),
            "line-scoped attribution evidence",
        )
        for event_id in list(line.get("evidence_event_ids") or [])[
            :MAX_EVIDENCE_REFERENCES
        ]
    ]
    outcome = _Outcome(
        _criterion(
            definition,
            score=score,
            status=_status_for(score, definition.max_score),
            reason=(
                "Line-level attribution evidence is recorded for this contribution "
                f"with provenance {provenance}. It is not independently verified "
                "attribution of the whole artifact."
            ),
            evidence=evidence,
            missing=["Independently verified attribution evidence"],
        )
    )
    if tier in {
        "user_confirmed_agent_activity",
        "inferred_from_activity",
        "declared_human_authorship",
        "unknown",
    }:
        outcome.warnings.append(
            _warning(
                "unverified_attribution",
                "warning",
                f"Line-level attribution provenance is {provenance}; it is not independently verified.",
            )
        )
    return outcome


_PROVENANCE_REASONS = {
    "server_recorded_generation": (
        "Attribution rests on a server-recorded generation record bound to the "
        "artifact owner and content hash."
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
    "declared_human_authorship": (
        "Attribution rests on human authorship declared in the signed statement. "
        "A declared scenario is recorded but not independently verified."
    ),
    "unknown": "No attribution provenance is available.",
}


def _attribution_provenance_outcome(snapshot: dict[str, Any]) -> _Outcome:
    definition = _criterion_by_key(
        "attribution_quality", "attribution_provenance_strength"
    )
    activity = _agent_activity_summary(snapshot)
    declared_human = _declared_human_authorship(snapshot)
    if _bound_generation(snapshot) is not None:
        strongest = "server_recorded_generation"
    elif declared_human is not None and not activity["linked"]:
        strongest = "declared_human_authorship"
    else:
        tiers = [
            AGENT_CLASSIFICATION_PROVENANCE.get(
                event.get("classification") or "", "unknown"
            )
            for event in activity["linked"]
        ]
        tiers.extend(_line_provenance_tiers(snapshot))
        strongest = (
            max(tiers, key=lambda tier: ATTRIBUTION_PROVENANCE_SCORES.get(tier, 0))
            if tiers
            else "unknown"
        )
    score = ATTRIBUTION_PROVENANCE_SCORES.get(strongest, 0)
    outcome = _Outcome(
        _criterion(
            definition,
            score=score,
            status=_status_for(score, definition.max_score),
            reason=_PROVENANCE_REASONS[strongest],
            evidence=[
                _evidence(
                    "attribution_provenance",
                    strongest,
                    f"provenance tier score {score}/{definition.max_score}",
                )
            ],
            missing=(
                []
                if score == definition.max_score
                else ["Independently verified attribution evidence"]
            ),
        )
    )
    if strongest in {
        "user_confirmed_agent_activity",
        "inferred_from_activity",
        "declared_human_authorship",
    }:
        outcome.warnings.append(
            _warning(
                "unverified_attribution",
                "warning",
                f"Attribution provenance is {strongest}; it is not independently verified.",
            )
        )
    return outcome


def _attribution_model_outcome(snapshot: dict[str, Any]) -> _Outcome:
    definition = _criterion_by_key("attribution_quality", "model_metadata_completeness")
    activity = _agent_activity_summary(snapshot)
    model_id, model_source = _model_evidence(snapshot, activity["linked"])
    generation = snapshot["generation_record"]
    provider_known = bool(
        generation
        and generation.get("present")
        and (generation.get("provider") or generation.get("requested_model"))
    )
    if model_id and provider_known:
        return _Outcome(
            _criterion(
                definition,
                score=3,
                status="satisfied",
                reason=f"Model identity is known from {model_source}, with provider or requested-model metadata.",
                evidence=[
                    _evidence("ai_model", model_id, f"reported by {model_source}")
                ],
            )
        )
    if model_id:
        return _Outcome(
            _criterion(
                definition,
                score=2,
                status="partial",
                reason=(
                    f"Model identity is known from {model_source}, but provider and "
                    "requested-model metadata are missing."
                ),
                evidence=[
                    _evidence("ai_model", model_id, f"reported by {model_source}")
                ],
                missing=["Provider or requested-model metadata"],
            )
        )
    return _Outcome(
        _criterion(
            definition,
            score=0,
            status="unknown",
            reason="No AI model identity is recorded for this contribution; the model remains unknown.",
            missing=["AI model identity"],
        ),
        warnings=[
            _warning(
                "unknown_ai_model",
                "warning",
                "No AI model identity is recorded for this contribution.",
            )
        ],
        actions=[
            _action(
                "record_model_metadata",
                "Record the AI model identity for this contribution.",
                "The AI model is unknown, so attribution cannot be evaluated fully.",
            )
        ],
    )


def _attribution_coverage_outcome(snapshot: dict[str, Any]) -> _Outcome:
    definition = _criterion_by_key(
        "attribution_quality", "change_classification_coverage"
    )
    activity = _agent_activity_summary(snapshot)
    linked = activity["linked"]
    evidence = [
        _evidence(
            "agent_classification",
            event["event_id"],
            f"{event.get('classification')} · "
            f"{len(event.get('affected_paths') or [])} affected path(s)",
        )
        for event in linked
    ]
    if not linked:
        line = _line_attribution(snapshot)
        if line.get("present") and int(line.get("total_lines") or 0) > 0:
            return _line_attribution_coverage_outcome(definition, line)
        return _Outcome(
            _criterion(
                definition,
                score=0,
                status="missing",
                reason="No agent activity linked to this artifact carries a per-change classification.",
                missing=[
                    "Per-change attribution classification linked to this artifact"
                ],
            )
        )
    classified = [
        event
        for event in linked
        if event.get("classification") and event.get("affected_paths")
    ]
    if len(classified) == len(linked):
        return _Outcome(
            _criterion(
                definition,
                score=2,
                status="satisfied",
                reason="Every linked agent event keeps its own classification and affected paths.",
                evidence=evidence,
            )
        )
    return _Outcome(
        _criterion(
            definition,
            score=1,
            status="partial",
            reason=(
                "Some linked agent events lack a classification or affected paths, so "
                "per-change attribution coverage is incomplete."
            ),
            evidence=evidence,
            missing=["Classification and affected paths for every linked agent event"],
        ),
        warnings=[
            _warning(
                "incomplete_attribution",
                "warning",
                "Agent activity evidence lacks complete per-change classification.",
            )
        ],
    )


def _line_attribution_coverage_outcome(definition, line: dict[str, Any]) -> _Outcome:
    """Credit line-level attribution coverage, which is never over-stated."""

    total = int(line.get("total_lines") or 0)
    attributed = int(line.get("attributed_lines") or 0)
    evidence = [
        _evidence("line_attribution", str(event_id), "line-scoped attribution evidence")
        for event_id in list(line.get("evidence_event_ids") or [])[
            :MAX_EVIDENCE_REFERENCES
        ]
    ]
    if total > 0 and attributed >= total:
        return _Outcome(
            _criterion(
                definition,
                score=2,
                status="satisfied",
                reason=(
                    "Line-level attribution evidence covers every tracked line for "
                    "this contribution."
                ),
                evidence=evidence,
            )
        )
    if attributed > 0:
        return _Outcome(
            _criterion(
                definition,
                score=1,
                status="partial",
                reason=(
                    "Line-level attribution evidence covers only part of the "
                    "tracked lines for this contribution."
                ),
                evidence=evidence,
                missing=["Line-level attribution for every tracked line"],
            ),
            warnings=[
                _warning(
                    "incomplete_attribution",
                    "warning",
                    "Line-level attribution coverage is incomplete.",
                )
            ],
        )
    return _Outcome(
        _criterion(
            definition,
            score=0,
            status="missing",
            reason="Line-level attribution evidence records no attributed lines.",
            missing=["Per-change attribution classification linked to this artifact"],
        )
    )


def _evaluate_attribution(snapshot: dict[str, Any]) -> dict[str, Any]:
    definition = next(item for item in DIMENSIONS if item.key == "attribution_quality")
    outcomes = [
        _attribution_evidence_outcome(snapshot),
        _attribution_provenance_outcome(snapshot),
        _attribution_model_outcome(snapshot),
        _attribution_coverage_outcome(snapshot),
    ]
    result = _collect(
        definition,
        outcomes,
        "Attribution quality is evaluated from attribution evidence, its provenance "
        "tier, model metadata and per-change classification. Claims keep their "
        "provenance and are never promoted.",
    )
    result["attribution"] = _attribution_claim(snapshot)
    return result


# ---------------------------------------------------------------------------
# Dimension C - test verification
# ---------------------------------------------------------------------------


_TRUSTED_TEST_VALIDATION_STATUSES = frozenset({"valid", "warning"})
_UNTRUSTED_TEST_VALIDATION_STATUSES = frozenset({"invalid", "unverifiable"})


@dataclass
class _ContributionTestScope:
    """Recorded relationship between the contribution and its commits/paths.

    ``basis`` names how the relationship was established:

    - ``development_passport_recorded_sessions``: the contribution is a
      development passport (or an artifact created from one), so the commits
      recorded in the passport's own sessions define the contribution.
    - ``artifact_recorded_evidence``: the contribution is an artifact whose
      artifact-linked file activity and artifact-linked commits define the
      paths and commits that belong to it.
    """

    commit_shas: set[str]
    paths: set[str]
    artifact_id: str | None
    basis: str
    session_commit_shas: set[str]


@dataclass
class _TestEvidence:
    validated: list[dict[str, Any]]
    untrusted: list[dict[str, Any]]
    unrelated: list[dict[str, Any]]
    scope: _ContributionTestScope


def _passport_bound_to_contribution(snapshot: dict[str, Any]) -> bool:
    """Whether the linked development passport defines this contribution."""

    passport = snapshot.get("development_passport")
    if passport is None:
        return False
    artifact = snapshot.get("artifact")
    if artifact is None:
        return True
    return passport.get("artifact_id") == artifact.get("id")


def _contribution_test_scope(snapshot: dict[str, Any]) -> _ContributionTestScope:
    artifact = snapshot.get("artifact")
    artifact_id = artifact.get("id") if artifact else None
    session_commit_shas = {
        commit["commit_sha"]
        for session in snapshot["sessions"]
        for commit in session["commits"]
        if commit.get("commit_sha")
    }
    if _passport_bound_to_contribution(snapshot):
        return _ContributionTestScope(
            commit_shas=set(session_commit_shas),
            paths=_contribution_paths(snapshot),
            artifact_id=artifact_id,
            basis="development_passport_recorded_sessions",
            session_commit_shas=session_commit_shas,
        )
    paths: set[str] = set()
    commits: set[str] = set()
    for session in snapshot["sessions"]:
        paths.update(session.get("artifact_linked_paths") or [])
        for commit in session["commits"]:
            if commit.get("artifact_linked") and commit.get("commit_sha"):
                commits.add(commit["commit_sha"])
                paths.update(commit.get("changed_paths") or [])
    for session in snapshot["sessions"]:
        for commit in session["commits"]:
            sha = commit.get("commit_sha")
            if not sha or sha in commits:
                continue
            if set(commit.get("changed_paths") or []) & paths:
                commits.add(sha)
    return _ContributionTestScope(
        commit_shas=commits,
        paths=paths,
        artifact_id=artifact_id,
        basis="artifact_recorded_evidence",
        session_commit_shas=session_commit_shas,
    )


def _test_run_relation(
    run: dict[str, Any], scope: _ContributionTestScope
) -> tuple[str, str]:
    """Whether a test run is related to this contribution by recorded evidence."""

    run_artifact = run.get("artifact_id")
    if scope.artifact_id and run_artifact and run_artifact != scope.artifact_id:
        return "unrelated", "linked_to_different_artifact"
    if scope.artifact_id and run_artifact == scope.artifact_id:
        return "contribution", "artifact_linked_test_event"
    commit_sha = run.get("commit_sha")
    if commit_sha and commit_sha in scope.commit_shas:
        return "contribution", "contribution_commit"
    if not commit_sha:
        return "unrelated", "no_recorded_commit_relationship"
    if commit_sha in scope.session_commit_shas:
        return "unrelated", "session_only_commit_not_part_of_contribution"
    return "unrelated", "commit_not_recorded_for_contribution"


def _test_run_trust(run: dict[str, Any]) -> tuple[str, str]:
    """Whether a test run's recorded evidence may earn verification credit."""

    status = run.get("validation_status")
    if status in _TRUSTED_TEST_VALIDATION_STATUSES:
        return "trusted", str(status)
    if status in _UNTRUSTED_TEST_VALIDATION_STATUSES:
        return "untrusted", str(status)
    return "untrusted", "unknown_validation_status"


def _test_evidence(snapshot: dict[str, Any]) -> _TestEvidence:
    """Classify every test run into validated, untrusted and unrelated evidence.

    Untrusted and unrelated runs are never deleted: they stay in the evidence
    snapshot and in the scorecard output with the reason they were not credited.
    """

    scope = _contribution_test_scope(snapshot)
    validated: list[dict[str, Any]] = []
    untrusted: list[dict[str, Any]] = []
    unrelated: list[dict[str, Any]] = []
    for run in _all(snapshot, "test_runs"):
        relation, relevance_basis = _test_run_relation(run, scope)
        trust, validation_label = _test_run_trust(run)
        record = {
            **run,
            "relevance": relation,
            "relevance_basis": relevance_basis,
            "trust": trust,
            "validation_label": validation_label,
        }
        if relation != "contribution":
            unrelated.append(record)
        elif trust == "trusted":
            validated.append(record)
        else:
            untrusted.append(record)
    return _TestEvidence(
        validated=sorted(validated, key=_run_sort_key),
        untrusted=sorted(untrusted, key=_run_sort_key),
        unrelated=sorted(unrelated, key=_run_sort_key),
        scope=scope,
    )


def _newer_untrusted(
    evidence: _TestEvidence, reference: dict[str, Any] | None
) -> list[dict[str, Any]]:
    """Untrusted contribution runs recorded after a validated reference run.

    Filtering untrusted runs out must never make an older passing run look
    current: a newer untrusted run blocks the current-state claims instead.
    """

    if reference is None:
        return list(evidence.untrusted)
    cutoff = _run_sort_key(reference)
    return [run for run in evidence.untrusted if _run_sort_key(run) > cutoff]


def _untrusted_details(run: dict[str, Any], note: str) -> str:
    return (
        f"{run['validation_label']} test evidence · commit {run.get('commit_sha')} · "
        f"{run.get('command_label') or 'unknown command'} · {note}"
    )


def _untrusted_evidence_entries(
    runs: list[dict[str, Any]], note: str
) -> list[dict[str, str]]:
    return [
        _evidence("untrusted_test_run", run["event_id"], _untrusted_details(run, note))
        for run in runs
    ]


def _unrelated_evidence_entries(runs: list[dict[str, Any]]) -> list[dict[str, str]]:
    details = {
        "linked_to_different_artifact": "test evidence is linked to a different artifact",
        "no_recorded_commit_relationship": "no recorded commit relationship to this contribution",
        "session_only_commit_not_part_of_contribution": "commit is recorded in the session but does not belong to this contribution",
        "commit_not_recorded_for_contribution": "commit is not recorded for this contribution",
    }
    return [
        _evidence(
            "unrelated_test_run",
            run["event_id"],
            f"commit {run.get('commit_sha')} · "
            f"{details.get(run.get('relevance_basis') or '', 'not part of this contribution')}",
        )
        for run in runs
    ]


def _untrusted_warning(
    runs: list[dict[str, Any]],
) -> dict[str, str] | None:
    if not runs:
        return None
    return _warning(
        "untrusted_test_evidence_not_credited",
        "warning",
        f"{len(runs)} test run(s) for this contribution have invalid or "
        "unverifiable evidence and are not credited.",
    )


def _newer_untrusted_warning(runs: list[dict[str, Any]]) -> dict[str, str]:
    return _warning(
        "untrusted_test_evidence_newer",
        "warning",
        f"{len(runs)} test run(s) recorded after the latest validated run have "
        "invalid or unverifiable evidence, so the latest validated result is not "
        "assumed to be current.",
    )


def _tests_exist_outcome(evidence: _TestEvidence) -> _Outcome:
    definition = _criterion_by_key("test_verification", "relevant_tests_exist")
    validated = evidence.validated
    untrusted = evidence.untrusted
    unrelated = evidence.unrelated
    evidence_entries = [
        _evidence(
            "test_run",
            run["event_id"],
            f"validated · commit {run.get('commit_sha')} · "
            f"{run.get('command_label') or 'unknown command'} · "
            f"success={run['success']} · linked by {run['relevance_basis']}",
        )
        for run in validated
    ] + _untrusted_evidence_entries(untrusted, "not credited")
    if validated:
        untrusted_note = (
            f" {len(untrusted)} untrusted test execution(s) are not credited."
            if untrusted
            else ""
        )
        outcome = _Outcome(
            _criterion(
                definition,
                score=8,
                status="satisfied",
                reason=(
                    f"{len(validated)} validated test execution(s) are linked to "
                    "this contribution's recorded evidence." + untrusted_note
                ),
                evidence=evidence_entries,
            )
        )
        warning = _untrusted_warning(untrusted)
        if warning:
            outcome.warnings.append(warning)
        if unrelated:
            outcome.warnings.append(
                _warning(
                    "unrelated_tests_not_credited",
                    "warning",
                    f"{len(unrelated)} test run(s) do not belong to this contribution "
                    "and are not credited.",
                )
            )
        return outcome
    untrusted_note = (
        f" {len(untrusted)} test run(s) for this contribution have invalid or "
        "unverifiable evidence and are not credited."
        if untrusted
        else ""
    )
    unrelated_note = (
        f" {len(unrelated)} unrelated test execution(s) were recorded and are not credited."
        if unrelated
        else ""
    )
    warnings = [
        _warning(
            "missing_tests",
            "warning",
            "No validated test evidence is linked to this contribution.",
        )
    ]
    untrusted_warning = _untrusted_warning(untrusted)
    if untrusted_warning:
        warnings.append(untrusted_warning)
    if unrelated:
        warnings.append(
            _warning(
                "unrelated_tests_not_credited",
                "warning",
                f"{len(unrelated)} test run(s) do not belong to this contribution and "
                "are not credited.",
            )
        )
    actions = [
        _action(
            "run_relevant_tests",
            "Run the relevant test suite against this contribution and record the execution as validated test evidence.",
            "No validated test execution is linked to this contribution.",
        )
    ]
    if untrusted:
        actions.append(
            _action(
                "resolve_untrusted_test_evidence",
                "Re-record the contribution's test execution with an intact evidence chain and valid execution metadata.",
                "Recorded test evidence for this contribution failed validation and cannot be credited.",
            )
        )
    return _Outcome(
        _criterion(
            definition,
            score=0,
            status="missing",
            reason=(
                "No validated test execution is linked to this contribution's "
                "recorded evidence." + untrusted_note + unrelated_note
            ),
            evidence=evidence_entries + _unrelated_evidence_entries(unrelated),
            missing=["Validated test executions linked to this contribution"],
        ),
        warnings=warnings,
        actions=actions,
    )


def _latest_run_outcome(evidence: _TestEvidence) -> _Outcome:
    definition = _criterion_by_key("test_verification", "latest_relevant_run_passed")
    latest = evidence.validated[-1] if evidence.validated else None
    if latest is None:
        reason = "No validated relevant test execution exists to evaluate."
        status = "missing"
        if evidence.untrusted:
            status = "unknown"
            reason = (
                f"No validated relevant test execution exists: {len(evidence.untrusted)} "
                "test run(s) for this contribution have invalid or unverifiable evidence."
            )
        outcome = _Outcome(
            _criterion(
                definition,
                score=0,
                status=status,
                reason=reason,
                evidence=_untrusted_evidence_entries(
                    evidence.untrusted, "not credited"
                ),
                missing=["A validated passing relevant test execution"],
            )
        )
        warning = _untrusted_warning(evidence.untrusted)
        if warning:
            outcome.warnings.append(warning)
        return outcome
    newer = _newer_untrusted(evidence, latest)
    if newer:
        return _Outcome(
            _criterion(
                definition,
                score=0,
                status="unknown",
                reason=(
                    f"The latest validated test execution is followed by {len(newer)} "
                    "test run(s) whose evidence is invalid or unverifiable, so a passing "
                    "result cannot be claimed for the current state of this contribution."
                ),
                evidence=_untrusted_evidence_entries(newer, "newer untrusted evidence")
                + [
                    _evidence(
                        "test_run",
                        latest["event_id"],
                        f"last validated run · exit status {latest.get('exit_status')}",
                    )
                ],
                missing=["A validated latest relevant test execution"],
            ),
            warnings=[_newer_untrusted_warning(newer)],
            actions=[
                _action(
                    "rerun_tests_with_valid_evidence",
                    "Re-run the relevant tests and record validated test evidence for this contribution.",
                    "The newest test evidence for this contribution is invalid or unverifiable.",
                )
            ],
        )
    if latest["success"] and latest.get("exit_status") == 0:
        return _Outcome(
            _criterion(
                definition,
                score=9,
                status="satisfied",
                reason="The most recent validated relevant test execution succeeded.",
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
    return _Outcome(
        _criterion(
            definition,
            score=0,
            status="missing",
            reason="The most recent validated relevant test execution did not pass.",
            evidence=[
                _evidence(
                    "test_run",
                    latest["event_id"],
                    f"exit status {latest.get('exit_status')} · success={latest['success']}",
                )
            ],
            missing=["A passing relevant test execution"],
        ),
        warnings=[
            _warning(
                "failed_tests",
                "error",
                "The most recent validated relevant test execution failed.",
            )
        ],
        actions=[
            _action(
                "resolve_failed_tests",
                "Resolve the failing tests and record a passing validated test execution.",
                "The latest validated relevant test execution did not pass.",
            )
        ],
    )


def _failures_outcome(evidence: _TestEvidence) -> _Outcome:
    definition = _criterion_by_key("test_verification", "failures_resolved")
    validated = evidence.validated
    if not validated:
        reason = "No validated relevant test evidence exists, so failure resolution cannot be evaluated."
        status = "missing"
        if evidence.untrusted:
            status = "unknown"
            reason = (
                "No validated relevant test evidence exists, so failure resolution "
                f"cannot be evaluated; {len(evidence.untrusted)} test run(s) have "
                "invalid or unverifiable evidence."
            )
        outcome = _Outcome(
            _criterion(
                definition,
                score=0,
                status=status,
                reason=reason,
                evidence=_untrusted_evidence_entries(
                    evidence.untrusted, "not credited"
                ),
                missing=["Validated relevant test evidence"],
            )
        )
        warning = _untrusted_warning(evidence.untrusted)
        if warning:
            outcome.warnings.append(warning)
        return outcome
    latest = validated[-1]
    newer = _newer_untrusted(evidence, latest)
    failures = [run for run in validated if not run["success"]]
    if newer:
        return _Outcome(
            _criterion(
                definition,
                score=0,
                status="unknown",
                reason=(
                    f"The latest validated run is followed by {len(newer)} test run(s) "
                    "with invalid or unverifiable evidence, so failure resolution "
                    "cannot be confirmed."
                ),
                evidence=[
                    _evidence("test_run", run["event_id"], "validated failed run")
                    for run in failures
                ]
                + _untrusted_evidence_entries(newer, "newer untrusted evidence"),
                missing=["A validated test run after the last recorded failure"],
            ),
            warnings=[_newer_untrusted_warning(newer)],
        )
    if not failures:
        return _Outcome(
            _criterion(
                definition,
                score=4,
                status="satisfied",
                reason="No validated relevant test failures were recorded.",
                evidence=[
                    _evidence(
                        "test_run",
                        run["event_id"],
                        "validated relevant run recorded as successful",
                    )
                    for run in validated
                ],
            )
        )
    resolved = latest["success"] and _run_sort_key(latest) > _run_sort_key(failures[-1])
    if resolved:
        return _Outcome(
            _criterion(
                definition,
                score=4,
                status="satisfied",
                reason=(
                    f"{len(failures)} earlier validated failure(s) were followed by a "
                    "passing validated run."
                ),
                evidence=[
                    _evidence(
                        "test_run",
                        failures[-1]["event_id"],
                        "earlier validated failure",
                    ),
                    _evidence(
                        "test_run", latest["event_id"], "later passing validated run"
                    ),
                ],
            )
        )
    return _Outcome(
        _criterion(
            definition,
            score=0,
            status="missing",
            reason=f"{len(failures)} validated test failure(s) remain unresolved.",
            evidence=[
                _evidence("test_run", run["event_id"], "validated failure")
                for run in failures
            ],
            missing=["Resolution of the recorded validated test failures"],
        )
    )


def _test_currency_outcome(
    snapshot: dict[str, Any], evidence: _TestEvidence
) -> _Outcome:
    definition = _criterion_by_key("test_verification", "test_evidence_current")
    validated = evidence.validated
    if not validated:
        outcome = _Outcome(
            _criterion(
                definition,
                score=0,
                status="missing",
                reason="No validated relevant test evidence exists to evaluate recency or validity.",
                evidence=_untrusted_evidence_entries(
                    evidence.untrusted, "not credited"
                ),
                missing=["Current, validated relevant test evidence"],
            )
        )
        warning = _untrusted_warning(evidence.untrusted)
        if warning:
            outcome.warnings.append(warning)
        return outcome
    latest = validated[-1]
    commits = [
        commit
        for session in snapshot["sessions"]
        for commit in session["commits"]
        if commit.get("commit_sha") in evidence.scope.commit_shas
    ]
    last_commit_at = max(
        (commit.get("occurred_at") or "" for commit in commits), default=""
    )
    latest_at = latest.get("completed_at") or latest.get("occurred_at") or ""
    newer = _newer_untrusted(evidence, latest)
    if newer:
        current_score = 0
        current_missing = ["A validated test run covering the final commit"]
    else:
        current_score = 2 if latest_at >= last_commit_at else 0
        current_missing = (
            [] if current_score else ["A test run covering the final commit"]
        )
    related = validated + evidence.untrusted
    validation_statuses = {run.get("validation_status") for run in related}
    if any(
        status not in _TRUSTED_TEST_VALIDATION_STATUSES
        for status in validation_statuses
    ):
        validation_score = 0
        validation_reason = "Some contribution-relevant test evidence records are invalid or unverifiable."
        validation_missing = ["Valid, verifiable test evidence records"]
    elif validation_statuses == {"valid"}:
        validation_score = 2
        validation_reason = "All contribution-relevant test evidence records validated."
        validation_missing = []
    else:
        validation_score = 1
        validation_reason = (
            "Contribution-relevant test evidence validated with warnings."
        )
        validation_missing = ["Warning-free test evidence records"]
    total = current_score + validation_score
    outcome = _Outcome(
        _criterion(
            definition,
            score=total,
            status=_status_for(total, definition.max_score),
            reason=(
                f"Latest validated run at {latest_at or 'unknown time'} versus last "
                f"contribution commit at {last_commit_at or 'unknown time'}. "
                f"{validation_reason}"
            ),
            evidence=[
                _evidence(
                    "test_run",
                    latest["event_id"],
                    f"validation {latest.get('validation_status')}",
                )
            ]
            + _untrusted_evidence_entries(evidence.untrusted, "not credited"),
            missing=current_missing + validation_missing,
        )
    )
    if current_score == 0 and not newer:
        outcome.warnings.append(
            _warning(
                "stale_test_evidence",
                "warning",
                "The latest validated relevant test run predates the final commit of this contribution.",
            )
        )
        outcome.actions.append(
            _action(
                "rerun_tests_on_final_commit",
                "Re-run the relevant tests on the final commit of this contribution.",
                "Test evidence predates the last recorded commit.",
            )
        )
    if newer:
        outcome.warnings.append(_newer_untrusted_warning(newer))
        outcome.actions.append(
            _action(
                "rerun_tests_with_valid_evidence",
                "Re-run the relevant tests and record validated test evidence for this contribution.",
                "The newest test evidence for this contribution is invalid or unverifiable.",
            )
        )
    untrusted_warning = _untrusted_warning(evidence.untrusted)
    if untrusted_warning:
        outcome.warnings.append(untrusted_warning)
    return outcome


def _count_by(items: list[dict[str, Any]], key: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        value = str(item.get(key) or "unknown")
        counts[value] = counts.get(value, 0) + 1
    return counts


def _evaluate_tests(snapshot: dict[str, Any]) -> dict[str, Any]:
    definition = next(item for item in DIMENSIONS if item.key == "test_verification")
    evidence = _test_evidence(snapshot)
    outcomes = [
        _tests_exist_outcome(evidence),
        _latest_run_outcome(evidence),
        _failures_outcome(evidence),
        _test_currency_outcome(snapshot, evidence),
    ]
    result = _collect(
        definition,
        outcomes,
        "Test verification is evaluated only from validated test executions "
        "related to this contribution by recorded evidence (a contribution commit "
        "or an explicit artifact link). Unrelated, invalid and unverifiable test "
        "evidence is preserved and reported but never credited, and passing tests "
        "are never treated as proof of correctness.",
    )
    result["test_summary"] = {
        "relevant_runs": len(evidence.validated),
        "unrelated_runs": len(evidence.unrelated),
        "failed_relevant_runs": sum(
            1 for run in evidence.validated if not run["success"]
        ),
        "untrusted_runs": len(evidence.untrusted),
        "invalid_runs": sum(
            1 for run in evidence.untrusted if run.get("validation_status") == "invalid"
        ),
        "unverifiable_runs": sum(
            1
            for run in evidence.untrusted
            if run.get("validation_status") == "unverifiable"
        ),
        "untrusted_event_ids": [run["event_id"] for run in evidence.untrusted],
        "unrelated_reasons": _count_by(evidence.unrelated, "relevance_basis"),
        "contribution_basis": evidence.scope.basis,
        "contribution_commit_shas": sorted(evidence.scope.commit_shas),
    }
    return result


# ---------------------------------------------------------------------------
# Dimension D - reviewer verification
# ---------------------------------------------------------------------------


def _review_approval_outcome(snapshot: dict[str, Any]) -> _Outcome:
    definition = _criterion_by_key("review_quality", "approval_recorded")
    review = snapshot["review"]
    decision = review.get("decision")
    evidence = [
        _evidence(
            "review_decision",
            review.get("reviewer_id") or _UNKNOWN_REVIEWER,
            f"{decision} at {review.get('decided_at')}",
        )
    ]
    if decision == "approved":
        return _Outcome(
            _criterion(
                definition,
                score=6,
                status="satisfied",
                reason="An approval decision is recorded for this artifact.",
                evidence=evidence,
            )
        )
    if decision == "rejected":
        return _Outcome(
            _criterion(
                definition,
                score=0,
                status="missing",
                reason=REJECTION_MESSAGE,
                evidence=evidence,
                missing=["An independent reviewer approval"],
            ),
            warnings=[
                _warning(
                    "review_rejected",
                    "error",
                    REJECTION_MESSAGE,
                )
            ],
            actions=[
                _action(
                    "complete_review",
                    "Address the review findings and obtain an independent reviewer approval through the review workflow.",
                    REJECTION_MESSAGE,
                )
            ],
        )
    return _Outcome(
        _criterion(
            definition,
            score=0,
            status="missing",
            reason="No reviewer approval is recorded for this artifact.",
            missing=["An independent reviewer approval"],
        ),
        warnings=[
            _warning(
                "missing_reviewer_approval",
                "warning",
                "No reviewer approval is recorded for this artifact.",
            )
        ],
        actions=[
            _action(
                "complete_review",
                "Complete the required independent review through the existing review workflow.",
                "No reviewer approval is recorded.",
            )
        ],
    )


def _reviewer_is_valid(review: dict[str, Any]) -> bool:
    reviewer = review.get("reviewer")
    return bool(
        reviewer
        and reviewer.get("is_active")
        and reviewer.get("role") == "reviewer"
        and reviewer.get("id") != review.get("artifact_owner_id")
    )


def _reviewer_identity_outcome(snapshot: dict[str, Any]) -> _Outcome:
    definition = _criterion_by_key("review_quality", "reviewer_identity_authorized")
    review = snapshot["review"]
    reviewer = review.get("reviewer")
    decision = review.get("decision")
    if decision and _reviewer_is_valid(review):
        return _Outcome(
            _criterion(
                definition,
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
    reason = (
        "No valid, independent reviewer identity is recorded for this decision."
        if decision
        else "No review decision exists to validate a reviewer identity."
    )
    outcome = _Outcome(
        _criterion(
            definition,
            score=0,
            status="missing",
            reason=reason,
            evidence=(
                [
                    _evidence(
                        "reviewer",
                        reviewer["id"],
                        f"role {reviewer.get('role')} · active={reviewer.get('is_active')}",
                    )
                ]
                if reviewer
                else []
            ),
            missing=["A valid, independent reviewer identity"],
        )
    )
    if decision and not _reviewer_is_valid(review):
        outcome.warnings.append(
            _warning(
                "reviewer_not_authorized",
                "error",
                "The recorded reviewer is not an active, independent reviewer.",
            )
        )
    return outcome


def _review_evidence_outcome(snapshot: dict[str, Any]) -> _Outcome:
    definition = _criterion_by_key("review_quality", "review_evidence_available")
    review = snapshot["review"]
    decision = review.get("decision")
    if decision and review.get("reason") and review.get("decided_at"):
        return _Outcome(
            _criterion(
                definition,
                score=2,
                status="satisfied",
                reason="The review record carries a timestamped decision and reason.",
                evidence=[
                    _evidence(
                        "review_reason",
                        review.get("reviewer_id") or _UNKNOWN_REVIEWER,
                        str(review.get("reason")),
                    )
                ],
            )
        )
    if decision:
        return _Outcome(
            _criterion(
                definition,
                score=1,
                status="partial",
                reason="The review decision exists but carries no recorded reason.",
                evidence=[
                    _evidence(
                        "review_decision",
                        review.get("reviewer_id") or _UNKNOWN_REVIEWER,
                        f"decided at {review.get('decided_at')}",
                    )
                ],
                missing=["A recorded review reason"],
            )
        )
    return _Outcome(
        _criterion(
            definition,
            score=0,
            status="missing",
            reason="No review evidence is available.",
            missing=["A recorded review decision with a reason"],
        )
    )


def _review_workflow_outcome(snapshot: dict[str, Any]) -> _Outcome:
    definition = _criterion_by_key("review_quality", "workflow_consistency")
    review = snapshot["review"]
    artifact = snapshot["artifact"]
    decision = review.get("decision")
    status_matches = bool(
        artifact and decision and artifact.get("approval_status") == decision
    )
    evidence = (
        [
            _evidence(
                "artifact_state",
                artifact["id"],
                f"approval status {artifact.get('approval_status')}",
            )
        ]
        if artifact
        else []
    )
    if decision and status_matches:
        return _Outcome(
            _criterion(
                definition,
                score=2,
                status="satisfied",
                reason=(
                    "The artifact approval status matches the recorded review decision "
                    "from the existing workflow."
                ),
                evidence=evidence,
            )
        )
    reason = (
        "The artifact approval status does not match a recorded review decision."
        if decision
        else "No review decision exists to compare with the artifact state."
    )
    outcome = _Outcome(
        _criterion(
            definition,
            score=0,
            status="missing",
            reason=reason,
            evidence=evidence,
            missing=["A review decision consistent with the artifact state"],
        )
    )
    if decision and not status_matches:
        outcome.warnings.append(
            _warning(
                "review_state_mismatch",
                "error",
                "The artifact approval status does not match the recorded review decision.",
            )
        )
    return outcome


def _evaluate_review(snapshot: dict[str, Any]) -> dict[str, Any]:
    definition = next(item for item in DIMENSIONS if item.key == "review_quality")
    outcomes = [
        _review_approval_outcome(snapshot),
        _reviewer_identity_outcome(snapshot),
        _review_evidence_outcome(snapshot),
        _review_workflow_outcome(snapshot),
    ]
    return _collect(
        definition,
        outcomes,
        "Reviewer verification is evaluated from the persisted review decision, the "
        "reviewer's identity and authorization, the review evidence and its "
        "consistency with the artifact state. Reviewer approval is never treated as "
        "owner attestation.",
    )


# ---------------------------------------------------------------------------
# Dimension E - owner attestation
# ---------------------------------------------------------------------------


def _attestation_present_outcome(snapshot: dict[str, Any]) -> _Outcome:
    definition = _criterion_by_key("owner_attestation", "attestation_present")
    attestation = snapshot["attestation"]
    if attestation:
        return _Outcome(
            _criterion(
                definition,
                score=4,
                status="satisfied",
                reason="An attestation record exists for this artifact.",
                evidence=[
                    _evidence(
                        "attestation",
                        attestation["id"],
                        f"predicate {attestation['predicate_type']} · created {attestation['created_at']}",
                    )
                ],
            )
        )
    return _Outcome(
        _criterion(
            definition,
            score=0,
            status="missing",
            reason=NO_ATTESTATION_MESSAGE,
            missing=["An owner attestation for this artifact"],
        ),
        warnings=[
            _warning(
                "missing_owner_attestation",
                "warning",
                "No owner attestation exists for this artifact.",
            )
        ],
        actions=[
            _action(
                "obtain_owner_attestation",
                "Obtain owner attestation for this artifact through the existing attestation flow.",
                "The artifact carries no owner attestation.",
            )
        ],
    )


def _attestation_lifecycle_outcome(snapshot: dict[str, Any]) -> _Outcome:
    definition = _criterion_by_key("owner_attestation", "owner_issued_under_lifecycle")
    attestation = snapshot["attestation"]
    review = snapshot["review"]
    artifact = snapshot["artifact"]
    lifecycle_valid = bool(
        attestation
        and artifact
        and artifact.get("approval_status") == "approved"
        and review.get("decision") == "approved"
        and _reviewer_is_valid(review)
        and (attestation.get("created_at") or "") >= (review.get("decided_at") or "")
    )
    if attestation and lifecycle_valid:
        return _Outcome(
            _criterion(
                definition,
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
                        f"attested {attestation['created_at']} after approval {review.get('decided_at')}",
                    )
                ],
            )
        )
    reason = (
        "The attestation cannot be confirmed as owner-issued under the existing lifecycle."
        if attestation
        else "No attestation exists to evaluate against the lifecycle."
    )
    outcome = _Outcome(
        _criterion(
            definition,
            score=0,
            status="missing",
            reason=reason,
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
        outcome.warnings.append(
            _warning(
                "attestation_lifecycle_unverified",
                "error",
                "The attestation could not be confirmed as owner-issued under the existing lifecycle.",
            )
        )
    return outcome


def _attestation_statement_outcome(snapshot: dict[str, Any]) -> _Outcome:
    definition = _criterion_by_key(
        "owner_attestation", "attestation_statement_approval"
    )
    attestation = snapshot["attestation"]
    statement_approval = (attestation or {}).get("statement_approval") or {}
    approved = (
        statement_approval.get("required") is True
        and statement_approval.get("approved") is True
    )
    if attestation and approved:
        return _Outcome(
            _criterion(
                definition,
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
    reason = (
        "The signed statement does not record the required approval."
        if attestation
        else "No signed statement exists for this artifact."
    )
    return _Outcome(
        _criterion(
            definition,
            score=0,
            status="missing",
            reason=reason,
            missing=["A signed statement recording the required approval"],
        )
    )


def _evaluate_attestation(snapshot: dict[str, Any]) -> dict[str, Any]:
    definition = next(item for item in DIMENSIONS if item.key == "owner_attestation")
    outcomes = [
        _attestation_present_outcome(snapshot),
        _attestation_lifecycle_outcome(snapshot),
        _attestation_statement_outcome(snapshot),
    ]
    return _collect(
        definition,
        outcomes,
        "Owner attestation is evaluated separately from reviewer approval. An "
        "administrator or unrelated reviewer can never substitute for the owner.",
    )


# ---------------------------------------------------------------------------
# Dimension F - integrity and provenance verification
# ---------------------------------------------------------------------------


def _content_hash_outcome(snapshot: dict[str, Any]) -> _Outcome:
    definition = _criterion_by_key("integrity_provenance", "content_hash_integrity")
    content = snapshot["integrity_verification"]["content_hash"]
    if content["status"] == "valid":
        return _Outcome(
            _criterion(
                definition,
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
    evidence = (
        [
            _evidence(
                "content_hash",
                str(content.get("stored")),
                f"recomputed {content.get('recomputed')}",
            )
        ]
        if content.get("stored")
        else []
    )
    if content["status"] == "invalid":
        return _Outcome(
            _criterion(
                definition,
                score=0,
                status="partial",
                reason="The stored content hash does not match the recomputed artifact digest.",
                evidence=evidence,
                missing=["A matching artifact content hash"],
            ),
            warnings=[
                _warning(
                    "content_hash_mismatch",
                    "error",
                    "The artifact content hash does not match the stored source.",
                )
            ],
            actions=[
                _action(
                    "resolve_integrity_failure",
                    "Resolve the content-hash mismatch before relying on this record.",
                    "The stored content hash does not match the artifact source.",
                )
            ],
        )
    return _Outcome(
        _criterion(
            definition,
            score=0,
            status="missing",
            reason="No artifact content hash is available to verify.",
            evidence=evidence,
            missing=["A matching artifact content hash"],
        )
    )


def _dsse_outcome(snapshot: dict[str, Any]) -> _Outcome:
    definition = _criterion_by_key("integrity_provenance", "dsse_signature_verified")
    dsse = snapshot["integrity_verification"]["dsse"]
    if dsse["status"] == "verified":
        return _Outcome(
            _criterion(
                definition,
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
    if dsse["status"] == "invalid":
        return _Outcome(
            _criterion(
                definition,
                score=0,
                status="partial",
                reason=f"DSSE signature verification failed: {dsse.get('error')}",
                evidence=[
                    _evidence("dsse_signature", "invalid", str(dsse.get("error")))
                ],
                missing=["A valid DSSE signature"],
            ),
            warnings=[
                _warning(
                    "integrity_evidence_invalid",
                    "error",
                    "DSSE signature verification failed for this artifact.",
                )
            ],
            actions=[
                _action(
                    "resolve_invalid_verification",
                    "Resolve the invalid signature verification result before relying on this artifact.",
                    "The DSSE signature did not verify.",
                )
            ],
        )
    outcome = _Outcome(
        _criterion(
            definition,
            score=0,
            status="unknown",
            reason=(
                "Signature verification is unavailable: "
                f"{dsse.get('reason') or NO_ATTESTATION_MESSAGE}"
            ),
            missing=["A verifiable DSSE signature"],
        ),
        warnings=[
            _warning(
                "integrity_evidence_unavailable",
                "warning",
                "Signature verification evidence is unavailable for this artifact.",
            )
        ],
    )
    if snapshot["attestation"] is None:
        outcome.actions.append(
            _action(
                "obtain_owner_attestation",
                "Obtain owner attestation so the artifact carries verifiable integrity evidence.",
                "No attestation exists, so signature verification is unavailable.",
            )
        )
    else:
        outcome.actions.append(
            _action(
                "configure_verification_key",
                "Configure the trusted verification key so stored attestations can be verified.",
                "Signature verification could not be performed without a trusted key.",
            )
        )
    return outcome


def _statement_outcome(snapshot: dict[str, Any]) -> _Outcome:
    definition = _criterion_by_key("integrity_provenance", "intoto_statement_valid")
    statement = snapshot["integrity_verification"]["statement"]
    if statement["status"] == "valid":
        return _Outcome(
            _criterion(
                definition,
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
    if statement["status"] == "unbound":
        return _Outcome(
            _criterion(
                definition,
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
            ),
            warnings=[
                _warning(
                    "integrity_evidence_invalid",
                    "error",
                    "The signed statement is not bound to this artifact's content hash.",
                )
            ],
        )
    if statement["status"] == "invalid":
        return _Outcome(
            _criterion(
                definition,
                score=0,
                status="partial",
                reason=f"The in-toto statement is invalid: {statement.get('error')}",
                missing=["A valid in-toto statement"],
            ),
            warnings=[
                _warning(
                    "integrity_evidence_invalid",
                    "error",
                    "The stored in-toto statement failed validation.",
                )
            ],
        )
    return _Outcome(
        _criterion(
            definition,
            score=0,
            status="unknown",
            reason=(
                "Statement validation is unavailable: "
                f"{statement.get('reason') or NO_ATTESTATION_MESSAGE}"
            ),
            missing=["A valid in-toto statement"],
        )
    )


def _transparency_outcome(snapshot: dict[str, Any]) -> _Outcome:
    definition = _criterion_by_key("integrity_provenance", "transparency_evidence")
    rekor = snapshot["integrity_verification"]["rekor"]
    status = rekor.get("status") or "rekor_not_configured"
    evidence = (
        [
            _evidence(
                "rekor_entry",
                str(rekor.get("uuid") or "none"),
                f"status {status} · log index {rekor.get('log_index')}",
            )
        ]
        if rekor.get("uuid")
        else []
    )
    if rekor.get("offline_reverification") == "invalid":
        return _Outcome(
            _criterion(
                definition,
                score=0,
                status="partial",
                reason=(
                    "Stored transparency evidence failed offline re-verification: "
                    f"{rekor.get('error')}"
                ),
                evidence=evidence,
                missing=[TRANSPARENCY_REQUIREMENT],
            ),
            warnings=[
                _warning(
                    "integrity_evidence_invalid",
                    "error",
                    "Stored transparency evidence failed offline inclusion verification.",
                )
            ],
            actions=[
                _action(
                    "resolve_invalid_verification",
                    "Resolve the invalid transparency-log verification result.",
                    "Stored Rekor evidence failed offline verification.",
                )
            ],
        )
    if status == "inclusion_verified" and rekor.get("verified"):
        return _Outcome(
            _criterion(
                definition,
                score=TRANSPARENCY_SCORES["inclusion_verified"],
                status="satisfied",
                reason=(
                    "Stored transparency evidence reports verified inclusion. "
                    "Inclusion evidence does not imply the code is correct."
                ),
                evidence=evidence,
            )
        )
    if status in TRANSPARENCY_SCORES:
        return _Outcome(
            _criterion(
                definition,
                score=TRANSPARENCY_SCORES[status],
                status="partial",
                reason=f"A transparency entry is recorded ({status}) but inclusion is not verified.",
                evidence=evidence,
                missing=[TRANSPARENCY_REQUIREMENT],
            ),
            actions=[
                _action(
                    "verify_transparency_evidence",
                    "Complete transparency-log inclusion verification for this attestation.",
                    "A Rekor entry exists but its inclusion proof is not verified.",
                )
            ],
        )
    return _Outcome(
        _criterion(
            definition,
            score=0,
            status="unknown",
            reason=f"No usable transparency evidence is available ({status}).",
            evidence=evidence,
            missing=[TRANSPARENCY_REQUIREMENT],
        )
    )


def _evidence_chain_outcome(snapshot: dict[str, Any]) -> _Outcome:
    definition = _criterion_by_key("integrity_provenance", "evidence_chain_integrity")
    sessions = snapshot["sessions"]
    if not sessions:
        return _Outcome(
            _criterion(
                definition,
                score=0,
                status="missing",
                reason="No development session evidence chain exists to verify.",
                missing=["A development evidence hash chain"],
            )
        )
    statuses = {session["integrity"]["status"] for session in sessions}
    chain_score = min(
        (EVIDENCE_CHAIN_SCORES.get(status, 0) for status in statuses), default=0
    )
    outcome = _Outcome(
        _criterion(
            definition,
            score=chain_score,
            status=_status_for(chain_score, definition.max_score),
            reason=(
                "Existing session evidence hash-chain verification reported: "
                + ", ".join(sorted(statuses))
                + ". A valid chain proves recorded-event integrity, not the truth of "
                "every client-reported event."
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
    if statuses & {"broken", "tampered"}:
        outcome.warnings.append(
            _warning(
                "integrity_evidence_invalid",
                "error",
                "The development evidence hash chain is broken or tampered.",
            )
        )
    return outcome


def _evaluate_integrity(snapshot: dict[str, Any]) -> dict[str, Any]:
    definition = next(item for item in DIMENSIONS if item.key == "integrity_provenance")
    outcomes = [
        _content_hash_outcome(snapshot),
        _dsse_outcome(snapshot),
        _statement_outcome(snapshot),
        _transparency_outcome(snapshot),
        _evidence_chain_outcome(snapshot),
    ]
    return _collect(
        definition,
        outcomes,
        "Integrity results are consumed from the existing verification pipeline. A "
        "verified signature never implies the code is correct.",
    )


# ---------------------------------------------------------------------------
# Assembly
# ---------------------------------------------------------------------------


def _collect(
    definition: Dimension, outcomes: list[_Outcome], reason: str
) -> dict[str, Any]:
    return {
        "dimension": _dimension_result(definition, outcomes, reason),
        "warnings": [item for outcome in outcomes for item in outcome.warnings],
        "actions": [item for outcome in outcomes for item in outcome.actions],
    }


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
    generation = snapshot["generation_record"]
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
        "generation_record_id": generation["generation_id"] if generation else None,
    }


def _completeness(dimensions: list[dict[str, Any]]) -> dict[str, Any]:
    criteria_total = sum(dimension["criteria_total"] for dimension in dimensions)
    criteria_with_evidence = sum(
        dimension["criteria_with_evidence"] for dimension in dimensions
    )
    dimensions_with_evidence = sum(
        1 for dimension in dimensions if dimension["criteria_with_evidence"] > 0
    )
    return {
        "criteria_total": criteria_total,
        "criteria_with_evidence": criteria_with_evidence,
        "dimensions_with_evidence": dimensions_with_evidence,
        "dimensions_total": len(dimensions),
        "ratio": round(
            criteria_with_evidence / criteria_total if criteria_total else 0.0,
            COMPLETENESS_PRECISION,
        ),
    }


def _insufficient_reasons(
    snapshot: dict[str, Any], dimensions: list[dict[str, Any]]
) -> list[str]:
    reasons: list[str] = []
    minimum = int(INSUFFICIENT_EVIDENCE_RULES["min_dimensions_with_evidence"])  # type: ignore[arg-type]
    dimensions_with_evidence = sum(
        1 for dimension in dimensions if dimension["criteria_with_evidence"] > 0
    )
    if dimensions_with_evidence < minimum:
        reasons.append(
            f"Only {dimensions_with_evidence} of {len(dimensions)} dimensions have "
            f"supporting evidence; at least {minimum} are required."
        )
    origin_anchor = bool(snapshot["sessions"]) or bool(_commit_shas(snapshot))
    attestation_anchor = snapshot["attestation"] is not None
    if INSUFFICIENT_EVIDENCE_RULES.get("require_origin_or_attestation_anchor") and not (
        origin_anchor or attestation_anchor
    ):
        reasons.append(
            "Neither development origin evidence nor an attestation exists to anchor this evaluation."
        )
    return reasons


def _gating_failures(snapshot: dict[str, Any]) -> list[str]:
    failed: set[str] = set()
    if snapshot["review"].get("decision") != "approved":
        failed.add("reviewer_approval_recorded")
    if snapshot["attestation"] is None:
        failed.add("owner_attestation_present")
    if snapshot["integrity_verification"]["dsse"]["status"] != "verified":
        failed.add("dsse_signature_verified")
    return [item for item in GATING_REQUIREMENTS if item in failed]


def _limitations() -> list[str]:
    return [
        "The score measures verification evidence quality, not the volume of AI-generated code.",
        "A verified signature proves envelope integrity, not that the code is correct.",
        "Passing tests are evidence of executed checks, not proof of correctness.",
        "Reviewer approval and owner attestation are separate requirements.",
        "Attribution claims keep their provenance and are never promoted to verified.",
        "Recorded agent activity shows an agent was involved; it never establishes that the artifact was generated entirely by AI.",
        "Recorded file or commit activity without explicit authorship evidence is never treated as proof of human authorship.",
        "Unknown information remains unknown; missing evidence earns no credit.",
    ]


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
    completeness = _completeness(dimensions)
    insufficient_reasons = _insufficient_reasons(snapshot, dimensions)
    gating_failures = _gating_failures(snapshot)
    total_score = sum(dimension["score"] for dimension in dimensions)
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
        "limitations": _limitations(),
    }
    deterministic["result_digest"] = hashlib.sha256(
        canonical_json(deterministic).encode("utf-8")
    ).hexdigest()
    return {**deterministic, "evaluated_at": evaluated_at.isoformat()}
