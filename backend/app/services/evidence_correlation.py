"""Evidence correlation, validation, timeline and integrity analysis.

Evidence is supporting context only. Correlation links records by session ID,
repository identifier, commit SHA, artifact ID, event ID and timestamp. It
never infers human or AI authorship from file activity, commits, style or model
names, and it preserves every record with a validation status and explanation
instead of silently dropping suspicious evidence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.models import (
    CodeArtifact,
    DevelopmentSession,
    EvidenceEvent,
    EvidenceEventType,
)
from app.schemas import (
    CommitChangedPath,
    CommitStats,
    CommitSummary,
    DevelopmentSessionRead,
    EventValidation,
    FileActivitySummary,
    IntegritySummary,
    LinkedArtifact,
    OperationSummary,
    SessionTimeline,
    TimelineEntry,
    TimelineValidationSummary,
    ValidationIssue,
)
from app.services.evidence_chain import compute_event_hash, ensure_utc

_SHA256_PATTERN = re.compile(r"^[a-f0-9]{64}$")
_COMMIT_SHA_PATTERN = re.compile(r"^[a-f0-9]{40}([a-f0-9]{24})?$")
_UNVERIFIABLE_CODES = {"unverifiable_evidence"}
_OPERATION_TYPES = {EvidenceEventType.TEST_RUN, EvidenceEventType.BUILD_RUN}

_TIMELINE_KIND_BY_EVENT = {
    EvidenceEventType.SESSION_STARTED: "session",
    EvidenceEventType.SESSION_STOPPED: "session",
    EvidenceEventType.BRANCH_CHANGED: "branch",
    EvidenceEventType.COMMIT_CREATED: "commit",
    EvidenceEventType.REPOSITORY_CHANGED: "repository",
    EvidenceEventType.FILE_CREATED: "file_activity",
    EvidenceEventType.FILE_MODIFIED: "file_activity",
    EvidenceEventType.FILE_DELETED: "file_activity",
    EvidenceEventType.FILE_RENAMED: "file_activity",
    EvidenceEventType.TEST_RUN: "test",
    EvidenceEventType.BUILD_RUN: "build",
}


def _issue(code: str, message: str, severity: str = "warning") -> ValidationIssue:
    return ValidationIssue(code=code, message=message, severity=severity)


def _event_type(event: EvidenceEvent) -> EvidenceEventType:
    return EvidenceEventType(event.event_type)


def _status_from_issues(issues: list[ValidationIssue]) -> str:
    if any(issue.severity == "error" for issue in issues):
        return "invalid"
    if any(issue.code in _UNVERIFIABLE_CODES for issue in issues):
        return "unverifiable"
    if issues:
        return "warning"
    return "valid"


@dataclass
class SessionAnalysis:
    validations: dict[str, EventValidation] = field(default_factory=dict)
    integrity: IntegritySummary | None = None
    validation_summary: TimelineValidationSummary | None = None
    issues: list[ValidationIssue] = field(default_factory=list)


def _sort_key(event: EvidenceEvent) -> tuple:
    return (
        ensure_utc(event.occurred_at),
        event.sequence if event.sequence is not None else 1_000_000,
        event.event_id,
    )


def analyze_session(
    session: DevelopmentSession, events: list[EvidenceEvent]
) -> SessionAnalysis:
    issues_by_event: dict[str, list[ValidationIssue]] = {
        event.event_id: [] for event in events
    }

    def add(event: EvidenceEvent, code: str, message: str, severity: str = "warning"):
        existing = issues_by_event[event.event_id]
        if any(item.code == code for item in existing):
            return
        existing.append(_issue(code, message, severity))

    started_at = ensure_utc(session.started_at)
    ended_at = ensure_utc(session.ended_at) if session.ended_at is not None else None

    # --- Integrity: hash chain over events created with the chain fields -------
    hashed_events = sorted(
        [e for e in events if e.event_hash is not None or e.sequence is not None],
        key=lambda e: (
            e.sequence if e.sequence is not None else 1_000_000,
            ensure_utc(e.occurred_at),
            e.event_id,
        ),
    )
    verified = 0
    unverifiable = 0
    tampered = 0
    chain_break = False
    missing_sequences: list[int] = []
    integrity_issues: list[ValidationIssue] = []
    expected_prev: str | None = None
    expected_sequence = 1
    for event in hashed_events:
        if event.event_hash is None or event.sequence is None:
            unverifiable += 1
            add(
                event,
                "unverifiable_evidence",
                "Event has incomplete hash-chain fields and cannot be verified",
            )
            continue
        if event.sequence < expected_sequence:
            add(
                event,
                "hash_chain_order",
                f"Sequence {event.sequence} appears after sequence expected >= "
                f"{expected_sequence}",
                "error",
            )
            tampered += 1
            integrity_issues.append(
                _issue(
                    "hash_chain_order",
                    f"Event {event.event_id} has out-of-order sequence {event.sequence}",
                    "error",
                )
            )
            continue
        if event.sequence > expected_sequence:
            gap = list(range(expected_sequence, event.sequence))
            missing_sequences.extend(gap)
            add(
                event,
                "missing_evidence",
                f"Hash-chain sequence gap: missing sequence(s) {gap}",
                "error",
            )
            integrity_issues.append(
                _issue(
                    "missing_evidence",
                    f"Missing hash-chain sequence(s) {gap} before event {event.event_id}",
                    "error",
                )
            )
        recomputed = compute_event_hash(event)
        if recomputed != event.event_hash:
            tampered += 1
            add(
                event,
                "hash_mismatch",
                "Stored event fields do not match the recorded event_hash",
                "error",
            )
            integrity_issues.append(
                _issue(
                    "hash_mismatch",
                    f"Event {event.event_id} was modified after it was recorded",
                    "error",
                )
            )
        if event.prev_hash != expected_prev:
            chain_break = True
            add(
                event,
                "hash_chain_break",
                "Event prev_hash does not match the previous event hash in the chain",
                "error",
            )
            integrity_issues.append(
                _issue(
                    "hash_chain_break",
                    f"Hash chain is broken at event {event.event_id}",
                    "error",
                )
            )
        if recomputed == event.event_hash and event.prev_hash == expected_prev:
            verified += 1
        expected_prev = event.event_hash
        expected_sequence = event.sequence + 1

    # Legacy events without chain fields are preserved and marked unverifiable.
    for event in events:
        if event.event_hash is None and event.sequence is None:
            unverifiable += 1
            add(
                event,
                "unverifiable_evidence",
                "Event predates hash chaining; integrity cannot be verified",
            )

    # --- Per-event format and correlation checks -------------------------------
    known_commits: set[str] = set()
    if session.start_commit_sha:
        known_commits.add(session.start_commit_sha)
    if session.end_commit_sha:
        known_commits.add(session.end_commit_sha)

    # Collect commit references first so file/test events validate against them.
    for event in events:
        if _event_type(event) == EvidenceEventType.COMMIT_CREATED and event.commit_sha:
            known_commits.add(event.commit_sha)
            if event.parent_sha:
                known_commits.add(event.parent_sha)
            details = event.details or {}
            for raw_parent in details.get("parent_shas", []) or []:
                if isinstance(raw_parent, str):
                    known_commits.add(raw_parent)

    seen_commits: dict[str, str] = {}
    seen_content: dict[tuple, str] = {}
    for event in sorted(events, key=_sort_key):
        etype = _event_type(event)
        occurred_at = ensure_utc(event.occurred_at)

        if event.content_sha256 is not None and not _SHA256_PATTERN.match(
            event.content_sha256
        ):
            add(
                event,
                "invalid_hash",
                "content_sha256 is not a 64-character lowercase hex SHA-256",
                "error",
            )
        for field_name, value in (
            ("commit_sha", event.commit_sha),
            ("parent_sha", event.parent_sha),
        ):
            if value is not None and not _COMMIT_SHA_PATTERN.match(value):
                add(
                    event,
                    "invalid_hash",
                    f"{field_name} is not a valid 40 or 64 character commit SHA",
                    "error",
                )

        if etype == EvidenceEventType.COMMIT_CREATED:
            if not event.details:
                add(
                    event,
                    "unverifiable_evidence",
                    "Commit evidence has no changed-path metadata",
                )
            sha = event.commit_sha or ""
            if sha in seen_commits:
                add(
                    event,
                    "duplicate_commit",
                    f"Commit {sha[:12]} is recorded more than once in this session",
                )
            elif sha:
                seen_commits[sha] = event.event_id

        if etype in _OPERATION_TYPES:
            details = event.details or {}
            exit_status = details.get("exit_status")
            success = details.get("success")
            if success is True and exit_status != 0:
                add(
                    event,
                    "operation_result_unverifiable",
                    "Test/build evidence claims success without a zero exit status",
                    "error",
                )
            if not details:
                add(
                    event,
                    "unverifiable_evidence",
                    "Test/build evidence has no execution metadata",
                )

        if event.commit_sha and _COMMIT_SHA_PATTERN.match(event.commit_sha):
            if event.commit_sha not in known_commits:
                add(
                    event,
                    "missing_commit_reference",
                    f"Commit {event.commit_sha[:12]} is not referenced by the "
                    "session start/end or any recorded commit evidence",
                )

        if (
            event.repository_identifier is not None
            and event.repository_identifier != session.repository_identifier
        ):
            if etype == EvidenceEventType.REPOSITORY_CHANGED:
                details = event.details or {}
                if session.repository_identifier not in {
                    details.get("previous_repository_identifier"),
                    details.get("current_repository_identifier"),
                }:
                    add(
                        event,
                        "inconsistent_repository_identifier",
                        "Repository change does not involve the session repository",
                    )
            else:
                add(
                    event,
                    "inconsistent_repository_identifier",
                    f"Event repository '{event.repository_identifier}' does not match "
                    f"session repository '{session.repository_identifier}'",
                )

        if ended_at is not None and occurred_at > ended_at:
            add(
                event,
                "evidence_after_completion",
                "Evidence timestamp is after the session completion time",
            )
        if occurred_at < started_at:
            add(
                event,
                "evidence_before_session_start",
                "Evidence timestamp is earlier than the session start time",
            )

        content_key = (
            etype.value,
            event.relative_path,
            event.previous_relative_path,
            event.commit_sha,
            event.content_sha256,
            occurred_at.isoformat(),
        )
        if (
            etype
            not in {
                EvidenceEventType.SESSION_STARTED,
                EvidenceEventType.SESSION_STOPPED,
                EvidenceEventType.BRANCH_CHANGED,
            }
            and content_key in seen_content
        ):
            add(
                event,
                "duplicate_event",
                "An event with the same type, path, commit and content hash exists",
            )
        else:
            seen_content[content_key] = event.event_id

    validations: dict[str, EventValidation] = {}
    for event in events:
        event_issues = issues_by_event[event.event_id]
        validations[event.event_id] = EventValidation(
            status=_status_from_issues(event_issues), issues=event_issues
        )

    # --- Integrity summary ------------------------------------------------------
    if not events:
        integrity_status = "empty"
    elif tampered:
        integrity_status = "tampered"
    elif missing_sequences or chain_break:
        integrity_status = "broken"
    elif unverifiable:
        integrity_status = "partial"
    else:
        integrity_status = "valid"
    integrity = IntegritySummary(
        status=integrity_status,
        verified_events=verified,
        unverifiable_events=unverifiable,
        tampered_events=tampered,
        missing_sequences=sorted(set(missing_sequences)),
        issues=integrity_issues,
        checked_at=datetime.now(timezone.utc),
    )

    # --- Aggregate validation summary ------------------------------------------
    status_counts = {"valid": 0, "warning": 0, "invalid": 0, "unverifiable": 0}
    issue_counts: dict[str, int] = {}
    aggregated_issues: list[ValidationIssue] = []
    for validation in validations.values():
        status_counts[validation.status] += 1
        for issue in validation.issues:
            issue_counts[issue.code] = issue_counts.get(issue.code, 0) + 1
            if len(aggregated_issues) < 100:
                aggregated_issues.append(issue)
    if status_counts["invalid"]:
        overall = "invalid"
    elif status_counts["unverifiable"]:
        overall = "unverifiable"
    elif status_counts["warning"]:
        overall = "warning"
    else:
        overall = "valid"
    validation_summary = TimelineValidationSummary(
        status=overall,
        total_events=len(events),
        valid_events=status_counts["valid"],
        warning_events=status_counts["warning"],
        invalid_events=status_counts["invalid"],
        unverifiable_events=status_counts["unverifiable"],
        issue_counts=issue_counts,
        issues=aggregated_issues,
    )

    return SessionAnalysis(
        validations=validations,
        integrity=integrity,
        validation_summary=validation_summary,
        issues=aggregated_issues,
    )


def event_validation_for(
    analysis: SessionAnalysis, event: EvidenceEvent
) -> EventValidation:
    return analysis.validations.get(
        event.event_id, EventValidation(status="valid", issues=[])
    )


def _short(sha: str | None) -> str:
    return sha[:10] if sha else "—"


def _entry_summary(event: EvidenceEvent) -> str:
    etype = _event_type(event)
    details = event.details or {}
    if etype == EvidenceEventType.SESSION_STARTED:
        return (
            f"Session started on {event.git_branch or 'unknown branch'} at "
            f"{_short(event.commit_sha)}"
        )
    if etype == EvidenceEventType.SESSION_STOPPED:
        return f"Session stopped on {event.git_branch or 'unknown branch'}"
    if etype == EvidenceEventType.BRANCH_CHANGED:
        return f"Branch changed to {event.git_branch or 'unknown branch'}"
    if etype == EvidenceEventType.REPOSITORY_CHANGED:
        return (
            "Repository changed from "
            f"{details.get('previous_repository_identifier', 'unknown')} to "
            f"{details.get('current_repository_identifier', 'unknown')}"
        )
    if etype == EvidenceEventType.COMMIT_CREATED:
        stats = details.get("stats") or {}
        changed = details.get("changed_paths") or []
        suffix = " (truncated)" if details.get("changed_paths_truncated") else ""
        return (
            f"Commit {_short(event.commit_sha)} on {event.git_branch or 'unknown branch'}: "
            f"{len(changed)}{suffix} path(s), "
            f"+{stats.get('insertions', 0)}/-{stats.get('deletions', 0)}"
        )
    if etype == EvidenceEventType.FILE_RENAMED:
        return (
            f"Renamed {event.previous_relative_path} → {event.relative_path}"
            if event.previous_relative_path
            else f"Renamed file {event.relative_path}"
        )
    if etype in _OPERATION_TYPES:
        label = details.get("command_label") or "unknown command"
        kind = "Test" if etype == EvidenceEventType.TEST_RUN else "Build"
        exit_status = details.get("exit_status")
        if details.get("success") is True and exit_status == 0:
            outcome = "passed (exit 0)"
        elif exit_status is not None:
            outcome = f"exited with status {exit_status}"
        else:
            outcome = "outcome unknown"
        return f"{kind} run '{label}': {outcome}"
    labels = {
        EvidenceEventType.FILE_CREATED: "created",
        EvidenceEventType.FILE_MODIFIED: "modified",
        EvidenceEventType.FILE_DELETED: "deleted",
    }
    return f"{labels.get(etype, etype.value)} {event.relative_path}"


def _commit_changed_paths(details: dict[str, Any] | None) -> list[CommitChangedPath]:
    paths: list[CommitChangedPath] = []
    if not details:
        return paths
    for raw in details.get("changed_paths", []) or []:
        if not isinstance(raw, dict):
            continue
        try:
            paths.append(CommitChangedPath.model_validate(raw))
        except Exception:
            continue
    return paths


def _commit_stats(details: dict[str, Any] | None) -> CommitStats | None:
    if not details or not isinstance(details.get("stats"), dict):
        return None
    try:
        return CommitStats.model_validate(details["stats"])
    except Exception:
        return None


def _linked_artifacts(
    db: DbSession | None, session: DevelopmentSession, events: list[EvidenceEvent]
) -> list[LinkedArtifact]:
    if db is None:
        return []
    artifact_ids = {event.artifact_id for event in events if event.artifact_id}
    content_hashes = {event.content_sha256 for event in events if event.content_sha256}
    if not artifact_ids and not content_hashes:
        return []
    matched: dict[str, CodeArtifact] = {}
    if artifact_ids:
        for artifact in db.scalars(
            select(CodeArtifact).where(
                CodeArtifact.owner_id == session.owner_id,
                CodeArtifact.id.in_(artifact_ids),
            )
        ):
            matched[str(artifact.id)] = artifact
    if content_hashes:
        for artifact in db.scalars(
            select(CodeArtifact).where(
                CodeArtifact.owner_id == session.owner_id,
                CodeArtifact.content_hash.in_(content_hashes),
            )
        ):
            matched.setdefault(str(artifact.id), artifact)
    linked: list[LinkedArtifact] = []
    linked_ids = {str(event.artifact_id) for event in events if event.artifact_id}
    for key, artifact in matched.items():
        is_explicit = key in linked_ids
        linked.append(
            LinkedArtifact(
                id=artifact.id,
                passport_id=artifact.passport_id,
                language=artifact.language,
                content_hash=artifact.content_hash,
                authorship_type=artifact.authorship_type,
                link_basis="artifact_id" if is_explicit else "content_hash_match",
                note=(
                    "Linked explicitly by artifact_id; evidence remains supporting "
                    "context only and does not establish authorship."
                    if is_explicit
                    else "An uploaded file hash matches this artifact's content hash; "
                    "matching bytes do not establish human or AI authorship."
                ),
            )
        )
    return linked


def build_session_timeline(
    db: DbSession | None,
    session: DevelopmentSession,
    events: list[EvidenceEvent],
    *,
    event_count: int,
    limit: int,
    offset: int,
) -> SessionTimeline:
    analysis = analyze_session(session, events)
    ordered = sorted(events, key=_sort_key)
    entries = [
        TimelineEntry(
            kind=_TIMELINE_KIND_BY_EVENT.get(_event_type(event), "other"),
            timestamp=ensure_utc(event.occurred_at),
            event_id=event.event_id,
            event_type=_event_type(event),
            summary=_entry_summary(event),
            relative_path=event.relative_path,
            previous_relative_path=event.previous_relative_path,
            commit_sha=event.commit_sha,
            git_branch=event.git_branch,
            validation=event_validation_for(analysis, event),
        )
        for event in ordered
    ]

    commits: list[CommitSummary] = []
    operations: list[OperationSummary] = []
    file_counts = {"created": 0, "modified": 0, "deleted": 0, "renamed": 0}
    file_paths: set[str] = set()
    file_events = 0
    for event in ordered:
        etype = _event_type(event)
        validation = event_validation_for(analysis, event)
        if etype == EvidenceEventType.COMMIT_CREATED and event.commit_sha:
            details = event.details or {}
            commits.append(
                CommitSummary(
                    event_id=event.event_id,
                    commit_sha=event.commit_sha,
                    parent_sha=event.parent_sha,
                    git_branch=event.git_branch,
                    occurred_at=ensure_utc(event.occurred_at),
                    changed_paths=_commit_changed_paths(details),
                    changed_paths_truncated=bool(
                        details.get("changed_paths_truncated", False)
                    ),
                    stats=_commit_stats(details),
                    is_merge=bool(details.get("is_merge", False)),
                    validation=validation,
                )
            )
        elif etype in {
            EvidenceEventType.FILE_CREATED,
            EvidenceEventType.FILE_MODIFIED,
            EvidenceEventType.FILE_DELETED,
            EvidenceEventType.FILE_RENAMED,
        }:
            file_events += 1
            file_paths.add(event.relative_path)
            if event.previous_relative_path:
                file_paths.add(event.previous_relative_path)
            key = etype.value.removeprefix("file_")
            if key in file_counts:
                file_counts[key] += 1
        elif etype in _OPERATION_TYPES:
            details = event.details or {}
            started_raw = details.get("started_at")
            completed_raw = details.get("completed_at")
            try:
                started_at = (
                    datetime.fromisoformat(str(started_raw)) if started_raw else None
                )
                completed_at = (
                    datetime.fromisoformat(str(completed_raw))
                    if completed_raw
                    else None
                )
            except ValueError:
                started_at = None
                completed_at = None
            operations.append(
                OperationSummary(
                    event_id=event.event_id,
                    operation_type="test"
                    if etype == EvidenceEventType.TEST_RUN
                    else "build",
                    command_label=details.get("command_label"),
                    task_id=details.get("task_id"),
                    started_at=started_at,
                    completed_at=completed_at,
                    exit_status=details.get("exit_status"),
                    success=details.get("success") is True,
                    commit_sha=event.commit_sha,
                    git_branch=event.git_branch,
                    source=details.get("source"),
                    validation=validation,
                )
            )

    file_summary = FileActivitySummary(
        total_events=file_events,
        unique_paths=len(file_paths),
        created=file_counts["created"],
        modified=file_counts["modified"],
        deleted=file_counts["deleted"],
        renamed=file_counts["renamed"],
    )

    session_payload = DevelopmentSessionRead.model_validate(session).model_copy(
        update={"event_count": event_count}
    )
    return SessionTimeline(
        session=session_payload,
        entries=entries[offset : offset + limit],
        commits=commits,
        file_activity_summary=file_summary,
        operations=operations,
        linked_artifacts=_linked_artifacts(db, session, events),
        validation=analysis.validation_summary,
        integrity=analysis.integrity,
        total_entries=len(entries),
        limit=limit,
        offset=offset,
    )
