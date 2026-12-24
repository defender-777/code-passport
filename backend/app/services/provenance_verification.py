"""Evidence-first provenance verification reports for development sessions.

The report validates integrity and correlates recorded file activity with commit
metadata. It deliberately does not infer authorship or treat IDE/agent activity
as proof of who wrote code.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from app.models import DevelopmentSession, EvidenceEvent, EvidenceEventType
from app.services.evidence_correlation import analyze_session


_FILE_EVENTS = {
    EvidenceEventType.FILE_CREATED.value,
    EvidenceEventType.FILE_MODIFIED.value,
    EvidenceEventType.FILE_DELETED.value,
    EvidenceEventType.FILE_RENAMED.value,
}


def build_verification_report(
    session: DevelopmentSession, events: list[EvidenceEvent]
) -> dict[str, Any]:
    """Build a deterministic, explainable verification summary for one session."""
    analysis = analyze_session(session, events)
    findings: list[dict[str, str]] = []

    def add(code: str, severity: str, message: str) -> None:
        if any(item["code"] == code for item in findings):
            return
        findings.append({"code": code, "severity": severity, "message": message})

    integrity = analysis.integrity
    validation = analysis.validation_summary
    if integrity is None or validation is None:
        add(
            "analysis_unavailable", "error", "Evidence analysis could not be completed."
        )
    else:
        if integrity.status != "valid":
            add(
                "integrity_not_fully_verified",
                "error" if integrity.status in {"tampered", "broken"} else "warning",
                f"Evidence-chain integrity status is {integrity.status}.",
            )
        for issue in integrity.issues:
            add(issue.code, issue.severity, issue.message)
        if validation.invalid_events:
            add(
                "invalid_events_present",
                "error",
                f"{validation.invalid_events} event(s) failed validation.",
            )
        if validation.unverifiable_events:
            add(
                "unverifiable_events_present",
                "warning",
                f"{validation.unverifiable_events} event(s) cannot be fully verified.",
            )
        # Preserve all correlation findings from the underlying validator. Without
        # this, warning-level issues (for example duplicate commits or missing
        # commit references) could be hidden behind an "evidence_consistent" result.
        for issue in validation.issues:
            add(issue.code, issue.severity, issue.message)

    commit_events = [
        event
        for event in events
        if event.event_type == EvidenceEventType.COMMIT_CREATED.value
    ]
    file_events = [event for event in events if event.event_type in _FILE_EVENTS]
    commit_paths: set[str] = set()
    truncated_commits = 0
    for event in commit_events:
        details = event.details or {}
        if details.get("changed_paths_truncated") is True:
            truncated_commits += 1
        for item in details.get("changed_paths", []) or []:
            if isinstance(item, dict) and isinstance(item.get("path"), str):
                commit_paths.add(item["path"])
            if isinstance(item, dict) and isinstance(item.get("previous_path"), str):
                commit_paths.add(item["previous_path"])

    observed_paths = {
        path
        for event in file_events
        for path in (event.relative_path, event.previous_relative_path)
        if path
    }
    unmatched_commit_paths = sorted(commit_paths - observed_paths)
    uncommitted_activity_paths = sorted(observed_paths - commit_paths)

    if truncated_commits:
        add(
            "commit_path_metadata_truncated",
            "warning",
            f"Changed-path metadata was truncated for {truncated_commits} commit(s).",
        )
    if unmatched_commit_paths:
        add(
            "commit_paths_without_session_activity",
            "warning",
            f"{len(unmatched_commit_paths)} committed path(s) have no matching IDE file event.",
        )
    if uncommitted_activity_paths:
        add(
            "session_activity_not_in_commit_metadata",
            "info",
            f"{len(uncommitted_activity_paths)} observed path(s) are not present in recorded commit metadata.",
        )
    if not commit_events:
        add(
            "no_commit_evidence",
            "warning",
            "No commit-created evidence was recorded for this session.",
        )

    event_types = Counter(event.event_type for event in events)
    if not events:
        add(
            "no_evidence",
            "warning",
            "No evidence events were recorded for this session.",
        )

    # Evidence can support integrity and chronology checks, but does not establish
    # authorship. A stronger conclusion requires independently trusted evidence.
    return {
        "session_id": str(session.id),
        "repository_identifier": session.repository_identifier,
        "session_status": session.status,
        "attribution": "INCONCLUSIVE",
        "verification_status": (
            "invalid"
            if any(item["severity"] == "error" for item in findings)
            else "review_required"
            if findings
            else "evidence_consistent"
        ),
        "integrity": integrity.model_dump(mode="json") if integrity else None,
        "validation": validation.model_dump(mode="json") if validation else None,
        "counts": {
            "total_events": len(events),
            "commit_events": len(commit_events),
            "file_events": len(file_events),
            "test_events": event_types[EvidenceEventType.TEST_RUN.value],
            "build_events": event_types[EvidenceEventType.BUILD_RUN.value],
            "commit_paths": len(commit_paths),
            "observed_file_paths": len(observed_paths),
            "unmatched_commit_paths": len(unmatched_commit_paths),
            "uncommitted_activity_paths": len(uncommitted_activity_paths),
        },
        "correlation": {
            "unmatched_commit_paths": unmatched_commit_paths[:100],
            "uncommitted_activity_paths": uncommitted_activity_paths[:100],
            "path_lists_truncated": (
                len(unmatched_commit_paths) > 100
                or len(uncommitted_activity_paths) > 100
            ),
        },
        "findings": findings,
        "limitations": [
            "IDE activity and Git commits are supporting evidence, not proof of authorship.",
            "A valid hash chain proves recorded-event integrity, not the truth of every client-reported event.",
            "Provider or agent identifiers do not independently establish a real-world identity.",
            "Attribution remains INCONCLUSIVE until independently trusted evidence supports a stronger conclusion.",
        ],
        "review_required": True,
        "signing_allowed": False,
    }
