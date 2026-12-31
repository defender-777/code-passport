"""Evidence snapshot construction for the AI Change Verification Scorecard.

The snapshot is a deterministic, JSON-serialisable record of every piece of
evidence the scorecard is allowed to use. It reuses the existing Code Passport
structures (artifacts, development sessions, evidence events, development
passports, review audit records, attestations and server-owned generation
records) and consumes the existing verification pipeline for integrity results.
No signing, hashing or cryptographic verification is reimplemented here.

The snapshot never records a wall-clock timestamp: recency is evaluated from
evidence-internal timestamps only, so the same evidence always produces the
same snapshot digest and the same score.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import (
    ApprovalAuditLog,
    Attestation,
    CodeArtifact,
    CodeAttribution,
    CodeFileRevision,
    DevelopmentPassport,
    DevelopmentSession,
    EvidenceEvent,
    EvidenceEventType,
    GenerationRecord,
    User,
)
from app.services.code_attribution import CONTRIBUTION_TYPES, weakest_provenance
from app.services.evidence_correlation import analyze_session, event_validation_for
from app.services.provenance_verification import build_verification_report

SNAPSHOT_SCHEMA_VERSION = "code-passport.scorecard-evidence-snapshot.v4"

NO_ATTESTATION_REASON = "No attestation is present."
NO_ENVELOPE_REASON = "The stored attestation has no DSSE envelope."
NO_STATEMENT_REASON = "The stored attestation has no in-toto statement."
NO_TRUSTED_KEY_REASON = "No trusted verification key is configured."

_FILE_EVENT_TYPES = frozenset(
    {
        EvidenceEventType.FILE_CREATED.value,
        EvidenceEventType.FILE_MODIFIED.value,
        EvidenceEventType.FILE_DELETED.value,
        EvidenceEventType.FILE_RENAMED.value,
    }
)
_OPERATION_EVENT_TYPES = frozenset(
    {EvidenceEventType.TEST_RUN.value, EvidenceEventType.BUILD_RUN.value}
)
_MAX_PATH_EXAMPLES = 20
_MAX_COMMIT_PATHS = 50


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def snapshot_digest(snapshot: dict[str, Any]) -> str:
    """Stable SHA-256 identity of an evidence snapshot."""

    return hashlib.sha256(canonical_json(snapshot).encode("utf-8")).hexdigest()


def _iso(value: Any) -> str | None:
    """UTC-normalised ISO timestamp so ordering comparisons stay deterministic."""

    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat()
    return str(value)


def _parse_iso(value: Any) -> datetime | None:
    """Return a datetime for ISO strings stored in evidence details."""

    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _sorted_events(events: list[EvidenceEvent]) -> list[EvidenceEvent]:
    return sorted(
        events,
        key=lambda event: (
            event.occurred_at.isoformat() if event.occurred_at else "",
            event.sequence if event.sequence is not None else 1_000_000,
            event.event_id,
        ),
    )


# ---------------------------------------------------------------------------
# Subject resolution
# ---------------------------------------------------------------------------


def _linked_sessions(
    db: Session,
    artifact: CodeArtifact | None,
    passport: DevelopmentPassport | None,
) -> list[DevelopmentSession]:
    """Sessions bound to this contribution by an existing evidence link."""

    session_ids: set[str] = set()
    if passport is not None:
        session_ids.update(str(item) for item in (passport.session_ids or []))
    if artifact is not None:
        referenced = db.scalars(
            select(EvidenceEvent.session_id)
            .where(EvidenceEvent.artifact_id == artifact.id)
            .distinct()
        ).all()
        session_ids.update(str(item) for item in referenced)
    if not session_ids:
        return []
    owner_id = (
        artifact.owner_id
        if artifact is not None and artifact.owner_id is not None
        else (passport.owner_id if passport is not None else None)
    )
    query = select(DevelopmentSession)
    if owner_id is not None:
        # Only the contribution owner's sessions can supply evidence: an
        # account's scorecard must never read another account's sessions.
        query = query.where(DevelopmentSession.owner_id == owner_id)
    sessions = list(db.scalars(query).all())
    selected = [session for session in sessions if str(session.id) in session_ids]
    return sorted(
        selected,
        key=lambda session: (
            session.started_at.isoformat() if session.started_at else "",
            str(session.id),
        ),
    )


def _passport_for_artifact(
    db: Session, artifact: CodeArtifact | None
) -> DevelopmentPassport | None:
    """The development passport bound to this artifact, when one exists."""

    if artifact is None:
        return None
    return db.scalar(
        select(DevelopmentPassport).where(
            DevelopmentPassport.artifact_id == artifact.id
        )
    )


# ---------------------------------------------------------------------------
# Per-session evidence
# ---------------------------------------------------------------------------


def _commit_record(
    event: EvidenceEvent, validation_status: str, artifact_id: str | None
) -> dict[str, Any]:
    details = event.details or {}
    changed_paths = [
        item.get("path")
        for item in details.get("changed_paths") or []
        if isinstance(item, dict) and isinstance(item.get("path"), str)
    ]
    return {
        "event_id": event.event_id,
        "session_id": str(event.session_id),
        "artifact_id": str(event.artifact_id) if event.artifact_id else None,
        "artifact_linked": bool(
            artifact_id is not None
            and event.artifact_id is not None
            and str(event.artifact_id) == artifact_id
        ),
        "commit_sha": event.commit_sha,
        "parent_sha": event.parent_sha,
        "git_branch": event.git_branch,
        "occurred_at": _iso(event.occurred_at),
        "changed_path_count": len(changed_paths),
        "changed_paths": sorted(set(changed_paths))[:_MAX_COMMIT_PATHS],
        "changed_paths_truncated": bool(details.get("changed_paths_truncated")),
        "is_merge": bool(details.get("is_merge")),
        "stats": details.get("stats"),
        "validation_status": validation_status,
    }


def _operation_record(
    event: EvidenceEvent, validation_status: str, artifact_id: str | None
) -> dict[str, Any]:
    details = event.details or {}
    return {
        "event_id": event.event_id,
        "session_id": str(event.session_id),
        "artifact_id": str(event.artifact_id) if event.artifact_id else None,
        "artifact_linked": bool(
            artifact_id is not None
            and event.artifact_id is not None
            and str(event.artifact_id) == artifact_id
        ),
        "operation_type": details.get("operation_type"),
        "command_label": details.get("command_label"),
        "task_id": details.get("task_id"),
        "commit_sha": event.commit_sha,
        "git_branch": event.git_branch,
        "started_at": _iso(_parse_iso(details.get("started_at"))),
        "completed_at": _iso(_parse_iso(details.get("completed_at"))),
        "occurred_at": _iso(event.occurred_at),
        "exit_status": details.get("exit_status"),
        "success": details.get("success") is True,
        "source": details.get("source"),
        "validation_status": validation_status,
    }


def _agent_record(event: EvidenceEvent, validation_status: str) -> dict[str, Any]:
    details = event.details or {}
    return {
        "event_id": event.event_id,
        "session_id": str(event.session_id),
        "artifact_id": str(event.artifact_id) if event.artifact_id else None,
        "agent_name": details.get("agent_name"),
        "agent_version": details.get("agent_version"),
        "agent_session_id": details.get("agent_session_id"),
        "model_id": details.get("model_id"),
        "event_kind": details.get("event_kind"),
        "classification": details.get("classification"),
        "affected_paths": sorted(details.get("affected_paths") or []),
        "prompt_hash": details.get("prompt_hash"),
        "response_hash": details.get("response_hash"),
        "evidence_source": event.evidence_source,
        "occurred_at": _iso(event.occurred_at),
        "validation_status": validation_status,
    }


def _event_file_paths(event: EvidenceEvent) -> list[str]:
    return [
        path for path in (event.relative_path, event.previous_relative_path) if path
    ]


def _append_event_record(
    buckets: dict[str, Any],
    event: EvidenceEvent,
    validation_status: str,
    artifact_id: str | None,
) -> None:
    """Route one evidence event into the bucket its event type belongs to."""

    if event.event_type in _FILE_EVENT_TYPES:
        buckets["file_paths"].update(_event_file_paths(event))
        if artifact_id is not None and str(event.artifact_id) == artifact_id:
            buckets["artifact_linked_paths"].update(_event_file_paths(event))
        return
    if event.event_type == EvidenceEventType.COMMIT_CREATED.value:
        buckets["commits"].append(_commit_record(event, validation_status, artifact_id))
        return
    if event.event_type in _OPERATION_EVENT_TYPES:
        target = (
            "test_runs"
            if event.event_type == EvidenceEventType.TEST_RUN.value
            else "build_runs"
        )
        buckets[target].append(_operation_record(event, validation_status, artifact_id))
        return
    if event.event_type == EvidenceEventType.AGENT_ACTIVITY.value:
        buckets["agent_events"].append(_agent_record(event, validation_status))


def _collect_session_events(
    events: list[EvidenceEvent], analysis: Any, artifact_id: str | None
) -> dict[str, Any]:
    buckets: dict[str, Any] = {
        "commits": [],
        "test_runs": [],
        "build_runs": [],
        "agent_events": [],
        "file_paths": set(),
        "artifact_linked_paths": set(),
        "artifact_linked_event_ids": [],
    }
    for event in events:
        if event.artifact_id is not None:
            buckets["artifact_linked_event_ids"].append(event.event_id)
        _append_event_record(
            buckets,
            event,
            event_validation_for(analysis, event).status,
            artifact_id,
        )
    return buckets


def _integrity_payload(analysis: Any) -> dict[str, Any]:
    integrity = analysis.integrity
    validation = analysis.validation_summary
    return {
        "integrity": {
            "status": integrity.status if integrity else "unknown",
            "verified_events": integrity.verified_events if integrity else 0,
            "unverifiable_events": integrity.unverifiable_events if integrity else 0,
            "tampered_events": integrity.tampered_events if integrity else 0,
            "missing_sequences": list(integrity.missing_sequences) if integrity else [],
        },
        "validation": {
            "status": validation.status if validation else "unknown",
            "total_events": validation.total_events if validation else 0,
            "valid_events": validation.valid_events if validation else 0,
            "invalid_events": validation.invalid_events if validation else 0,
            "unverifiable_events": validation.unverifiable_events if validation else 0,
        },
    }


def _correlation_payload(report: dict[str, Any]) -> dict[str, Any]:
    counts = report["counts"]
    correlation = report["correlation"]
    return {
        "commit_paths": counts["commit_paths"],
        "observed_file_paths": counts["observed_file_paths"],
        "unmatched_commit_paths": counts["unmatched_commit_paths"],
        "uncommitted_activity_paths": counts["uncommitted_activity_paths"],
        "unmatched_examples": correlation["unmatched_commit_paths"][
            :_MAX_PATH_EXAMPLES
        ],
        "path_lists_truncated": correlation["path_lists_truncated"],
    }


def _session_snapshot(
    db: Session, session: DevelopmentSession, artifact_id: str | None = None
) -> dict[str, Any]:
    events = _sorted_events(
        list(
            db.scalars(
                select(EvidenceEvent).where(EvidenceEvent.session_id == session.id)
            ).all()
        )
    )
    analysis = analyze_session(session, events)
    report = build_verification_report(session, events)
    buckets = _collect_session_events(events, analysis, artifact_id)
    file_paths = sorted(buckets["file_paths"])
    return {
        "session_id": str(session.id),
        "repository_identifier": session.repository_identifier,
        "git_branch": session.git_branch,
        "status": session.status,
        "started_at": _iso(session.started_at),
        "ended_at": _iso(session.ended_at),
        "start_commit_sha": session.start_commit_sha,
        "end_commit_sha": session.end_commit_sha,
        "event_count": len(events),
        "artifact_linked_event_ids": sorted(buckets["artifact_linked_event_ids"]),
        "observed_file_paths": file_paths[:_MAX_PATH_EXAMPLES],
        "observed_file_path_count": len(file_paths),
        "artifact_linked_paths": sorted(buckets["artifact_linked_paths"])[
            :_MAX_PATH_EXAMPLES
        ],
        **_integrity_payload(analysis),
        "verification_status": report.get("verification_status"),
        "findings": [
            {
                "code": finding["code"],
                "severity": finding["severity"],
                "message": finding["message"],
            }
            for finding in report.get("findings", [])
        ],
        "correlation": _correlation_payload(report),
        "commits": buckets["commits"],
        "test_runs": buckets["test_runs"],
        "build_runs": buckets["build_runs"],
        "agent_events": buckets["agent_events"],
    }


# ---------------------------------------------------------------------------
# Review, generation and attestation evidence
# ---------------------------------------------------------------------------


def _review_snapshot(db: Session, artifact: CodeArtifact | None) -> dict[str, Any]:
    if artifact is None:
        return {
            "approval_status": None,
            "decision": None,
            "reviewer": None,
            "reviewer_id": None,
            "reason": None,
            "decided_at": None,
            "artifact_owner_id": None,
        }
    record = db.scalar(
        select(ApprovalAuditLog)
        .where(ApprovalAuditLog.artifact_id == artifact.id)
        .order_by(ApprovalAuditLog.created_at.desc())
    )
    reviewer = None
    if record is not None:
        user = db.get(User, record.reviewer_id)
        if user is not None:
            reviewer = {
                "id": str(user.id),
                "role": user.role,
                "is_active": bool(user.is_active),
            }
    return {
        "approval_status": artifact.approval_status,
        "decision": record.decision if record else None,
        "reviewer": reviewer,
        "reviewer_id": str(record.reviewer_id) if record else None,
        "reason": record.reason if record else None,
        "decided_at": _iso(record.created_at) if record else None,
        "artifact_owner_id": str(artifact.owner_id) if artifact.owner_id else None,
    }


def _generation_snapshot(
    db: Session, artifact: CodeArtifact | None
) -> dict[str, Any] | None:
    """Server-owned generation record, when the artifact references one."""

    if artifact is None or artifact.generation_record_id is None:
        return None
    record = db.get(GenerationRecord, artifact.generation_record_id)
    if record is None:
        return {
            "present": False,
            "generation_id": str(artifact.generation_record_id),
            "note": "The referenced generation record is no longer available.",
        }
    return {
        "present": True,
        "generation_id": str(record.id),
        "owner_matches_artifact": record.owner_id == artifact.owner_id,
        "ai_model": record.ai_model,
        "requested_model": record.requested_model,
        "provider": record.provider,
        "provider_response_id": record.provider_response_id,
        "generation_timestamp": record.generation_timestamp,
        "prompt_hash": record.prompt_hash,
        "content_hash": record.content_hash,
        "content_hash_matches_artifact": record.content_hash == artifact.content_hash,
        "attribution_type": "provider_reported",
    }


def _statement_evidence(statement: dict[str, Any]) -> dict[str, Any]:
    subject = (statement.get("subject") or [{}])[0]
    predicate = statement.get("predicate") or {}
    approval = predicate.get("approval") or {}
    metadata = predicate.get("artifactMetadata") or {}
    ai_model = predicate.get("aiModel") or {}
    return {
        "statement_subject_digest": (subject.get("digest") or {}).get("sha256"),
        "statement_subject_name": subject.get("name"),
        "statement_approval": {
            "required": approval.get("required"),
            "approved": approval.get("approved"),
            "status": approval.get("status"),
        },
        "statement_authorship": predicate.get("authorship"),
        "statement_git_binding_status": (metadata.get("git_binding") or {}).get(
            "status"
        ),
        "statement_model": {
            "used": ai_model.get("used"),
            "model": ai_model.get("model"),
            "requested_model": ai_model.get("requestedModel"),
            "provider": ai_model.get("provider"),
            "attribution_type": ai_model.get("attributionType"),
        },
    }


def _rekor_fields(attestation: Attestation) -> dict[str, Any]:
    proof = attestation.rekor_inclusion_proof
    proof = proof if isinstance(proof, dict) else None
    return {
        "uuid": attestation.rekor_uuid,
        "log_index": attestation.rekor_log_index,
        "integrated_time": attestation.rekor_integrated_time,
        "log_id": attestation.rekor_log_id,
        "entry_url": attestation.rekor_entry_url,
        "verified": bool(attestation.rekor_verified),
        "status": attestation.rekor_status,
        "inclusion_proof_present": proof is not None,
        "inclusion_proof_status": proof.get("status") if proof else None,
        "verification_error": proof.get("verification_error") if proof else None,
    }


def _attestation_snapshot(
    db: Session, artifact: CodeArtifact | None
) -> tuple[dict[str, Any] | None, Attestation | None]:
    if artifact is None:
        return None, None
    attestation = db.scalar(
        select(Attestation)
        .where(Attestation.artifact_id == artifact.id)
        .order_by(Attestation.created_at.asc())
    )
    if attestation is None:
        return None, None
    envelope = attestation.dsse_envelope or {}
    payload = {
        "id": str(attestation.id),
        "predicate_type": attestation.predicate_type,
        "created_at": _iso(attestation.created_at),
        "dsse_envelope_present": bool(envelope),
        "dsse_payload_type": envelope.get("payloadType"),
        "dsse_signature_count": len(envelope.get("signatures") or []),
        "dsse_envelope_digest": hashlib.sha256(
            canonical_json(envelope).encode("utf-8")
        ).hexdigest(),
        **_statement_evidence(attestation.statement or {}),
        "rekor": _rekor_fields(attestation),
    }
    return payload, attestation


# ---------------------------------------------------------------------------
# Integrity verification (consumed from the existing pipeline)
# ---------------------------------------------------------------------------


def _content_hash_result(artifact: CodeArtifact) -> dict[str, Any]:
    recomputed = hashlib.sha256(artifact.source_code.encode("utf-8")).hexdigest()
    return {
        "status": "valid" if recomputed == artifact.content_hash else "invalid",
        "stored": artifact.content_hash,
        "recomputed": recomputed,
    }


def _dsse_result(attestation: Attestation | None) -> dict[str, Any]:
    """Consume the existing DSSE verifier; never reimplement signature checks."""

    if attestation is None:
        return {"status": "unavailable", "reason": NO_ATTESTATION_REASON}
    from crypto.dsse import verify_envelope
    from crypto.keys import KeyConfigError, load_public_key

    try:
        public_key = load_public_key()
    except KeyConfigError as exc:
        return {"status": "unavailable", "reason": f"{NO_TRUSTED_KEY_REASON}: {exc}"}
    envelope = attestation.dsse_envelope
    if not isinstance(envelope, dict):
        return {"status": "unavailable", "reason": NO_ENVELOPE_REASON}
    verification = verify_envelope(envelope, public_key, verify_statement=True)
    if verification.get("valid"):
        return {
            "status": "verified",
            "signer_key_id": verification.get("signer_key_id"),
        }
    return {"status": "invalid", "error": verification.get("error")}


def _statement_result(
    attestation: Attestation | None, artifact: CodeArtifact
) -> dict[str, Any]:
    """Consume the existing in-toto statement validator."""

    if attestation is None:
        return {"status": "unavailable", "reason": NO_ATTESTATION_REASON}
    from crypto.intoto import StatementError, validate_statement

    statement = attestation.statement
    if not isinstance(statement, dict):
        return {"status": "unavailable", "reason": NO_STATEMENT_REASON}
    try:
        validate_statement(statement)
    except (StatementError, TypeError) as exc:
        return {"status": "invalid", "error": str(exc)}
    digest = statement["subject"][0]["digest"]["sha256"]
    return {
        "status": "valid" if digest == artifact.content_hash else "unbound",
        "subject_digest": digest,
    }


def _rekor_snapshot(attestation: Attestation | None) -> dict[str, Any]:
    """Consume stored transparency evidence; re-verify offline when possible."""

    if attestation is None:
        return {"status": "unavailable", "reason": NO_ATTESTATION_REASON}
    proof = attestation.rekor_inclusion_proof
    proof = proof if isinstance(proof, dict) else None
    payload: dict[str, Any] = {
        "status": attestation.rekor_status,
        "verified": bool(attestation.rekor_verified),
        "uuid": attestation.rekor_uuid,
        "log_index": attestation.rekor_log_index,
        "entry_url": attestation.rekor_entry_url,
        "error": proof.get("verification_error") if proof else None,
        "offline_reverification": None,
    }
    settings = get_settings()
    if not (
        proof is not None
        and isinstance(proof.get("canonicalized_entry_b64"), str)
        and settings.rekor_public_key
    ):
        return payload
    import base64

    from crypto.rekor_proof import verify_rekor_inclusion

    try:
        verify_rekor_inclusion(
            canonicalized_entry=base64.b64decode(
                proof["canonicalized_entry_b64"], validate=True
            ),
            inclusion_proof=proof,
            trusted_log_public_key_pem=settings.rekor_public_key,
            expected_origin=settings.rekor_origin,
        )
        payload["offline_reverification"] = "inclusion_verified"
    except (ValueError, TypeError) as exc:  # RekorProofError derives from ValueError
        payload["offline_reverification"] = "invalid"
        payload["error"] = str(exc)
    return payload


def _integrity_snapshot(
    artifact: CodeArtifact | None, attestation_row: Attestation | None
) -> dict[str, Any]:
    """Consume the existing verification pipeline. Nothing is reimplemented."""

    if artifact is None:
        return {
            "content_hash": {
                "status": "unavailable",
                "stored": None,
                "recomputed": None,
            },
            "dsse": {"status": "unavailable", "reason": NO_ATTESTATION_REASON},
            "statement": {"status": "unavailable", "reason": NO_ATTESTATION_REASON},
            "rekor": {"status": "unavailable", "reason": NO_ATTESTATION_REASON},
        }
    result: dict[str, Any] = {
        "content_hash": _content_hash_result(artifact),
        "dsse": {"status": "unavailable", "reason": NO_ATTESTATION_REASON},
        "statement": {"status": "unavailable", "reason": NO_ATTESTATION_REASON},
        "rekor": {"status": "unavailable", "reason": NO_ATTESTATION_REASON},
    }
    if attestation_row is None:
        return result
    try:
        result["dsse"] = _dsse_result(attestation_row)
        result["statement"] = _statement_result(attestation_row, artifact)
    except Exception as exc:  # noqa: BLE001 - verification must never break scoring
        result["dsse"] = {"status": "unavailable", "reason": str(exc)}
    result["rekor"] = _rekor_snapshot(attestation_row)
    return result


# ---------------------------------------------------------------------------
# Snapshot assembly
# ---------------------------------------------------------------------------


def _artifact_payload(artifact: CodeArtifact | None) -> dict[str, Any] | None:
    if artifact is None:
        return None
    return {
        "id": str(artifact.id),
        "passport_id": artifact.passport_id,
        "owner_id": str(artifact.owner_id) if artifact.owner_id else None,
        "language": artifact.language,
        "authorship_type": artifact.authorship_type,
        "content_hash": artifact.content_hash,
        "prompt_hash": artifact.prompt_hash,
        "ai_model": artifact.ai_model,
        "generation_record_id": (
            str(artifact.generation_record_id)
            if artifact.generation_record_id
            else None
        ),
        "approval_status": artifact.approval_status,
        "risk_class": artifact.risk_class,
        "created_at": _iso(artifact.created_at),
    }


def _passport_payload(
    passport: DevelopmentPassport | None,
) -> dict[str, Any] | None:
    if passport is None:
        return None
    return {
        "id": str(passport.id),
        "passport_id": passport.passport_id,
        "title": passport.title,
        "repository_identifier": passport.repository_identifier,
        "session_ids": sorted(str(item) for item in (passport.session_ids or [])),
        "evidence_digest": passport.evidence_digest,
        "event_count": passport.event_count,
        "commit_count": passport.commit_count,
        "agent_event_count": passport.agent_event_count,
        "attribution_classification": passport.attribution_classification,
        "artifact_id": str(passport.artifact_id) if passport.artifact_id else None,
        "submitted_at": _iso(passport.submitted_at),
    }


def _subject_payload(
    artifact: CodeArtifact | None, passport: DevelopmentPassport | None
) -> dict[str, Any]:
    if artifact is not None:
        return {
            "type": "artifact",
            "id": str(artifact.id),
            "passport_id": artifact.passport_id,
        }
    return {
        "type": "development_passport",
        "id": str(passport.id),  # type: ignore[union-attr]
        "passport_id": passport.passport_id,  # type: ignore[union-attr]
    }


# ---------------------------------------------------------------------------
# Human-AI line attribution evidence (attribution revisions, regions, lineage)
# ---------------------------------------------------------------------------


def _empty_line_attribution(repository_identifier: str | None) -> dict[str, Any]:
    return {
        "present": False,
        "repository_identifier": repository_identifier,
        "file_count": 0,
        "total_lines": 0,
        "attributed_lines": 0,
        "unknown_lines": 0,
        "classification": "unknown",
        "provenance": "unknown",
        "contribution_lines": {name: 0 for name in CONTRIBUTION_TYPES},
        "contribution_provenance": {},
        "provenance_counts": {},
        "human_confirmed_lines": 0,
        "evidence_event_ids": [],
        "model_identifiers": [],
        "files": [],
    }


def _file_classification(counts: dict[str, int]) -> str:
    human = counts["human_written"] + counts["human_modified"]
    ai = counts["ai_generated"]
    if counts["collaborative"] or (human and ai):
        return "collaborative"
    if ai:
        return "ai_generated"
    if human:
        return "human_written"
    return "unknown"


def _line_attribution_snapshot(
    db: Session,
    sessions: list[DevelopmentSession],
    artifact: CodeArtifact | None,
    passport: DevelopmentPassport | None,
) -> dict[str, Any]:
    """Line-level attribution evidence recorded for this contribution.

    Only the contribution owner's hash-only attribution records are read, and
    only revisions that belong to this contribution (its linked sessions, or
    its development passport repository) are included. The summary keeps each
    provenance tier separate and never promotes one tier into another.
    """

    owner_id = (
        artifact.owner_id
        if artifact is not None and artifact.owner_id is not None
        else (passport.owner_id if passport is not None else None)
    )
    repository_identifier = (
        passport.repository_identifier if passport is not None else None
    )
    if repository_identifier is None:
        repositories = {s.repository_identifier for s in sessions}
        if len(repositories) == 1:
            repository_identifier = next(iter(repositories))
    empty = _empty_line_attribution(repository_identifier)
    if owner_id is None:
        return empty
    session_ids = {session.id for session in sessions}
    if not session_ids and repository_identifier is None:
        return empty

    query = select(CodeFileRevision).where(CodeFileRevision.owner_id == owner_id)
    if repository_identifier is not None:
        query = query.where(
            CodeFileRevision.repository_identifier == repository_identifier
        )
    revisions = list(
        db.scalars(
            query.order_by(
                CodeFileRevision.created_at.desc(), CodeFileRevision.id.desc()
            )
        ).all()
    )
    latest: dict[tuple[str, str], CodeFileRevision] = {}
    for revision in revisions:
        if session_ids and revision.session_id not in session_ids:
            # Without a link to this contribution's sessions the revision is
            # unrelated work in the same repository.
            continue
        latest.setdefault(
            (revision.repository_identifier, revision.relative_path), revision
        )
    if not latest:
        return empty

    revision_ids = [revision.id for revision in latest.values()]
    rows = list(
        db.scalars(
            select(CodeAttribution).where(
                CodeAttribution.owner_id == owner_id,
                CodeAttribution.revision_id.in_(revision_ids),
            )
        ).all()
    )
    rows_by_revision: dict[Any, list[CodeAttribution]] = {}
    for row in rows:
        rows_by_revision.setdefault(row.revision_id, []).append(row)

    contribution_lines = {name: 0 for name in CONTRIBUTION_TYPES}
    contribution_provenance: dict[str, dict[str, int]] = {}
    provenance_counts: dict[str, int] = {}
    evidence_event_ids: set[str] = set()
    model_identifiers: set[str] = set()
    files: list[dict[str, Any]] = []
    total_lines = 0
    attributed_lines = 0
    human_confirmed_lines = 0
    attributed_provenances: list[str] = []

    for key in sorted(latest):
        revision = latest[key]
        file_rows = rows_by_revision.get(revision.id, [])
        counts = {name: 0 for name in CONTRIBUTION_TYPES}
        file_evidence: set[str] = set()
        file_lines = 0
        for row in file_rows:
            lines = row.end_line - row.start_line + 1
            if lines <= 0:
                continue
            file_lines += lines
            counts[row.contribution_type] = counts.get(row.contribution_type, 0) + lines
            contribution_lines[row.contribution_type] = (
                contribution_lines.get(row.contribution_type, 0) + lines
            )
            tier = contribution_provenance.setdefault(row.contribution_type, {})
            tier[row.provenance] = tier.get(row.provenance, 0) + lines
            provenance_counts[row.provenance] = (
                provenance_counts.get(row.provenance, 0) + lines
            )
            for event_id in row.evidence_event_ids or []:
                evidence_event_ids.add(str(event_id))
                file_evidence.add(str(event_id))
            if row.model_identifier:
                model_identifiers.add(str(row.model_identifier))
            if row.contribution_type != "unknown":
                attributed_provenances.append(row.provenance)
                if (
                    row.contribution_type in {"human_written", "human_modified"}
                    and row.provenance == "user_confirmed"
                ):
                    human_confirmed_lines += lines
        attributed_rows = [
            row for row in file_rows if row.contribution_type != "unknown"
        ]
        file_provenance = (
            weakest_provenance(*(row.provenance for row in attributed_rows))
            if attributed_rows
            else "unknown"
        )
        total_lines += file_lines
        attributed_lines += file_lines - counts["unknown"]
        files.append(
            {
                "repository_identifier": revision.repository_identifier,
                "relative_path": revision.relative_path,
                "revision_label": revision.revision_label,
                "commit_sha": revision.commit_sha,
                "line_count": len(revision.line_hashes or []),
                "classification": _file_classification(counts),
                "provenance": file_provenance,
                "contribution_lines": counts,
                "evidence_event_ids": sorted(file_evidence),
            }
        )

    classification = _file_classification(contribution_lines)
    line_provenance = (
        weakest_provenance(*attributed_provenances)
        if attributed_provenances
        else "unknown"
    )
    return {
        "present": bool(files),
        "repository_identifier": repository_identifier,
        "file_count": len(files),
        "total_lines": total_lines,
        "attributed_lines": attributed_lines,
        "unknown_lines": total_lines - attributed_lines,
        "classification": classification,
        "provenance": line_provenance,
        "contribution_lines": contribution_lines,
        "contribution_provenance": {
            name: dict(sorted(tiers.items()))
            for name, tiers in sorted(contribution_provenance.items())
        },
        "provenance_counts": dict(sorted(provenance_counts.items())),
        "human_confirmed_lines": human_confirmed_lines,
        "evidence_event_ids": sorted(evidence_event_ids),
        "model_identifiers": sorted(model_identifiers),
        "files": files,
    }


def build_snapshot(
    db: Session,
    *,
    artifact: CodeArtifact | None = None,
    development_passport: DevelopmentPassport | None = None,
) -> dict[str, Any]:
    """Build the deterministic evidence snapshot for one contribution."""

    if artifact is None and development_passport is None:
        raise ValueError("An artifact or development passport is required")

    if artifact is None and development_passport is not None:
        if development_passport.artifact_id is not None:
            artifact = db.get(CodeArtifact, development_passport.artifact_id)
    elif artifact is not None and development_passport is None:
        # An artifact submitted from a development passport keeps its passport
        # evidence; the passport is the existing binding between the two.
        development_passport = _passport_for_artifact(db, artifact)

    sessions = _linked_sessions(db, artifact, development_passport)
    attestation, attestation_row = _attestation_snapshot(db, artifact)
    artifact_id = str(artifact.id) if artifact is not None else None
    line_attribution = _line_attribution_snapshot(
        db, sessions, artifact, development_passport
    )

    return {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "subject": _subject_payload(artifact, development_passport),
        "artifact": _artifact_payload(artifact),
        "development_passport": _passport_payload(development_passport),
        "sessions": [
            _session_snapshot(db, session, artifact_id) for session in sessions
        ],
        "generation_record": _generation_snapshot(db, artifact),
        "review": _review_snapshot(db, artifact),
        "attestation": attestation,
        "integrity_verification": _integrity_snapshot(artifact, attestation_row),
        "line_attribution": line_attribution,
    }
