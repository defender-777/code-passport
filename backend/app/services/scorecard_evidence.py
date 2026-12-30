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
    DevelopmentPassport,
    DevelopmentSession,
    EvidenceEvent,
    EvidenceEventType,
    GenerationRecord,
    User,
)
from app.services.evidence_correlation import analyze_session, event_validation_for
from app.services.provenance_verification import build_verification_report

SNAPSHOT_SCHEMA_VERSION = "code-passport.scorecard-evidence-snapshot.v1"

_FILE_EVENT_TYPES = {
    EvidenceEventType.FILE_CREATED.value,
    EvidenceEventType.FILE_MODIFIED.value,
    EvidenceEventType.FILE_DELETED.value,
    EvidenceEventType.FILE_RENAMED.value,
}
_MAX_PATH_EXAMPLES = 20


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


def _sorted_events(events: list[EvidenceEvent]) -> list[EvidenceEvent]:
    return sorted(
        events,
        key=lambda event: (
            event.occurred_at.isoformat() if event.occurred_at else "",
            event.sequence if event.sequence is not None else 1_000_000,
            event.event_id,
        ),
    )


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
    sessions = list(db.scalars(select(DevelopmentSession)).all())
    selected = [session for session in sessions if str(session.id) in session_ids]
    return sorted(
        selected,
        key=lambda session: (
            session.started_at.isoformat() if session.started_at else "",
            str(session.id),
        ),
    )


def _session_snapshot(db: Session, session: DevelopmentSession) -> dict[str, Any]:
    events = _sorted_events(
        list(
            db.scalars(
                select(EvidenceEvent).where(EvidenceEvent.session_id == session.id)
            ).all()
        )
    )
    analysis = analyze_session(session, events)
    report = build_verification_report(session, events)
    integrity = analysis.integrity
    validation = analysis.validation_summary

    commits: list[dict[str, Any]] = []
    test_runs: list[dict[str, Any]] = []
    build_runs: list[dict[str, Any]] = []
    agent_events: list[dict[str, Any]] = []
    file_paths: set[str] = set()
    artifact_linked_events: list[str] = []

    for event in events:
        details = event.details or {}
        validation_status = event_validation_for(analysis, event).status
        if event.artifact_id is not None:
            artifact_linked_events.append(event.event_id)
        if event.event_type in _FILE_EVENT_TYPES:
            for path in (event.relative_path, event.previous_relative_path):
                if path:
                    file_paths.add(path)
        elif event.event_type == EvidenceEventType.COMMIT_CREATED.value:
            changed_paths = details.get("changed_paths") or []
            commits.append(
                {
                    "event_id": event.event_id,
                    "session_id": str(session.id),
                    "commit_sha": event.commit_sha,
                    "parent_sha": event.parent_sha,
                    "git_branch": event.git_branch,
                    "occurred_at": _iso(event.occurred_at),
                    "changed_path_count": len(changed_paths),
                    "changed_paths_truncated": bool(
                        details.get("changed_paths_truncated")
                    ),
                    "is_merge": bool(details.get("is_merge")),
                    "stats": details.get("stats"),
                    "validation_status": validation_status,
                }
            )
        elif event.event_type in {
            EvidenceEventType.TEST_RUN.value,
            EvidenceEventType.BUILD_RUN.value,
        }:
            record = {
                "event_id": event.event_id,
                "session_id": str(session.id),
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
            if event.event_type == EvidenceEventType.TEST_RUN.value:
                test_runs.append(record)
            else:
                build_runs.append(record)
        elif event.event_type == EvidenceEventType.AGENT_ACTIVITY.value:
            agent_events.append(
                {
                    "event_id": event.event_id,
                    "session_id": str(session.id),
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
            )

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
        "artifact_linked_event_ids": sorted(artifact_linked_events),
        "observed_file_paths": sorted(file_paths)[:_MAX_PATH_EXAMPLES],
        "observed_file_path_count": len(file_paths),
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
        "verification_status": report.get("verification_status"),
        "findings": [
            {
                "code": finding["code"],
                "severity": finding["severity"],
                "message": finding["message"],
            }
            for finding in report.get("findings", [])
        ],
        "correlation": {
            "commit_paths": report["counts"]["commit_paths"],
            "observed_file_paths": report["counts"]["observed_file_paths"],
            "unmatched_commit_paths": report["counts"]["unmatched_commit_paths"],
            "uncommitted_activity_paths": report["counts"][
                "uncommitted_activity_paths"
            ],
            "unmatched_examples": report["correlation"]["unmatched_commit_paths"][
                :_MAX_PATH_EXAMPLES
            ],
            "path_lists_truncated": report["correlation"]["path_lists_truncated"],
        },
        "commits": commits,
        "test_runs": test_runs,
        "build_runs": build_runs,
        "agent_events": agent_events,
    }


def _parse_iso(value: Any) -> datetime | None:
    """Return a datetime for ISO strings stored in evidence details."""

    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _review_snapshot(db: Session, artifact: CodeArtifact | None) -> dict[str, Any]:
    if artifact is None:
        return {
            "approval_status": None,
            "decision": None,
            "reviewer": None,
            "reason": None,
            "decided_at": None,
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
    statement = attestation.statement or {}
    subject = (statement.get("subject") or [{}])[0]
    predicate = statement.get("predicate") or {}
    approval = predicate.get("approval") or {}
    metadata = predicate.get("artifactMetadata") or {}
    ai_model = predicate.get("aiModel") or {}
    envelope = attestation.dsse_envelope or {}
    return {
        "id": str(attestation.id),
        "predicate_type": attestation.predicate_type,
        "created_at": _iso(attestation.created_at),
        "dsse_envelope_present": bool(envelope),
        "dsse_payload_type": envelope.get("payloadType"),
        "dsse_signature_count": len(envelope.get("signatures") or []),
        "dsse_envelope_digest": hashlib.sha256(
            canonical_json(envelope).encode("utf-8")
        ).hexdigest(),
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
        "rekor": {
            "uuid": attestation.rekor_uuid,
            "log_index": attestation.rekor_log_index,
            "integrated_time": attestation.rekor_integrated_time,
            "log_id": attestation.rekor_log_id,
            "entry_url": attestation.rekor_entry_url,
            "verified": bool(attestation.rekor_verified),
            "status": attestation.rekor_status,
            "inclusion_proof_present": attestation.rekor_inclusion_proof is not None,
            "inclusion_proof_status": (
                (attestation.rekor_inclusion_proof or {}).get("status")
                if isinstance(attestation.rekor_inclusion_proof, dict)
                else None
            ),
            "verification_error": (
                (attestation.rekor_inclusion_proof or {}).get("verification_error")
                if isinstance(attestation.rekor_inclusion_proof, dict)
                else None
            ),
        },
    }, attestation


def _integrity_snapshot(
    artifact: CodeArtifact | None,
    attestation_row: Attestation | None,
) -> dict[str, Any]:
    """Consume the existing verification pipeline. Nothing is reimplemented."""

    result: dict[str, Any] = {
        "content_hash": {"status": "unavailable", "stored": None, "recomputed": None},
        "dsse": {"status": "unavailable", "reason": "No attestation is present."},
        "statement": {"status": "unavailable", "reason": "No attestation is present."},
        "rekor": {"status": "unavailable", "reason": "No attestation is present."},
    }
    if artifact is None:
        return result

    recomputed = hashlib.sha256(artifact.source_code.encode("utf-8")).hexdigest()
    result["content_hash"] = {
        "status": "valid" if recomputed == artifact.content_hash else "invalid",
        "stored": artifact.content_hash,
        "recomputed": recomputed,
    }
    if attestation_row is None:
        return result

    try:
        from crypto.dsse import verify_envelope
        from crypto.intoto import StatementError, validate_statement
        from crypto.keys import KeyConfigError, load_public_key

        envelope = attestation_row.dsse_envelope
        statement = attestation_row.statement
        try:
            public_key = load_public_key()
        except KeyConfigError as exc:
            result["dsse"] = {
                "status": "unavailable",
                "reason": f"No trusted verification key is configured: {exc}",
            }
        else:
            if not isinstance(envelope, dict):
                result["dsse"] = {
                    "status": "unavailable",
                    "reason": "The stored attestation has no DSSE envelope.",
                }
            else:
                verification = verify_envelope(
                    envelope, public_key, verify_statement=True
                )
                if verification.get("valid"):
                    result["dsse"] = {
                        "status": "verified",
                        "signer_key_id": verification.get("signer_key_id"),
                    }
                else:
                    result["dsse"] = {
                        "status": "invalid",
                        "error": verification.get("error"),
                    }
        if not isinstance(statement, dict):
            result["statement"] = {
                "status": "unavailable",
                "reason": "The stored attestation has no in-toto statement.",
            }
        else:
            try:
                validate_statement(statement)
            except (StatementError, TypeError) as exc:
                result["statement"] = {"status": "invalid", "error": str(exc)}
            else:
                digest = statement["subject"][0]["digest"]["sha256"]
                result["statement"] = {
                    "status": "valid" if digest == artifact.content_hash else "unbound",
                    "subject_digest": digest,
                }
    except Exception as exc:  # noqa: BLE001 - verification must never break scoring
        result["dsse"] = {"status": "unavailable", "reason": str(exc)}

    result["rekor"] = _rekor_snapshot(attestation_row)
    return result


def _rekor_snapshot(attestation_row: Attestation) -> dict[str, Any]:
    """Consume stored transparency evidence; re-verify offline when possible."""

    proof = attestation_row.rekor_inclusion_proof
    proof = proof if isinstance(proof, dict) else None
    payload: dict[str, Any] = {
        "status": attestation_row.rekor_status,
        "verified": bool(attestation_row.rekor_verified),
        "uuid": attestation_row.rekor_uuid,
        "log_index": attestation_row.rekor_log_index,
        "entry_url": attestation_row.rekor_entry_url,
        "error": proof.get("verification_error") if proof else None,
        "offline_reverification": None,
    }
    settings = get_settings()
    if (
        proof is not None
        and isinstance(proof.get("canonicalized_entry_b64"), str)
        and settings.rekor_public_key
    ):
        try:
            import base64

            from crypto.rekor_proof import RekorProofError, verify_rekor_inclusion

            verify_rekor_inclusion(
                canonicalized_entry=base64.b64decode(
                    proof["canonicalized_entry_b64"], validate=True
                ),
                inclusion_proof=proof,
                trusted_log_public_key_pem=settings.rekor_public_key,
                expected_origin=settings.rekor_origin,
            )
            payload["offline_reverification"] = "inclusion_verified"
        except (RekorProofError, ValueError, TypeError) as exc:
            payload["offline_reverification"] = "invalid"
            payload["error"] = str(exc)
    return payload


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

    sessions = _linked_sessions(db, artifact, development_passport)
    session_snapshots = [_session_snapshot(db, session) for session in sessions]

    attestation, attestation_row = _attestation_snapshot(db, artifact)
    subject_type = "artifact" if artifact is not None else "development_passport"
    subject_id = (
        str(artifact.id) if artifact is not None else str(development_passport.id)  # type: ignore[union-attr]
    )

    return {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "subject": {
            "type": subject_type,
            "id": subject_id,
            "passport_id": (
                artifact.passport_id
                if artifact is not None
                else development_passport.passport_id  # type: ignore[union-attr]
            ),
        },
        "artifact": (
            {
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
            if artifact is not None
            else None
        ),
        "development_passport": (
            {
                "id": str(development_passport.id),
                "passport_id": development_passport.passport_id,
                "title": development_passport.title,
                "repository_identifier": development_passport.repository_identifier,
                "session_ids": sorted(
                    str(item) for item in (development_passport.session_ids or [])
                ),
                "evidence_digest": development_passport.evidence_digest,
                "event_count": development_passport.event_count,
                "commit_count": development_passport.commit_count,
                "agent_event_count": development_passport.agent_event_count,
                "attribution_classification": (
                    development_passport.attribution_classification
                ),
                "artifact_id": (
                    str(development_passport.artifact_id)
                    if development_passport.artifact_id
                    else None
                ),
                "submitted_at": _iso(development_passport.submitted_at),
            }
            if development_passport is not None
            else None
        ),
        "sessions": session_snapshots,
        "generation_record": _generation_snapshot(db, artifact),
        "review": _review_snapshot(db, artifact),
        "attestation": attestation,
        "integrity_verification": _integrity_snapshot(artifact, attestation_row),
    }
