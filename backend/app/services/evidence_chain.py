"""Per-session SHA-256 hash chain for development evidence.

The chain uses canonical JSON (sorted keys, compact separators) and SHA-256.
It proves that stored evidence fields have not changed since they were appended,
relative to the previous hashed event in the same session. It is NOT a digital
signature and never establishes human or AI authorship; signing stays on the
backend attestation service.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from crypto.hashing import canonical_json
from app.models import EvidenceEvent


def ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _uuid_str(value: UUID | str | None) -> str | None:
    if value is None:
        return None
    return str(value)


def event_chain_payload(
    *,
    event_id: str,
    session_id: UUID | str,
    owner_id: UUID | str,
    event_type: str,
    relative_path: str,
    previous_relative_path: str | None,
    content_sha256: str | None,
    git_branch: str | None,
    commit_sha: str | None,
    parent_sha: str | None,
    repository_identifier: str | None,
    artifact_id: UUID | str | None,
    details: dict[str, Any] | None,
    evidence_source: str,
    occurred_at: datetime,
    sequence: int,
    prev_hash: str | None,
) -> dict[str, Any]:
    return {
        "event_id": event_id,
        "session_id": _uuid_str(session_id),
        "owner_id": _uuid_str(owner_id),
        "event_type": event_type,
        "relative_path": relative_path,
        "previous_relative_path": previous_relative_path,
        "content_sha256": content_sha256,
        "git_branch": git_branch,
        "commit_sha": commit_sha,
        "parent_sha": parent_sha,
        "repository_identifier": repository_identifier,
        "artifact_id": _uuid_str(artifact_id),
        "details": details,
        "evidence_source": evidence_source,
        "occurred_at": ensure_utc(occurred_at).isoformat(),
        "sequence": sequence,
        "prev_hash": prev_hash,
    }


def hash_payload(payload: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(payload)).hexdigest()


def event_to_chain_payload(event: EvidenceEvent) -> dict[str, Any]:
    event_type = getattr(event.event_type, "value", event.event_type)
    return event_chain_payload(
        event_id=event.event_id,
        session_id=event.session_id,
        owner_id=event.owner_id,
        event_type=event_type,
        relative_path=event.relative_path,
        previous_relative_path=event.previous_relative_path,
        content_sha256=event.content_sha256,
        git_branch=event.git_branch,
        commit_sha=event.commit_sha,
        parent_sha=event.parent_sha,
        repository_identifier=event.repository_identifier,
        artifact_id=event.artifact_id,
        details=event.details,
        evidence_source=event.evidence_source,
        occurred_at=event.occurred_at,
        sequence=event.sequence if event.sequence is not None else 0,
        prev_hash=event.prev_hash,
    )


def compute_event_hash(event: EvidenceEvent) -> str:
    return hash_payload(event_to_chain_payload(event))
