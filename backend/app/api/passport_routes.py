"""Development passport lifecycle: consolidate session evidence for review.

A development passport binds one or more owned development sessions into a
single evidence record whose digest is signed by the existing artifact
attestation flow. Submission creates a standard ``CodeArtifact`` whose source
is the canonical, reproducible evidence summary and whose content hash equals
the server-computed evidence digest, so the existing reviewer-approval,
owner-attestation, DSSE and Rekor machinery applies unchanged.

Evidence ownership is enforced on every endpoint; reviewer visibility follows
the existing review authorization model; client-supplied digests, counts,
classification and verification claims are never trusted.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import (
    CodeArtifact,
    DevelopmentPassport,
    DevelopmentSession,
    DevelopmentSessionStatus,
    EvidenceEvent,
    EvidenceEventType,
    User,
)
from app.schemas import (
    ApiResponse,
    DevelopmentPassportCreate,
    DevelopmentPassportList,
    DevelopmentPassportRead,
)
from app.security import get_current_user
from app.services.review_authorization import can_read_artifact

router = APIRouter(prefix="/api/development-passports", tags=["development-passports"])
DbSession = Annotated[Session, Depends(get_db)]
CurrentUser = Annotated[User, Depends(get_current_user)]


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _get_owned_passport(
    db: Session, passport_id: UUID, user: User
) -> DevelopmentPassport:
    passport = db.scalar(
        select(DevelopmentPassport).where(
            DevelopmentPassport.id == passport_id,
            DevelopmentPassport.owner_id == user.id,
        )
    )
    if passport is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Development passport not found",
        )
    return passport


def _session_snapshot(db: Session, session: DevelopmentSession) -> dict:
    events = list(
        db.scalars(
            select(EvidenceEvent)
            .where(EvidenceEvent.session_id == session.id)
            .order_by(EvidenceEvent.occurred_at.asc(), EvidenceEvent.created_at.asc())
        ).all()
    )
    event_records = [
        {
            "event_id": event.event_id,
            "event_type": event.event_type,
            "relative_path": event.relative_path,
            "content_sha256": event.content_sha256,
            "git_branch": event.git_branch,
            "commit_sha": event.commit_sha,
            "parent_sha": event.parent_sha,
            "evidence_source": event.evidence_source,
            "occurred_at": event.occurred_at.isoformat() if event.occurred_at else None,
            "event_hash": event.event_hash,
            "sequence": event.sequence,
            "details": event.details,
        }
        for event in events
    ]
    return {
        "session_id": str(session.id),
        "repository_identifier": session.repository_identifier,
        "git_branch": session.git_branch,
        "status": session.status,
        "started_at": session.started_at.isoformat() if session.started_at else None,
        "ended_at": session.ended_at.isoformat() if session.ended_at else None,
        "start_commit_sha": session.start_commit_sha,
        "end_commit_sha": session.end_commit_sha,
        "events": event_records,
        "counts": {
            "events": len(event_records),
            "commits": sum(
                1
                for event in events
                if event.event_type == EvidenceEventType.COMMIT_CREATED.value
            ),
            "agent_events": sum(
                1
                for event in events
                if event.event_type == EvidenceEventType.AGENT_ACTIVITY.value
            ),
            "test_runs": sum(
                1
                for event in events
                if event.event_type == EvidenceEventType.TEST_RUN.value
            ),
            "build_runs": sum(
                1
                for event in events
                if event.event_type == EvidenceEventType.BUILD_RUN.value
            ),
        },
    }


def _build_summary(db: Session, sessions: list[DevelopmentSession], title: str) -> dict:
    # Deterministic ordering: the same sessions must produce a byte-identical
    # summary (and therefore the same evidence digest) at creation and at
    # submission time, regardless of query return order.
    ordered = sorted(sessions, key=lambda s: (s.started_at, str(s.id)))
    snapshots = [_session_snapshot(db, session) for session in ordered]
    summary = {
        "schema_version": "code-passport.development-passport.v1",
        "title": title,
        "attribution_classification": "inconclusive",
        "note": (
            "Observed development activity is evidence of process, not proof of "
            "authorship. Developer activity, observed agent events, unattributed "
            "file activity, git evidence and test/build results are kept as "
            "distinct categories; agent attribution is present only where an "
            "authorized integration reported it."
        ),
        "sessions": snapshots,
    }
    commits = [
        {
            "session_id": snapshot["session_id"],
            "commit_sha": event["commit_sha"],
            "parent_sha": event["parent_sha"],
            "git_branch": event["git_branch"],
            "occurred_at": event["occurred_at"],
        }
        for snapshot in snapshots
        for event in snapshot["events"]
        if event["event_type"] == EvidenceEventType.COMMIT_CREATED.value
    ]
    summary["commits"] = commits
    return summary


def _passport_read(passport: DevelopmentPassport) -> DevelopmentPassportRead:
    return DevelopmentPassportRead.model_validate(passport)


@router.post(
    "",
    response_model=ApiResponse[DevelopmentPassportRead],
    status_code=status.HTTP_201_CREATED,
)
def create_development_passport(
    payload: DevelopmentPassportCreate, db: DbSession, user: CurrentUser
) -> ApiResponse[DevelopmentPassportRead]:
    if not payload.session_ids:
        raise HTTPException(
            status_code=422, detail="At least one development session is required"
        )
    sessions: list[DevelopmentSession] = []
    for session_id in dict.fromkeys(str(sid) for sid in payload.session_ids):
        session = db.scalar(
            select(DevelopmentSession).where(
                DevelopmentSession.id == UUID(session_id),
                DevelopmentSession.owner_id == user.id,
            )
        )
        if session is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Development session {session_id} not found",
            )
        if session.status == DevelopmentSessionStatus.ACTIVE.value:
            # Active sessions keep producing evidence; a passport snapshot of
            # one would be stale before it is signed. Paused and completed
            # sessions hold stable evidence and are accepted.
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    "Development session is still active; pause or complete it "
                    "before creating a development passport"
                ),
            )
        sessions.append(session)
    repositories = {session.repository_identifier for session in sessions}
    if len(repositories) > 1:
        # One repository per passport: the record stores a single repository
        # identity, so mixed-repository requests would misrepresent the work.
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                "All development sessions must belong to the same repository; "
                "a development passport cannot combine unrelated repositories"
            ),
        )
    summary = _build_summary(db, sessions, payload.title)
    digest = hashlib.sha256(_canonical(summary).encode("utf-8")).hexdigest()
    session_key = {str(session.id) for session in sessions}
    for existing_passport in db.scalars(
        select(DevelopmentPassport).where(DevelopmentPassport.owner_id == user.id)
    ).all():
        if session_key & set(existing_passport.session_ids or []):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A development passport already covers one or more of these sessions",
            )
    passport = DevelopmentPassport(
        owner_id=user.id,
        title=payload.title,
        repository_identifier=sessions[0].repository_identifier,
        git_branch=sessions[0].git_branch,
        session_ids=[str(session.id) for session in sessions],
        evidence_summary=summary,
        evidence_digest=digest,
        event_count=sum(s["counts"]["events"] for s in summary["sessions"]),
        commit_count=sum(s["counts"]["commits"] for s in summary["sessions"]),
        agent_event_count=sum(s["counts"]["agent_events"] for s in summary["sessions"]),
        attribution_classification="inconclusive",
    )
    db.add(passport)
    db.commit()
    db.refresh(passport)
    return ApiResponse(data=_passport_read(passport))


@router.get("", response_model=ApiResponse[DevelopmentPassportList])
def list_development_passports(
    db: DbSession,
    user: CurrentUser,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ApiResponse[DevelopmentPassportList]:
    total = (
        db.scalar(
            select(func.count())
            .select_from(DevelopmentPassport)
            .where(DevelopmentPassport.owner_id == user.id)
        )
        or 0
    )
    passports = db.scalars(
        select(DevelopmentPassport)
        .where(DevelopmentPassport.owner_id == user.id)
        .order_by(DevelopmentPassport.created_at.desc(), DevelopmentPassport.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return ApiResponse(
        data=DevelopmentPassportList(
            items=[_passport_read(passport) for passport in passports],
            total=total,
            limit=limit,
            offset=offset,
        )
    )


@router.get("/{passport_id}", response_model=ApiResponse[DevelopmentPassportRead])
def get_development_passport(
    passport_id: UUID, db: DbSession, user: CurrentUser
) -> ApiResponse[DevelopmentPassportRead]:
    passport = db.scalar(
        select(DevelopmentPassport).where(DevelopmentPassport.id == passport_id)
    )
    if passport is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Development passport not found",
        )
    if passport.owner_id != user.id:
        # Reviewers/admins may inspect a submitted passport only through the
        # linked artifact's existing review authorization.
        if passport.artifact_id is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Development passport not found",
            )
        artifact = db.get(CodeArtifact, passport.artifact_id)
        if artifact is None or not can_read_artifact(artifact, user):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Development passport not found",
            )
    return ApiResponse(data=_passport_read(passport))


@router.post(
    "/{passport_id}/submit", response_model=ApiResponse[DevelopmentPassportRead]
)
def submit_development_passport(
    passport_id: UUID, db: DbSession, user: CurrentUser
) -> ApiResponse[DevelopmentPassportRead]:
    """Create the linked review artifact; review then follows the existing flow."""
    passport = _get_owned_passport(db, passport_id, user)
    if passport.artifact_id is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Development passport has already been submitted for review",
        )
    sessions = list(
        db.scalars(
            select(DevelopmentSession).where(
                DevelopmentSession.id.in_([UUID(sid) for sid in passport.session_ids]),
                DevelopmentSession.owner_id == user.id,
            )
        ).all()
    )
    if len(sessions) != len(passport.session_ids):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="One or more development sessions are no longer available",
        )
    summary = _build_summary(db, sessions, passport.title)
    digest = hashlib.sha256(_canonical(summary).encode("utf-8")).hexdigest()
    if digest != passport.evidence_digest:
        # Stored evidence changed after passport creation; require a fresh
        # passport rather than silently replacing previously collected evidence.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Session evidence changed after this passport was created; "
                "create a new development passport"
            ),
        )
    artifact = CodeArtifact(
        owner_id=user.id,
        source_code=_canonical(summary),
        language="json",
        authorship_type="inconclusive",
        content_hash=digest,
        risk_class="medium",
        approval_status="pending",
    )
    db.add(artifact)
    db.flush()
    passport.artifact_id = artifact.id
    passport.submitted_at = datetime.now(timezone.utc)
    passport.evidence_summary = summary
    db.add(passport)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Development passport has already been submitted for review",
        ) from None
    db.refresh(passport)
    return ApiResponse(data=_passport_read(passport))
