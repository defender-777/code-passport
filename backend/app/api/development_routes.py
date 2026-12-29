from __future__ import annotations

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
    DevelopmentSessionActivity,
    DevelopmentSessionComplete,
    DevelopmentSessionCreate,
    DevelopmentSessionList,
    DevelopmentSessionRead,
    EvidenceBatchCreate,
    EvidenceEventCreate,
    EvidenceEventList,
    EvidenceEventRead,
    EvidenceSubmitResult,
    IntegritySummary,
    SessionTimeline,
)

from app.security import get_current_user
from app.services.evidence_chain import compute_event_hash
from app.services.evidence_correlation import (
    analyze_session,
    build_session_timeline,
    event_validation_for,
)

router = APIRouter(prefix="/api/development-sessions", tags=["development-sessions"])
DbSession = Annotated[Session, Depends(get_db)]
CurrentUser = Annotated[User, Depends(get_current_user)]


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _ensure_not_passport_bound(
    db: Session, development_session: DevelopmentSession, user: User
) -> None:
    """Block lifecycle transitions that would invalidate a passport snapshot.

    A development passport stores a snapshot of its bound sessions' evidence,
    including their status. Resuming or reopening a bound session would change
    that snapshot and silently invalidate the passport's evidence digest, so
    such transitions are rejected (HTTP 409) until the passport is abandoned
    by its owner. Evidence synchronization to a paused session stays allowed:
    the existing submission-time drift detection handles that case honestly.
    """

    passports = db.scalars(
        select(DevelopmentPassport).where(DevelopmentPassport.owner_id == user.id)
    ).all()
    if any(
        str(development_session.id) in (passport.session_ids or [])
        for passport in passports
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Development session is included in a development passport; "
                "resuming or reopening it would invalidate the passport's "
                "recorded evidence snapshot"
            ),
        )


def _get_owned_session(db: Session, session_id: UUID, user: User) -> DevelopmentSession:
    development_session = db.scalar(
        select(DevelopmentSession).where(
            DevelopmentSession.id == session_id,
            DevelopmentSession.owner_id == user.id,
        )
    )
    if development_session is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Development session not found",
        )
    return development_session


def _event_count(db: Session, session_id: UUID) -> int:
    return (
        db.scalar(
            select(func.count())
            .select_from(EvidenceEvent)
            .where(EvidenceEvent.session_id == session_id)
        )
        or 0
    )


def _session_read(
    db: Session, development_session: DevelopmentSession
) -> DevelopmentSessionRead:
    payload = DevelopmentSessionRead.model_validate(development_session)
    return payload.model_copy(
        update={"event_count": _event_count(db, development_session.id)}
    )


@router.post(
    "",
    response_model=ApiResponse[DevelopmentSessionRead],
    status_code=status.HTTP_201_CREATED,
)
def create_development_session(
    payload: DevelopmentSessionCreate, db: DbSession, user: CurrentUser
) -> ApiResponse[DevelopmentSessionRead]:
    active = db.scalar(
        select(DevelopmentSession.id).where(
            DevelopmentSession.owner_id == user.id,
            DevelopmentSession.repository_identifier == payload.repository_identifier,
            DevelopmentSession.status == DevelopmentSessionStatus.ACTIVE.value,
        )
    )
    if active is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An active development session already exists for this repository",
        )
    started_at = (
        _ensure_utc(payload.started_at)
        if payload.started_at is not None
        else datetime.now(timezone.utc)
    )
    development_session = DevelopmentSession(
        owner_id=user.id,
        repository_identifier=payload.repository_identifier,
        repository_name=payload.repository_name,
        git_branch=payload.git_branch,
        start_commit_sha=payload.start_commit_sha,
        status=DevelopmentSessionStatus.ACTIVE.value,
        started_at=started_at,
    )
    db.add(development_session)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An active development session already exists for this repository",
        ) from None
    db.refresh(development_session)
    return ApiResponse(data=_session_read(db, development_session))


@router.get("", response_model=ApiResponse[DevelopmentSessionList])
def list_development_sessions(
    db: DbSession,
    user: CurrentUser,
    session_status: Annotated[
        DevelopmentSessionStatus | None, Query(alias="status")
    ] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ApiResponse[DevelopmentSessionList]:
    statement = select(DevelopmentSession).where(DevelopmentSession.owner_id == user.id)
    count_statement = (
        select(func.count())
        .select_from(DevelopmentSession)
        .where(DevelopmentSession.owner_id == user.id)
    )
    if session_status is not None:
        statement = statement.where(DevelopmentSession.status == session_status.value)
        count_statement = count_statement.where(
            DevelopmentSession.status == session_status.value
        )
    total = db.scalar(count_statement) or 0
    sessions = db.scalars(
        statement.order_by(DevelopmentSession.started_at.desc(), DevelopmentSession.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return ApiResponse(
        data=DevelopmentSessionList(
            items=[_session_read(db, item) for item in sessions],
            total=total,
            limit=limit,
            offset=offset,
        )
    )


@router.get("/{session_id}", response_model=ApiResponse[DevelopmentSessionRead])
def get_development_session(
    session_id: UUID, db: DbSession, user: CurrentUser
) -> ApiResponse[DevelopmentSessionRead]:
    development_session = _get_owned_session(db, session_id, user)
    return ApiResponse(data=_session_read(db, development_session))


@router.post(
    "/{session_id}/complete", response_model=ApiResponse[DevelopmentSessionRead]
)
def complete_development_session(
    session_id: UUID,
    db: DbSession,
    user: CurrentUser,
    payload: DevelopmentSessionComplete | None = None,
) -> ApiResponse[DevelopmentSessionRead]:
    development_session = _get_owned_session(db, session_id, user)
    if development_session.status == DevelopmentSessionStatus.COMPLETED.value:
        # Completing is idempotent so an offline client can safely retry.
        return ApiResponse(data=_session_read(db, development_session))

    ended_at = (
        _ensure_utc(payload.ended_at)
        if payload is not None and payload.ended_at is not None
        else datetime.now(timezone.utc)
    )
    if ended_at < _ensure_utc(development_session.started_at):
        raise HTTPException(
            status_code=422,
            detail="ended_at must not be earlier than started_at",
        )
    development_session.status = DevelopmentSessionStatus.COMPLETED.value
    development_session.ended_at = ended_at
    if payload is not None and payload.end_commit_sha is not None:
        development_session.end_commit_sha = payload.end_commit_sha
    db.add(development_session)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An active development session already exists for this repository",
        ) from None
    db.refresh(development_session)
    return ApiResponse(data=_session_read(db, development_session))


@router.post("/{session_id}/pause", response_model=ApiResponse[DevelopmentSessionRead])
def pause_development_session(
    session_id: UUID, db: DbSession, user: CurrentUser
) -> ApiResponse[DevelopmentSessionRead]:
    development_session = _get_owned_session(db, session_id, user)
    if development_session.status != DevelopmentSessionStatus.ACTIVE.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Only an active development session can be paused",
        )
    development_session.status = DevelopmentSessionStatus.PAUSED.value
    db.add(development_session)
    db.commit()
    db.refresh(development_session)
    return ApiResponse(data=_session_read(db, development_session))


def _resume_active_check(
    db: Session, development_session: DevelopmentSession, user: User
) -> None:
    active = db.scalar(
        select(DevelopmentSession.id).where(
            DevelopmentSession.owner_id == user.id,
            DevelopmentSession.repository_identifier
            == development_session.repository_identifier,
            DevelopmentSession.status == DevelopmentSessionStatus.ACTIVE.value,
            DevelopmentSession.id != development_session.id,
        )
    )
    if active is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An active development session already exists for this repository",
        )


@router.post("/{session_id}/resume", response_model=ApiResponse[DevelopmentSessionRead])
def resume_development_session(
    session_id: UUID, db: DbSession, user: CurrentUser
) -> ApiResponse[DevelopmentSessionRead]:
    development_session = _get_owned_session(db, session_id, user)
    if development_session.status != DevelopmentSessionStatus.PAUSED.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Only a paused development session can be resumed",
        )
    _ensure_not_passport_bound(db, development_session, user)
    _resume_active_check(db, development_session, user)
    development_session.status = DevelopmentSessionStatus.ACTIVE.value
    db.add(development_session)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An active development session already exists for this repository",
        ) from None
    db.refresh(development_session)
    return ApiResponse(data=_session_read(db, development_session))


@router.post("/{session_id}/reopen", response_model=ApiResponse[DevelopmentSessionRead])
def reopen_development_session(
    session_id: UUID, db: DbSession, user: CurrentUser
) -> ApiResponse[DevelopmentSessionRead]:
    development_session = _get_owned_session(db, session_id, user)
    if development_session.status != DevelopmentSessionStatus.COMPLETED.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Only a completed development session can be reopened",
        )
    _ensure_not_passport_bound(db, development_session, user)
    _resume_active_check(db, development_session, user)
    development_session.status = DevelopmentSessionStatus.ACTIVE.value
    development_session.ended_at = None
    db.add(development_session)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An active development session already exists for this repository",
        ) from None
    db.refresh(development_session)
    return ApiResponse(data=_session_read(db, development_session))


@router.post(
    "/{session_id}/evidence",
    response_model=ApiResponse[EvidenceSubmitResult],
    status_code=status.HTTP_201_CREATED,
)
def submit_evidence_events(
    session_id: UUID,
    payload: EvidenceBatchCreate,
    db: DbSession,
    user: CurrentUser,
) -> ApiResponse[EvidenceSubmitResult]:
    development_session = _get_owned_session(db, session_id, user)
    if development_session.status == DevelopmentSessionStatus.COMPLETED.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot add evidence to a completed development session",
        )
    existing_event_ids = set(
        db.scalars(
            select(EvidenceEvent.event_id).where(
                EvidenceEvent.session_id == development_session.id
            )
        ).all()
    )
    existing_commit_shas = set(
        db.scalars(
            select(EvidenceEvent.commit_sha).where(
                EvidenceEvent.session_id == development_session.id,
                EvidenceEvent.event_type == EvidenceEventType.COMMIT_CREATED.value,
                EvidenceEvent.commit_sha.is_not(None),
            )
        ).all()
    )
    chain_tail = db.execute(
        select(EvidenceEvent.sequence, EvidenceEvent.event_hash)
        .where(
            EvidenceEvent.session_id == development_session.id,
            EvidenceEvent.event_hash.is_not(None),
        )
        .order_by(EvidenceEvent.sequence.desc())
        .limit(1)
    ).first()
    next_sequence = (chain_tail[0] or 0) + 1 if chain_tail else 1
    prev_hash = chain_tail[1] if chain_tail else None

    seen_in_batch: set[str] = set()
    seen_commit_shas_in_batch: set[str] = set()
    duplicates = 0
    new_events: list[EvidenceEvent] = []
    for event in payload.events:
        if event.session_id is not None and event.session_id != development_session.id:
            raise HTTPException(
                status_code=422,
                detail="Event session_id does not match the target session",
            )
        if (
            event.repository_identifier is not None
            and event.repository_identifier != development_session.repository_identifier
            and event.event_type != EvidenceEventType.REPOSITORY_CHANGED
        ):
            raise HTTPException(
                status_code=422,
                detail="Event repository_identifier does not match the target session",
            )
        if event.artifact_id is not None:
            artifact = db.scalar(
                select(CodeArtifact.id).where(
                    CodeArtifact.id == event.artifact_id,
                    CodeArtifact.owner_id == user.id,
                )
            )
            if artifact is None:
                raise HTTPException(
                    status_code=422,
                    detail="artifact_id does not reference an artifact owned by you",
                )
        if event.event_id in existing_event_ids or event.event_id in seen_in_batch:
            duplicates += 1
            continue
        if (
            event.event_type == EvidenceEventType.COMMIT_CREATED
            and event.commit_sha is not None
            and (
                event.commit_sha in existing_commit_shas
                or event.commit_sha in seen_commit_shas_in_batch
            )
        ):
            # Commit evidence is deduplicated per session by commit SHA.
            duplicates += 1
            continue
        seen_in_batch.add(event.event_id)
        if event.event_type == EvidenceEventType.COMMIT_CREATED and event.commit_sha:
            seen_commit_shas_in_batch.add(event.commit_sha)
        new_events.append(
            _build_event_record(
                event,
                development_session,
                user,
                sequence=next_sequence,
                prev_hash=prev_hash,
            )
        )
        next_sequence += 1
        prev_hash = new_events[-1].event_hash
    if new_events:
        db.add_all(new_events)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Evidence batch conflicted with a concurrent submission; retry",
            ) from None
    total_events = _event_count(db, development_session.id)
    return ApiResponse(
        data=EvidenceSubmitResult(
            accepted=len(new_events),
            duplicates=duplicates,
            total_events=total_events,
        )
    )


def _build_event_record(
    event: EvidenceEventCreate,
    development_session: DevelopmentSession,
    user: User,
    *,
    sequence: int,
    prev_hash: str | None,
) -> EvidenceEvent:
    repository_identifier = event.repository_identifier
    if repository_identifier is None:
        repository_identifier = development_session.repository_identifier
        if event.event_type == EvidenceEventType.REPOSITORY_CHANGED and event.details:
            repository_identifier = event.details.get(
                "current_repository_identifier", repository_identifier
            )
    record = EvidenceEvent(
        event_id=event.event_id,
        session_id=development_session.id,
        owner_id=user.id,
        event_type=event.event_type.value,
        relative_path=event.relative_path,
        previous_relative_path=event.previous_relative_path,
        content_sha256=event.content_sha256,
        git_branch=event.git_branch,
        commit_sha=event.commit_sha,
        parent_sha=event.parent_sha,
        repository_identifier=repository_identifier,
        artifact_id=event.artifact_id,
        details=event.details,
        sequence=sequence,
        prev_hash=prev_hash,
        evidence_source=event.evidence_source,
        occurred_at=_ensure_utc(event.occurred_at),
    )
    record.event_hash = compute_event_hash(record)
    return record


def _all_session_events(db: Session, session_id: UUID) -> list[EvidenceEvent]:
    return list(
        db.scalars(
            select(EvidenceEvent).where(EvidenceEvent.session_id == session_id)
        ).all()
    )


@router.get(
    "/{session_id}/activity", response_model=ApiResponse[DevelopmentSessionActivity]
)
def get_session_activity(
    session_id: UUID,
    db: DbSession,
    user: CurrentUser,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ApiResponse[DevelopmentSessionActivity]:
    development_session = _get_owned_session(db, session_id, user)
    total = _event_count(db, development_session.id)
    all_events = _all_session_events(db, development_session.id)
    analysis = analyze_session(development_session, all_events)
    events = db.scalars(
        select(EvidenceEvent)
        .where(EvidenceEvent.session_id == development_session.id)
        .order_by(EvidenceEvent.occurred_at.asc(), EvidenceEvent.created_at.asc())
        .limit(limit)
        .offset(offset)
    ).all()
    count_rows = db.execute(
        select(EvidenceEvent.event_type, func.count())
        .where(EvidenceEvent.session_id == development_session.id)
        .group_by(EvidenceEvent.event_type)
    ).all()
    event_payloads = []
    for event in events:
        payload = EvidenceEventRead.model_validate(event)
        event_payloads.append(
            payload.model_copy(
                update={"validation": event_validation_for(analysis, event)}
            )
        )
    return ApiResponse(
        data=DevelopmentSessionActivity(
            session=_session_read(db, development_session),
            events=event_payloads,
            total_events=total,
            event_counts={event_type: count for event_type, count in count_rows},
            limit=limit,
            offset=offset,
        )
    )


@router.get("/{session_id}/evidence", response_model=ApiResponse[EvidenceEventList])
def list_session_evidence(
    session_id: UUID,
    db: DbSession,
    user: CurrentUser,
    event_type: Annotated[EvidenceEventType | None, Query()] = None,
    commit_sha: Annotated[str | None, Query(max_length=64)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ApiResponse[EvidenceEventList]:
    development_session = _get_owned_session(db, session_id, user)
    filters = [EvidenceEvent.session_id == development_session.id]
    if event_type is not None:
        filters.append(EvidenceEvent.event_type == event_type.value)
    if commit_sha is not None:
        filters.append(EvidenceEvent.commit_sha == commit_sha)
    total = (
        db.scalar(select(func.count()).select_from(EvidenceEvent).where(*filters)) or 0
    )
    selected = db.scalars(
        select(EvidenceEvent)
        .where(*filters)
        .order_by(
            EvidenceEvent.occurred_at.asc(),
            EvidenceEvent.sequence.asc(),
            EvidenceEvent.created_at.asc(),
        )
        .limit(limit)
        .offset(offset)
    ).all()
    all_events = _all_session_events(db, development_session.id)
    analysis = analyze_session(development_session, all_events)
    count_rows = db.execute(
        select(EvidenceEvent.event_type, func.count())
        .where(EvidenceEvent.session_id == development_session.id)
        .group_by(EvidenceEvent.event_type)
    ).all()
    items = []
    for event in selected:
        payload = EvidenceEventRead.model_validate(event)
        items.append(
            payload.model_copy(
                update={"validation": event_validation_for(analysis, event)}
            )
        )
    return ApiResponse(
        data=EvidenceEventList(
            items=items,
            total=total,
            limit=limit,
            offset=offset,
            event_counts={
                event_type_key: count for event_type_key, count in count_rows
            },
        )
    )


@router.get("/{session_id}/timeline", response_model=ApiResponse[SessionTimeline])
def get_session_timeline(
    session_id: UUID,
    db: DbSession,
    user: CurrentUser,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ApiResponse[SessionTimeline]:
    development_session = _get_owned_session(db, session_id, user)
    all_events = _all_session_events(db, development_session.id)
    timeline = build_session_timeline(
        db,
        development_session,
        all_events,
        event_count=len(all_events),
        limit=limit,
        offset=offset,
    )
    return ApiResponse(data=timeline)


@router.get("/{session_id}/integrity", response_model=ApiResponse[IntegritySummary])
def get_session_integrity(
    session_id: UUID,
    db: DbSession,
    user: CurrentUser,
) -> ApiResponse[IntegritySummary]:
    development_session = _get_owned_session(db, session_id, user)
    all_events = _all_session_events(db, development_session.id)
    analysis = analyze_session(development_session, all_events)
    return ApiResponse(data=analysis.integrity)
