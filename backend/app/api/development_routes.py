from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import DevelopmentSession, DevelopmentSessionStatus, EvidenceEvent, User
from app.schemas import (
    ApiResponse,
    DevelopmentSessionActivity,
    DevelopmentSessionComplete,
    DevelopmentSessionCreate,
    DevelopmentSessionList,
    DevelopmentSessionRead,
    EvidenceBatchCreate,
    EvidenceEventRead,
    EvidenceSubmitResult,
)
from app.security import get_current_user

router = APIRouter(prefix="/api/development-sessions", tags=["development-sessions"])
DbSession = Annotated[Session, Depends(get_db)]
CurrentUser = Annotated[User, Depends(get_current_user)]


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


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
    seen_in_batch: set[str] = set()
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
        ):
            raise HTTPException(
                status_code=422,
                detail="Event repository_identifier does not match the target session",
            )
        if event.event_id in existing_event_ids or event.event_id in seen_in_batch:
            duplicates += 1
            continue
        seen_in_batch.add(event.event_id)
        new_events.append(
            EvidenceEvent(
                event_id=event.event_id,
                session_id=development_session.id,
                owner_id=user.id,
                event_type=event.event_type.value,
                relative_path=event.relative_path,
                previous_relative_path=event.previous_relative_path,
                content_sha256=event.content_sha256,
                git_branch=event.git_branch,
                commit_sha=event.commit_sha,
                evidence_source=event.evidence_source,
                occurred_at=_ensure_utc(event.occurred_at),
            )
        )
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
    return ApiResponse(
        data=DevelopmentSessionActivity(
            session=_session_read(db, development_session),
            events=[EvidenceEventRead.model_validate(event) for event in events],
            total_events=total,
            event_counts={event_type: count for event_type, count in count_rows},
            limit=limit,
            offset=offset,
        )
    )
