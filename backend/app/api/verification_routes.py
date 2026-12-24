"""Authenticated API for evidence-first session verification reports."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import DevelopmentSession, EvidenceEvent, User
from app.schemas import ApiResponse
from app.security import get_current_user
from app.services.provenance_verification import build_verification_report

router = APIRouter(prefix="/api/development-sessions", tags=["provenance-verification"])
DbSession = Annotated[Session, Depends(get_db)]
CurrentUser = Annotated[User, Depends(get_current_user)]


@router.get("/{session_id}/verification", response_model=ApiResponse[dict])
def get_session_verification(
    session_id: UUID, db: DbSession, user: CurrentUser
) -> ApiResponse[dict]:
    """Return a read-only verification report for an owned development session."""
    session = db.scalar(
        select(DevelopmentSession).where(
            DevelopmentSession.id == session_id,
            DevelopmentSession.owner_id == user.id,
        )
    )
    if session is None:
        raise HTTPException(status_code=404, detail="Development session not found")
    events = list(
        db.scalars(
            select(EvidenceEvent)
            .where(EvidenceEvent.session_id == session.id)
            .order_by(EvidenceEvent.sequence.asc(), EvidenceEvent.occurred_at.asc())
        ).all()
    )
    return ApiResponse(data=build_verification_report(session, events))
