"""Bug-to-origin investigation API.

Investigations are deterministic evidence-retrieval runs over the requesting
account's own recorded development evidence. The endpoint requires
authentication and never reads another account's sessions, artifacts or
review records, so it cannot bypass the existing RBAC model. The result is a
computed view: every finding carries a certainty and an evidence reference,
uncertain correlations stay explicitly probable, and missing evidence is
reported as an evidence gap rather than guessed.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import User
from app.schemas import ApiResponse, InvestigationCreate, InvestigationResult
from app.security import get_current_user
from app.services.investigation import run_investigation

router = APIRouter(prefix="/api/investigations", tags=["investigations"])
DbSession = Annotated[Session, Depends(get_db)]
CurrentUser = Annotated[User, Depends(get_current_user)]


@router.post("", response_model=ApiResponse[InvestigationResult])
def create_investigation(
    payload: InvestigationCreate, db: DbSession, user: CurrentUser
) -> ApiResponse[InvestigationResult]:
    return ApiResponse(data=run_investigation(db, user, payload))
