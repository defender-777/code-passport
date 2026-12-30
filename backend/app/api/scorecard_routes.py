"""Authenticated API for the AI Change Verification Scorecard.

Scorecards are generated from a deterministic evidence snapshot, stored
append-only, and never presented as current when the underlying evidence has
changed. Every read rebuilds the current snapshot and compares its canonical
digest with the stored one. Every endpoint reuses the existing artifact and
development-passport ownership rules; no RBAC, reviewer authorization, owner
attestation or signing behaviour is changed here.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import CodeArtifact, DevelopmentPassport, User, VerificationScorecard
from app.schemas import ApiResponse, ScorecardList, ScorecardRead, ScorecardSummary
from app.security import get_current_user
from app.services.review_authorization import can_read_artifact
from app.services.scorecard import evaluate_scorecard
from app.services.scorecard_definition import SCORING_DEFINITION_VERSION
from app.services.scorecard_evidence import build_snapshot, snapshot_digest

router = APIRouter(tags=["verification-scorecard"])
DbSession = Annotated[Session, Depends(get_db)]
CurrentUser = Annotated[User, Depends(get_current_user)]

ARTIFACT_NOT_FOUND = "Artifact not found"
PASSPORT_NOT_FOUND = "Development passport not found"
SCORECARD_NOT_FOUND = "Scorecard not found"
NO_SCORECARD_MESSAGE = "No scorecard has been generated for this contribution"
CONCURRENT_CONFLICT = "Scorecard generation conflicted with a concurrent request; retry"


# --- Subject resolution and authorization ----------------------------------


def _load_artifact(db: Session, artifact_id: UUID, user: User) -> CodeArtifact:
    artifact = db.get(CodeArtifact, artifact_id)
    if artifact is None or not can_read_artifact(artifact, user):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=ARTIFACT_NOT_FOUND
        )
    return artifact


def _load_passport(db: Session, passport_id: UUID, user: User) -> DevelopmentPassport:
    passport = db.scalar(
        select(DevelopmentPassport).where(DevelopmentPassport.id == passport_id)
    )
    if passport is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=PASSPORT_NOT_FOUND
        )
    if passport.owner_id == user.id:
        return passport
    # Reviewers and admins may inspect a submitted passport only through the
    # linked artifact's existing review authorization.
    if passport.artifact_id is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=PASSPORT_NOT_FOUND
        )
    artifact = db.get(CodeArtifact, passport.artifact_id)
    if artifact is None or not can_read_artifact(artifact, user):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=PASSPORT_NOT_FOUND
        )
    return passport


def _subject_key(
    artifact: CodeArtifact | None, passport: DevelopmentPassport | None
) -> str:
    if artifact is not None:
        return f"artifact:{artifact.id}"
    return f"development_passport:{passport.id}"  # type: ignore[union-attr]


# --- Stored scorecards ------------------------------------------------------


def _stored_scorecard(
    db: Session, subject_key: str, digest: str
) -> VerificationScorecard | None:
    return db.scalar(
        select(VerificationScorecard).where(
            VerificationScorecard.subject_key == subject_key,
            VerificationScorecard.snapshot_digest == digest,
            VerificationScorecard.scoring_definition_version
            == SCORING_DEFINITION_VERSION,
        )
    )


def _latest_scorecard(db: Session, subject_key: str) -> VerificationScorecard | None:
    return db.scalar(
        select(VerificationScorecard)
        .where(VerificationScorecard.subject_key == subject_key)
        .order_by(
            VerificationScorecard.created_at.desc(), VerificationScorecard.id.desc()
        )
        .limit(1)
    )


def _read(
    row: VerificationScorecard, *, current_digest: str, reused: bool = False
) -> ScorecardRead:
    payload = ScorecardRead.model_validate(row)
    return payload.model_copy(
        update={
            "evidence_changed": row.snapshot_digest != current_digest,
            "current_snapshot_digest": current_digest,
            "reused": reused,
        }
    )


def _resolve_row_subject(
    db: Session, row: VerificationScorecard
) -> tuple[CodeArtifact | None, DevelopmentPassport | None]:
    """Resolve the subject a stored scorecard refers to.

    A subject that no longer exists is reported as not found rather than as
    unchanged evidence: silently comparing a stored digest with itself would
    claim the scorecard is still current.
    """

    artifact = (
        db.get(CodeArtifact, row.artifact_id) if row.artifact_id is not None else None
    )
    passport = (
        db.get(DevelopmentPassport, row.development_passport_id)
        if row.development_passport_id is not None
        else None
    )
    if row.artifact_id is not None and artifact is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="The artifact this scorecard was generated for is no longer available",
        )
    if row.development_passport_id is not None and passport is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="The development passport this scorecard was generated for is no longer available",
        )
    if artifact is None and passport is None:  # pragma: no cover - table constraint
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=SCORECARD_NOT_FOUND
        )
    return artifact, passport


def _current_digest_for_row(db: Session, row: VerificationScorecard) -> str:
    """Rebuild the current evidence snapshot and return its canonical digest."""

    artifact, passport = _resolve_row_subject(db, row)
    snapshot = build_snapshot(db, artifact=artifact, development_passport=passport)
    return snapshot_digest(snapshot)


def _generate(
    db: Session,
    *,
    artifact: CodeArtifact | None,
    passport: DevelopmentPassport | None,
    user: User,
) -> ScorecardRead:
    snapshot = build_snapshot(db, artifact=artifact, development_passport=passport)
    digest = snapshot_digest(snapshot)
    subject_key = _subject_key(artifact, passport)
    existing = _stored_scorecard(db, subject_key, digest)
    if existing is not None:
        # Identical evidence snapshot: the stored result is authoritative and
        # deterministic, so no duplicate row is created.
        return _read(existing, current_digest=digest, reused=True)

    result = evaluate_scorecard(snapshot, evaluated_at=datetime.now(timezone.utc))
    row = VerificationScorecard(
        subject_key=subject_key,
        artifact_id=artifact.id if artifact is not None else None,
        development_passport_id=passport.id if passport is not None else None,
        requested_by=user.id,
        snapshot_digest=digest,
        snapshot=snapshot,
        result=result,
        overall_score=result["overall"]["score"],
        classification=result["overall"]["classification"],
        evidence_completeness=float(
            result["overall"]["evidence_completeness"]["ratio"]
        ),
        scoring_definition_version=SCORING_DEFINITION_VERSION,
    )
    db.add(row)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        existing = _stored_scorecard(db, subject_key, digest)
        if existing is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail=CONCURRENT_CONFLICT
            ) from None
        return _read(existing, current_digest=digest, reused=True)
    db.refresh(row)
    return _read(row, current_digest=digest)


def _current(
    db: Session,
    *,
    artifact: CodeArtifact | None,
    passport: DevelopmentPassport | None,
) -> ScorecardRead:
    subject_key = _subject_key(artifact, passport)
    row = _latest_scorecard(db, subject_key)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=NO_SCORECARD_MESSAGE
        )
    snapshot = build_snapshot(db, artifact=artifact, development_passport=passport)
    return _read(row, current_digest=snapshot_digest(snapshot))


def _history(db: Session, subject_key: str, limit: int, offset: int) -> ScorecardList:
    total = (
        db.scalar(
            select(func.count())
            .select_from(VerificationScorecard)
            .where(VerificationScorecard.subject_key == subject_key)
        )
        or 0
    )
    rows = db.scalars(
        select(VerificationScorecard)
        .where(VerificationScorecard.subject_key == subject_key)
        .order_by(
            VerificationScorecard.created_at.desc(), VerificationScorecard.id.desc()
        )
        .limit(limit)
        .offset(offset)
    ).all()
    return ScorecardList(
        items=[ScorecardSummary.model_validate(row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


# --- Artifact subjects ------------------------------------------------------


@router.post(
    "/api/artifacts/{artifact_id}/scorecard",
    status_code=status.HTTP_201_CREATED,
)
def generate_artifact_scorecard(
    artifact_id: UUID, db: DbSession, user: CurrentUser
) -> ApiResponse[ScorecardRead]:
    artifact = _load_artifact(db, artifact_id, user)
    return ApiResponse(data=_generate(db, artifact=artifact, passport=None, user=user))


@router.get("/api/artifacts/{artifact_id}/scorecard")
def get_artifact_scorecard(
    artifact_id: UUID, db: DbSession, user: CurrentUser
) -> ApiResponse[ScorecardRead]:
    artifact = _load_artifact(db, artifact_id, user)
    return ApiResponse(data=_current(db, artifact=artifact, passport=None))


@router.post("/api/artifacts/{artifact_id}/scorecard/recalculate")
def recalculate_artifact_scorecard(
    artifact_id: UUID, db: DbSession, user: CurrentUser
) -> ApiResponse[ScorecardRead]:
    artifact = _load_artifact(db, artifact_id, user)
    return ApiResponse(data=_generate(db, artifact=artifact, passport=None, user=user))


@router.get("/api/artifacts/{artifact_id}/scorecard/history")
def artifact_scorecard_history(
    artifact_id: UUID,
    db: DbSession,
    user: CurrentUser,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ApiResponse[ScorecardList]:
    artifact = _load_artifact(db, artifact_id, user)
    return ApiResponse(data=_history(db, _subject_key(artifact, None), limit, offset))


# --- Development passport subjects -----------------------------------------


@router.post(
    "/api/development-passports/{passport_id}/scorecard",
    status_code=status.HTTP_201_CREATED,
)
def generate_passport_scorecard(
    passport_id: UUID, db: DbSession, user: CurrentUser
) -> ApiResponse[ScorecardRead]:
    passport = _load_passport(db, passport_id, user)
    return ApiResponse(data=_generate(db, artifact=None, passport=passport, user=user))


@router.get("/api/development-passports/{passport_id}/scorecard")
def get_passport_scorecard(
    passport_id: UUID, db: DbSession, user: CurrentUser
) -> ApiResponse[ScorecardRead]:
    passport = _load_passport(db, passport_id, user)
    return ApiResponse(data=_current(db, artifact=None, passport=passport))


@router.post("/api/development-passports/{passport_id}/scorecard/recalculate")
def recalculate_passport_scorecard(
    passport_id: UUID, db: DbSession, user: CurrentUser
) -> ApiResponse[ScorecardRead]:
    passport = _load_passport(db, passport_id, user)
    return ApiResponse(data=_generate(db, artifact=None, passport=passport, user=user))


@router.get("/api/development-passports/{passport_id}/scorecard/history")
def passport_scorecard_history(
    passport_id: UUID,
    db: DbSession,
    user: CurrentUser,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ApiResponse[ScorecardList]:
    passport = _load_passport(db, passport_id, user)
    return ApiResponse(data=_history(db, _subject_key(None, passport), limit, offset))


# --- Stored scorecards ------------------------------------------------------


def _load_scorecard(
    db: Session, scorecard_id: UUID, user: User
) -> VerificationScorecard:
    row = db.get(VerificationScorecard, scorecard_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=SCORECARD_NOT_FOUND
        )
    if row.artifact_id is not None:
        _load_artifact(db, row.artifact_id, user)
    elif row.development_passport_id is not None:
        _load_passport(db, row.development_passport_id, user)
    else:  # pragma: no cover - guarded by the table check constraint
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=SCORECARD_NOT_FOUND
        )
    return row


@router.get("/api/scorecards/{scorecard_id}")
def get_scorecard(
    scorecard_id: UUID, db: DbSession, user: CurrentUser
) -> ApiResponse[ScorecardRead]:
    """Return a stored scorecard with the current evidence-change status.

    The current evidence snapshot is rebuilt from the existing snapshot builder
    and compared with the stored digest. The stored digest and result are never
    modified, and no history row is created by this read.
    """

    row = _load_scorecard(db, scorecard_id, user)
    return ApiResponse(data=_read(row, current_digest=_current_digest_for_row(db, row)))


@router.get("/api/scorecards/{scorecard_id}/dimensions/{dimension_key}")
def get_scorecard_dimension(
    scorecard_id: UUID, dimension_key: str, db: DbSession, user: CurrentUser
) -> ApiResponse[dict]:
    """Return one dimension's score, evidence, explanation and missing items."""

    row = _load_scorecard(db, scorecard_id, user)
    for dimension in row.result.get("dimensions", []):
        if dimension.get("key") == dimension_key:
            return ApiResponse(
                data={
                    "scorecard_id": str(row.id),
                    "snapshot_digest": row.snapshot_digest,
                    "scoring_definition_version": row.scoring_definition_version,
                    "dimension": dimension,
                }
            )
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND, detail="Scorecard dimension not found"
    )
