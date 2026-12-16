from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.db import get_db
from app.models import ApprovalAuditLog, ArtifactApprovalStatus, Attestation, CodeArtifact, User
from app.schemas import (
    ApiResponse,
    ApprovalAuditRead,
    ApprovalRequest,
    ArtifactCreate,
    ArtifactCreated,
    ArtifactList,
    ArtifactRead,
    ApprovalResult,
    AttestationRead,
    GenerationRequest,
    GenerationResultRead,
    PassportRead,
)
from app.security import get_current_user, require_roles
from app.services.generation import GenerationService, GenerationUnavailableError
from app.services.provenance import ProvenanceService, ProvenanceUnavailableError
from app.services.risk import RiskAssessmentService

router = APIRouter()
DbSession = Annotated[Session, Depends(get_db)]
CurrentUser = Annotated[User, Depends(get_current_user)]
Reviewer = Annotated[User, Depends(require_roles("reviewer", "admin"))]


def _can_read_artifact(artifact: CodeArtifact, user: User) -> bool:
    return user.role in {"reviewer", "admin"} or artifact.owner_id == user.id


@router.post(
    "/api/artifacts",
    response_model=ApiResponse[ArtifactCreated],
    status_code=status.HTTP_201_CREATED,
)
def create_artifact(payload: ArtifactCreate, db: DbSession, user: CurrentUser) -> ApiResponse[ArtifactCreated]:
    assessment = RiskAssessmentService().assess(payload.authorship_type)
    artifact = CodeArtifact(
        owner_id=user.id,
        source_code=payload.source_code,
        language=payload.language,
        authorship_type=payload.authorship_type.value,
        human_author=payload.human_author,
        ai_model=payload.ai_model,
        prompt_hash=payload.prompt_hash,
        content_hash=payload.content_hash,
        risk_class=assessment.risk_class.value,
        approval_status=assessment.approval_status.value,
    )
    db.add(artifact)
    db.commit()
    db.refresh(artifact)
    return ApiResponse(data=ArtifactCreated(id=artifact.id, passport_id=artifact.passport_id))


@router.get("/api/artifacts", response_model=ApiResponse[ArtifactList])
def list_artifacts(
    db: DbSession,
    user: CurrentUser,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ApiResponse[ArtifactList]:
    statement = select(CodeArtifact)
    count_statement = select(func.count()).select_from(CodeArtifact)
    if user.role not in {"reviewer", "admin"}:
        statement = statement.where(CodeArtifact.owner_id == user.id)
        count_statement = count_statement.where(CodeArtifact.owner_id == user.id)
    total = db.scalar(count_statement) or 0
    artifacts = db.scalars(
        statement.order_by(CodeArtifact.created_at.desc(), CodeArtifact.id).limit(limit).offset(offset)
    ).all()
    return ApiResponse(data=ArtifactList(items=artifacts, total=total, limit=limit, offset=offset))


@router.get("/api/artifacts/{artifact_id}", response_model=ApiResponse[ArtifactRead])
def get_artifact(artifact_id: UUID, db: DbSession, user: CurrentUser) -> ApiResponse[ArtifactRead]:
    artifact = db.get(CodeArtifact, artifact_id)
    if artifact is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Artifact not found")
    if not _can_read_artifact(artifact, user):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Artifact not found")
    return ApiResponse(data=artifact)


@router.post(
    "/api/artifacts/{artifact_id}/approve",
    response_model=ApiResponse[ApprovalResult],
)
def approve_artifact(
    artifact_id: UUID,
    db: DbSession,
    reviewer: Reviewer,
    payload: ApprovalRequest | None = None,
) -> ApiResponse[ApprovalResult]:
    return _set_approval(artifact_id, db, reviewer, ArtifactApprovalStatus.APPROVED, payload)


@router.post(
    "/api/artifacts/{artifact_id}/reject",
    response_model=ApiResponse[ApprovalResult],
)
def reject_artifact(
    artifact_id: UUID,
    db: DbSession,
    reviewer: Reviewer,
    payload: ApprovalRequest | None = None,
) -> ApiResponse[ApprovalResult]:
    return _set_approval(artifact_id, db, reviewer, ArtifactApprovalStatus.REJECTED, payload)


@router.get("/api/audit-logs", response_model=ApiResponse[list[ApprovalAuditRead]])
def list_approval_audit_logs(
    db: DbSession,
    _reviewer: Reviewer,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ApiResponse[list[ApprovalAuditRead]]:
    events = db.scalars(
        select(ApprovalAuditLog)
        .order_by(ApprovalAuditLog.created_at.desc(), ApprovalAuditLog.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return ApiResponse(data=events)


@router.post(
    "/api/artifacts/{artifact_id}/attest",
    response_model=ApiResponse[AttestationRead],
    status_code=status.HTTP_201_CREATED,
)
async def attest_artifact(
    artifact_id: UUID,
    db: DbSession,
    request: Request,
    user: CurrentUser,
) -> ApiResponse[AttestationRead]:
    artifact = db.scalar(
        select(CodeArtifact)
        .options(selectinload(CodeArtifact.attestations))
        .where(CodeArtifact.id == artifact_id)
    )
    if artifact is None or not _can_read_artifact(artifact, user):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Artifact not found")
    if artifact.approval_status in {
        ArtifactApprovalStatus.PENDING.value,
        ArtifactApprovalStatus.REJECTED.value,
    }:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Artifact must be approved before it can be attested",
        )
    if artifact.attestations:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Artifact already has an attestation",
        )
    service: ProvenanceService = request.app.state.provenance_service
    try:
        result = await service.create_attestation(artifact)
    except ProvenanceUnavailableError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    attestation = Attestation(
        artifact_id=artifact.id,
        predicate_type=result.predicate_type,
        statement=result.statement,
        dsse_envelope=result.dsse_envelope,
        signature=result.signature,
        rekor_log_index=result.rekor_log_index,
    )
    db.add(attestation)
    db.commit()
    db.refresh(attestation)
    return ApiResponse(data=attestation)


@router.get("/api/passports/{passport_id}", response_model=ApiResponse[PassportRead])
def get_passport(passport_id: str, db: DbSession, user: CurrentUser) -> ApiResponse[PassportRead]:
    artifact = db.scalar(
        select(CodeArtifact)
        .options(selectinload(CodeArtifact.attestations))
        .where(CodeArtifact.passport_id == passport_id)
    )
    if artifact is None or not _can_read_artifact(artifact, user):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Passport not found")
    return ApiResponse(
        data=PassportRead(
            passport_id=artifact.passport_id,
            artifact=artifact,
            attestations=artifact.attestations,
        )
    )


@router.post(
    "/api/generate",
    response_model=ApiResponse[GenerationResultRead],
)
async def generate_code(
    payload: GenerationRequest,
    request: Request,
    _user: CurrentUser,
) -> ApiResponse[GenerationResultRead]:
    service: GenerationService = request.app.state.generation_service
    try:
        result = await service.generate(payload)
    except GenerationUnavailableError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    return ApiResponse(data=GenerationResultRead.model_validate(result))


def _set_approval(
    artifact_id: UUID,
    db: Session,
    reviewer: User,
    decision: ArtifactApprovalStatus,
    payload: ApprovalRequest | None,
) -> ApiResponse[ApprovalResult]:
    artifact = db.scalar(
        select(CodeArtifact).where(CodeArtifact.id == artifact_id).with_for_update()
    )
    if artifact is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Artifact not found")
    if artifact.owner_id == reviewer.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Independent review required: users cannot approve or reject their own artifacts",
        )
    if artifact.approval_status != ArtifactApprovalStatus.PENDING.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Artifact approval is already {artifact.approval_status}",
        )
    artifact.approval_status = decision.value
    db.add(
        ApprovalAuditLog(
            artifact_id=artifact.id,
            reviewer_id=reviewer.id,
            decision=decision.value,
            reason=payload.reason.strip() if payload and payload.reason else None,
        )
    )
    db.commit()
    db.refresh(artifact)
    return ApiResponse(data=ApprovalResult(artifact=artifact))
