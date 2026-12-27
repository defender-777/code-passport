from __future__ import annotations

import asyncio
import base64
import hashlib
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from app.config import get_settings
from app.db import get_db
from app.models import (
    ApprovalAuditLog,
    ArtifactApprovalStatus,
    Attestation,
    AuthorshipType,
    CodeArtifact,
    GenerationRecord,
    User,
)
from app.schemas import (
    ApiResponse,
    ApprovalAuditRead,
    ApprovalRequest,
    ArtifactCreate,
    ArtifactCreated,
    AttestationCreate,
    ArtifactList,
    ArtifactRead,
    ApprovalResult,
    AttestationRead,
    GenerationRequest,
    GenerationResultRead,
    PassportRead,
    ProvenanceAnalyzeRequest,
    ProvenanceAnalyzeResult,
)
from app.services.attribution import analyze_provenance
from app.security import get_current_user, require_roles
from app.services.review_authorization import (
    ReviewAuthorizationError,
    authorize_attestation,
    authorize_review_decision,
    can_read_artifact,
    ensure_pending_review,
    load_artifact_for_review,
)
from app.services.generation import GenerationService, GenerationUnavailableError
from app.services.provenance import ProvenanceService, ProvenanceUnavailableError
from crypto.offline import verify_offline_passport
from crypto.rekor import RekorClient, entry_binds_envelope
from crypto.rekor_proof import (
    RekorProofError,
    verify_rekor_inclusion,
    verify_signed_checkpoint,
)
from app.services.risk import RiskAssessmentService

router = APIRouter()
DbSession = Annotated[Session, Depends(get_db)]
CurrentUser = Annotated[User, Depends(get_current_user)]
Reviewer = Annotated[User, Depends(require_roles("reviewer", "admin"))]


@router.post(
    "/api/provenance/analyze", response_model=ApiResponse[ProvenanceAnalyzeResult]
)
def analyze_artifact_provenance(
    payload: ProvenanceAnalyzeRequest, _user: CurrentUser
) -> ApiResponse[ProvenanceAnalyzeResult]:
    result = analyze_provenance(payload.source_code, payload.evidence)
    return ApiResponse(data=ProvenanceAnalyzeResult.model_validate(result))


@router.post(
    "/api/artifacts",
    response_model=ApiResponse[ArtifactCreated],
    status_code=status.HTTP_201_CREATED,
)
def create_artifact(
    payload: ArtifactCreate, db: DbSession, user: CurrentUser
) -> ApiResponse[ArtifactCreated]:
    # Client declarations are not provenance evidence. Require review until trusted origin evidence is verified.
    assessment = RiskAssessmentService().assess(AuthorshipType.INCONCLUSIVE)
    generation = None
    if payload.generation_id is not None:
        generation = db.scalar(
            select(GenerationRecord).where(
                GenerationRecord.id == payload.generation_id,
                GenerationRecord.owner_id == user.id,
            )
        )
        if generation is None:
            raise HTTPException(status_code=404, detail="Generation record not found")
        if generation.content_hash != payload.content_hash:
            raise HTTPException(
                status_code=409,
                detail="Generation record does not match the submitted source",
            )
        if (
            db.scalar(
                select(CodeArtifact.id).where(
                    CodeArtifact.generation_record_id == generation.id
                )
            )
            is not None
        ):
            raise HTTPException(
                status_code=409, detail="Generation record has already been used"
            )
    artifact = CodeArtifact(
        owner_id=user.id,
        generation_record_id=generation.id if generation else None,
        source_code=payload.source_code,
        language=payload.language,
        authorship_type=AuthorshipType.INCONCLUSIVE.value,
        # Metadata is copied only from the server-owned generation row, never from input.
        human_author=None,
        ai_model=generation.ai_model if generation else None,
        prompt_hash=generation.prompt_hash if generation else None,
        content_hash=payload.content_hash,
        risk_class=assessment.risk_class.value,
        approval_status=assessment.approval_status.value,
    )
    db.add(artifact)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409, detail="Generation record has already been used"
        ) from None
    db.refresh(artifact)
    return ApiResponse(
        data=ArtifactCreated(id=artifact.id, passport_id=artifact.passport_id)
    )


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
        statement.order_by(CodeArtifact.created_at.desc(), CodeArtifact.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return ApiResponse(
        data=ArtifactList(items=artifacts, total=total, limit=limit, offset=offset)
    )


@router.get("/api/review/queue", response_model=ApiResponse[ArtifactList])
def review_queue(
    db: DbSession,
    _reviewer: Reviewer,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ApiResponse[ArtifactList]:
    statement = select(CodeArtifact).where(
        CodeArtifact.approval_status == ArtifactApprovalStatus.PENDING.value
    )
    count = db.scalar(select(func.count()).select_from(statement.subquery())) or 0
    artifacts = db.scalars(
        statement.order_by(CodeArtifact.created_at.asc(), CodeArtifact.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return ApiResponse(
        data=ArtifactList(items=artifacts, total=count, limit=limit, offset=offset)
    )


@router.get("/api/artifacts/{artifact_id}", response_model=ApiResponse[ArtifactRead])
def get_artifact(
    artifact_id: UUID, db: DbSession, user: CurrentUser
) -> ApiResponse[ArtifactRead]:
    artifact = db.get(CodeArtifact, artifact_id)
    if artifact is None or not can_read_artifact(artifact, user):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Artifact not found"
        )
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
    return _set_approval(
        artifact_id, db, reviewer, ArtifactApprovalStatus.APPROVED, payload
    )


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
    return _set_approval(
        artifact_id, db, reviewer, ArtifactApprovalStatus.REJECTED, payload
    )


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
    payload: AttestationCreate | None = None,
) -> ApiResponse[AttestationRead]:
    artifact = db.scalar(
        select(CodeArtifact)
        .options(selectinload(CodeArtifact.attestations))
        .where(CodeArtifact.id == artifact_id)
        # Row-level lock: hold the artifact row from the authorization check
        # until the attestation commit, so a concurrent approval change or
        # rejection cannot invalidate the decision (TOCTOU guard).
        .with_for_update()
    )
    if artifact is None or not can_read_artifact(artifact, user):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Artifact not found"
        )
    try:
        # Centralized gate: revalidates the persisted review record for THIS
        # artifact; client-supplied approval fields can never satisfy it.
        authorize_attestation(db, artifact, user)
    except ReviewAuthorizationError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
    if artifact.attestations:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Artifact already has an attestation",
        )
    service: ProvenanceService = request.app.state.provenance_service
    git_evidence = (
        payload.git_evidence.model_dump()
        if payload is not None and payload.git_evidence is not None
        else None
    )
    try:
        result = await service.create_attestation(artifact, git_evidence=git_evidence)
    except ProvenanceUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)
        ) from exc
    attestation = Attestation(
        artifact_id=artifact.id,
        predicate_type=result.predicate_type,
        statement=result.statement,
        dsse_envelope=result.dsse_envelope,
        signature=result.signature,
        rekor_uuid=result.rekor_uuid,
        rekor_log_index=result.rekor_log_index,
        rekor_integrated_time=result.rekor_integrated_time,
        rekor_log_id=result.rekor_log_id,
        rekor_entry_url=result.rekor_entry_url,
        rekor_inclusion_proof=result.rekor_inclusion_proof,
        rekor_verified=result.rekor_verified,
    )
    db.add(attestation)
    try:
        db.commit()
    except IntegrityError:
        # A concurrent request created the attestation first (unique constraint
        # on attestations.artifact_id); surface the same conflict the pre-check
        # would have produced.
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Artifact already has an attestation",
        ) from None
    db.refresh(attestation)
    return ApiResponse(data=attestation)


@router.get("/api/passports/{passport_id}", response_model=ApiResponse[PassportRead])
def get_passport(
    passport_id: str, db: DbSession, user: CurrentUser
) -> ApiResponse[PassportRead]:
    artifact = db.scalar(
        select(CodeArtifact)
        .options(selectinload(CodeArtifact.attestations))
        .where(CodeArtifact.passport_id == passport_id)
    )
    if artifact is None or not can_read_artifact(artifact, user):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Passport not found"
        )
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
    db: DbSession,
    user: CurrentUser,
) -> ApiResponse[GenerationResultRead]:
    service: GenerationService = request.app.state.generation_service
    try:
        result = await service.generate(payload)
    except GenerationUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)
        ) from exc
    content_hash = hashlib.sha256(result.source_code.encode("utf-8")).hexdigest()
    prompt_hash = hashlib.sha256(payload.prompt.encode("utf-8")).hexdigest()
    generation = GenerationRecord(
        owner_id=user.id,
        ai_model=result.ai_model,
        requested_model=result.requested_model,
        provider=result.provider,
        provider_response_id=result.provider_response_id,
        temperature=result.temperature,
        usage=result.usage,
        finish_reason=result.finish_reason,
        provider_metadata=result.provider_metadata,
        generation_timestamp=result.generation_timestamp,
        prompt_hash=prompt_hash,
        content_hash=content_hash,
    )
    db.add(generation)
    db.commit()
    db.refresh(generation)
    return ApiResponse(
        data=GenerationResultRead(
            source_code=result.source_code,
            language=payload.language,
            generation_id=generation.id,
            ai_model=generation.ai_model,
            requested_model=generation.requested_model,
            provider=generation.provider,
            provider_response_id=generation.provider_response_id,
            temperature=generation.temperature,
            generation_timestamp=generation.generation_timestamp,
            prompt_hash=generation.prompt_hash,
            content_hash=generation.content_hash,
        )
    )


def _set_approval(
    artifact_id: UUID,
    db: Session,
    reviewer: User,
    decision: ArtifactApprovalStatus,
    payload: ApprovalRequest | None,
) -> ApiResponse[ApprovalResult]:
    try:
        artifact = load_artifact_for_review(db, artifact_id)
        authorize_review_decision(artifact, reviewer)
        ensure_pending_review(artifact)
    except ReviewAuthorizationError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
    artifact.approval_status = decision.value
    db.add(
        ApprovalAuditLog(
            artifact_id=artifact.id,
            reviewer_id=reviewer.id,
            decision=decision.value,
            reason=payload.reason.strip() if payload and payload.reason else None,
        )
    )
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Artifact approval decision was already recorded",
        ) from None
    db.refresh(artifact)
    return ApiResponse(data=ApprovalResult(artifact=artifact))


@router.get("/api/passports/{passport_id}/bundle")
def export_passport_bundle(
    passport_id: str, db: DbSession, user: CurrentUser
) -> dict[str, Any]:
    """Export a portable JSON bundle; embedded keys are informational only."""
    artifact = db.scalar(
        select(CodeArtifact)
        .options(selectinload(CodeArtifact.attestations))
        .where(CodeArtifact.passport_id == passport_id)
    )
    if artifact is None or not can_read_artifact(artifact, user):
        raise HTTPException(status_code=404, detail="Passport not found")
    if not artifact.attestations:
        raise HTTPException(
            status_code=404, detail="Passport has no signed attestation"
        )
    attestation = artifact.attestations[0]
    # Readable (unsigned) mirror of the signed generation provenance. The
    # authoritative record is predicate.aiModel inside the DSSE payload;
    # offline verification compares this section against the signed values
    # and reports any mismatch.
    generation = None
    if artifact.generation_record_id is not None:
        generation = db.get(GenerationRecord, artifact.generation_record_id)
    if generation is not None:
        ai_generation_provenance = {
            "requested_model": generation.requested_model,
            "actual_model": generation.ai_model,
            "provider": generation.provider,
            "generation_id": str(generation.id),
            "provider_response_id": generation.provider_response_id,
            "prompt_hash": generation.prompt_hash,
            "content_hash": generation.content_hash,
            "generation_timestamp": generation.generation_timestamp,
            "attribution_type": "provider_reported",
        }
    else:
        ai_generation_provenance = {
            "requested_model": None,
            "actual_model": None,
            "provider": None,
            "generation_id": None,
            "provider_response_id": None,
            "prompt_hash": None,
            "content_hash": artifact.content_hash,
            "generation_timestamp": None,
            "attribution_type": None,
        }
    return {
        "schema_version": "code-passport.bundle.v1",
        "passport_id": artifact.passport_id,
        "artifact": {
            "language": artifact.language,
            "authorship_type": artifact.authorship_type,
            "content_hash": artifact.content_hash,
            "source_code": artifact.source_code,
            "created_at": artifact.created_at.isoformat()
            if artifact.created_at
            else None,
        },
        "ai_generation_provenance": ai_generation_provenance,
        "attestation": {
            "predicate_type": attestation.predicate_type,
            "statement": attestation.statement,
            "dsse_envelope": attestation.dsse_envelope,
            "rekor": {
                "uuid": attestation.rekor_uuid,
                "log_index": attestation.rekor_log_index,
                "integrated_time": attestation.rekor_integrated_time,
                "log_id": attestation.rekor_log_id,
                "entry_url": attestation.rekor_entry_url,
                "inclusion_proof": attestation.rekor_inclusion_proof,
                "verified_at_creation": attestation.rekor_verified,
                "status": attestation.rekor_status,
            },
        },
    }


@router.post("/api/passports/verify")
def verify_passport_bundle(payload: dict[str, Any]) -> dict[str, Any]:
    """Verify an imported bundle offline with caller-supplied trust anchors."""
    bundle = payload.get("bundle")
    trusted_key = payload.get("trusted_public_key_pem")
    if not isinstance(bundle, dict) or not isinstance(trusted_key, (str, bytes)):
        raise HTTPException(
            status_code=422, detail="bundle and trusted_public_key_pem are required"
        )
    artifact = bundle.get("artifact") or {}
    attestation = bundle.get("attestation") or {}
    result = verify_offline_passport(
        {
            "dsse_envelope": attestation.get("dsse_envelope"),
            "ai_generation_provenance": bundle.get("ai_generation_provenance"),
            "rekor": (attestation.get("rekor") or {}),
        },
        trusted_public_key_pem=trusted_key,
        source_code=artifact.get("source_code"),
        trusted_rekor_public_key_pem=payload.get("trusted_rekor_public_key_pem"),
        expected_rekor_origin=payload.get("expected_rekor_origin"),
    )
    return {"data": result}


@router.get("/api/passports/{passport_id}/rekor/verify")
async def retrieve_and_verify_rekor_evidence(
    passport_id: str, db: DbSession, user: CurrentUser
) -> dict[str, Any]:
    """Retrieve a stored Rekor entry and validate its signed checkpoint and inclusion path."""
    artifact = db.scalar(
        select(CodeArtifact)
        .options(selectinload(CodeArtifact.attestations))
        .where(CodeArtifact.passport_id == passport_id)
    )
    if artifact is None or not can_read_artifact(artifact, user):
        raise HTTPException(status_code=404, detail="Passport not found")
    if not artifact.attestations or not artifact.attestations[0].rekor_uuid:
        raise HTTPException(status_code=404, detail="Passport has no Rekor entry")
    settings = get_settings()
    if not settings.rekor_public_key:
        raise HTTPException(
            status_code=503, detail="REKOR_PUBLIC_KEY trust anchor is not configured"
        )
    if not settings.rekor_origin:
        raise HTTPException(status_code=503, detail="REKOR_ORIGIN is not configured")
    attestation = artifact.attestations[0]
    client = RekorClient(
        base_url=settings.rekor_url,
        timeout=settings.rekor_timeout,
        enabled=True,
    )
    fetched = await asyncio.to_thread(client.get_entry, attestation.rekor_uuid)
    if not fetched.get("ok"):
        raise HTTPException(
            status_code=502, detail=fetched.get("error", "Rekor retrieval failed")
        )
    raw = fetched.get("raw") or {}
    verification = raw.get("verification") or {}
    inclusion = verification.get("inclusionProof")
    encoded_body = raw.get("body")
    if not isinstance(inclusion, dict) or not isinstance(encoded_body, str):
        raise HTTPException(
            status_code=502, detail="Rekor response lacks inclusion evidence"
        )
    proof = {
        "logIndex": inclusion.get("logIndex"),
        "treeSize": inclusion.get("treeSize"),
        "rootHash": inclusion.get("rootHash"),
        "hashes": inclusion.get("hashes", []),
        "checkpoint": inclusion.get("checkpoint"),
        "canonicalized_entry_b64": encoded_body,
    }
    try:
        canonicalized = base64.b64decode(encoded_body, validate=True)
    except (ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=502, detail="Rekor entry body is invalid"
        ) from exc
    binding = entry_binds_envelope(fetched.get("body"), attestation.dsse_envelope)
    proof["entry_binding"] = binding
    if not binding.get("bound"):
        proof.update(
            status="entry_binding_failed",
            verification_error=binding.get("reason"),
        )
        attestation.rekor_verified = False
        attestation.rekor_inclusion_proof = proof
        db.commit()
        return {
            "data": {
                "valid": False,
                "status": "entry_binding_failed",
                "error": binding.get("reason"),
                "uuid": attestation.rekor_uuid,
            }
        }
    try:
        checkpoint = verify_signed_checkpoint(
            proof.get("checkpoint", ""),
            trusted_log_public_key_pem=settings.rekor_public_key,
            expected_origin=settings.rekor_origin,
        )
        # Rekor v1's top-level log_index is global across shards; the inclusion
        # proof's logIndex is local to the tree named by the signed checkpoint.
        # verify_rekor_inclusion validates that proof index against the signed
        # tree size and root, so the two index values are not interchangeable.
        verified = verify_rekor_inclusion(
            canonicalized_entry=canonicalized,
            inclusion_proof=proof,
            trusted_log_public_key_pem=settings.rekor_public_key,
            expected_origin=settings.rekor_origin,
        )
    except (RekorProofError, ValueError, TypeError) as exc:
        checkpoint_failed = (
            "checkpoint" in str(exc).lower() or "signature" in str(exc).lower()
        )
        verification_status = (
            "checkpoint_signature_invalid"
            if checkpoint_failed
            else "inclusion_proof_invalid"
        )
        proof.update(status=verification_status, verification_error=str(exc))
        attestation.rekor_verified = False
        attestation.rekor_inclusion_proof = proof
        db.commit()
        return {
            "data": {
                "valid": False,
                "status": verification_status,
                "error": str(exc),
                "uuid": attestation.rekor_uuid,
            }
        }
    proof["status"] = "inclusion_verified"
    attestation.rekor_inclusion_proof = proof
    attestation.rekor_verified = True
    db.commit()
    return {
        "data": {
            "valid": True,
            "status": "inclusion_verified",
            "uuid": attestation.rekor_uuid,
            "log_index": fetched.get("log_index"),
            "integrated_time": fetched.get("integrated_time"),
            "log_id": fetched.get("log_id"),
            "entry_url": fetched.get("entry_url"),
            "inclusion": verified,
        }
    }
