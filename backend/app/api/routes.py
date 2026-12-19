from __future__ import annotations

import asyncio
import base64
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.config import get_settings
from app.db import get_db
from app.models import ArtifactApprovalStatus, Attestation, AuthorshipType, CodeArtifact
from app.schemas import (
    ApiResponse,
    ArtifactCreate,
    ArtifactCreated,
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
from app.services.generation import GenerationService, GenerationUnavailableError
from app.services.provenance import ProvenanceService, ProvenanceUnavailableError
from crypto.offline import verify_offline_passport
from crypto.rekor import RekorClient
from crypto.rekor_proof import RekorProofError, verify_rekor_inclusion
from app.services.risk import RiskAssessmentService

router = APIRouter()
DbSession = Annotated[Session, Depends(get_db)]


@router.post(
    "/api/provenance/analyze", response_model=ApiResponse[ProvenanceAnalyzeResult]
)
def analyze_artifact_provenance(
    payload: ProvenanceAnalyzeRequest,
) -> ApiResponse[ProvenanceAnalyzeResult]:
    result = analyze_provenance(payload.source_code, payload.evidence)
    return ApiResponse(data=ProvenanceAnalyzeResult.model_validate(result))


@router.post(
    "/api/artifacts",
    response_model=ApiResponse[ArtifactCreated],
    status_code=status.HTTP_201_CREATED,
)
def create_artifact(
    payload: ArtifactCreate, db: DbSession
) -> ApiResponse[ArtifactCreated]:
    # Client declarations are not provenance evidence. Require review until trusted origin evidence is verified.
    assessment = RiskAssessmentService().assess(AuthorshipType.INCONCLUSIVE)
    artifact = CodeArtifact(
        source_code=payload.source_code,
        language=payload.language,
        authorship_type=AuthorshipType.INCONCLUSIVE.value,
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
    return ApiResponse(
        data=ArtifactCreated(id=artifact.id, passport_id=artifact.passport_id)
    )


@router.get("/api/artifacts", response_model=ApiResponse[ArtifactList])
def list_artifacts(
    db: DbSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ApiResponse[ArtifactList]:
    total = db.scalar(select(func.count()).select_from(CodeArtifact)) or 0
    artifacts = db.scalars(
        select(CodeArtifact)
        .order_by(CodeArtifact.created_at.desc(), CodeArtifact.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return ApiResponse(
        data=ArtifactList(items=artifacts, total=total, limit=limit, offset=offset)
    )


@router.get("/api/artifacts/{artifact_id}", response_model=ApiResponse[ArtifactRead])
def get_artifact(artifact_id: UUID, db: DbSession) -> ApiResponse[ArtifactRead]:
    artifact = db.get(CodeArtifact, artifact_id)
    if artifact is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Artifact not found"
        )
    return ApiResponse(data=artifact)


@router.post(
    "/api/artifacts/{artifact_id}/approve",
    response_model=ApiResponse[ApprovalResult],
)
def approve_artifact(artifact_id: UUID, db: DbSession) -> ApiResponse[ApprovalResult]:
    return _set_approval(artifact_id, db, ArtifactApprovalStatus.APPROVED)


@router.post(
    "/api/artifacts/{artifact_id}/reject",
    response_model=ApiResponse[ApprovalResult],
)
def reject_artifact(artifact_id: UUID, db: DbSession) -> ApiResponse[ApprovalResult]:
    return _set_approval(artifact_id, db, ArtifactApprovalStatus.REJECTED)


@router.post(
    "/api/artifacts/{artifact_id}/attest",
    response_model=ApiResponse[AttestationRead],
    status_code=status.HTTP_201_CREATED,
)
async def attest_artifact(
    artifact_id: UUID,
    db: DbSession,
    request: Request,
) -> ApiResponse[AttestationRead]:
    artifact = db.scalar(
        select(CodeArtifact)
        .options(selectinload(CodeArtifact.attestations))
        .where(CodeArtifact.id == artifact_id)
    )
    if artifact is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Artifact not found"
        )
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
    db.commit()
    db.refresh(attestation)
    return ApiResponse(data=attestation)


@router.get("/api/passports/{passport_id}", response_model=ApiResponse[PassportRead])
def get_passport(passport_id: str, db: DbSession) -> ApiResponse[PassportRead]:
    artifact = db.scalar(
        select(CodeArtifact)
        .options(selectinload(CodeArtifact.attestations))
        .where(CodeArtifact.passport_id == passport_id)
    )
    if artifact is None:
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
) -> ApiResponse[GenerationResultRead]:
    service: GenerationService = request.app.state.generation_service
    try:
        result = await service.generate(payload)
    except GenerationUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)
        ) from exc
    return ApiResponse(data=GenerationResultRead.model_validate(result))


def _set_approval(
    artifact_id: UUID,
    db: Session,
    decision: ArtifactApprovalStatus,
) -> ApiResponse[ApprovalResult]:
    artifact = db.get(CodeArtifact, artifact_id)
    if artifact is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Artifact not found"
        )
    if artifact.approval_status != ArtifactApprovalStatus.PENDING.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Artifact approval is already {artifact.approval_status}",
        )
    artifact.approval_status = decision.value
    db.commit()
    db.refresh(artifact)
    return ApiResponse(data=ApprovalResult(artifact=artifact))


@router.get("/api/passports/{passport_id}/bundle")
def export_passport_bundle(passport_id: str, db: DbSession) -> dict[str, Any]:
    """Export a portable JSON bundle; embedded keys are informational only."""
    artifact = db.scalar(
        select(CodeArtifact)
        .options(selectinload(CodeArtifact.attestations))
        .where(CodeArtifact.passport_id == passport_id)
    )
    if artifact is None:
        raise HTTPException(status_code=404, detail="Passport not found")
    if not artifact.attestations:
        raise HTTPException(
            status_code=404, detail="Passport has no signed attestation"
        )
    attestation = artifact.attestations[0]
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
    passport_id: str, db: DbSession
) -> dict[str, Any]:
    """Retrieve a stored Rekor entry and validate its signed checkpoint and inclusion path."""
    artifact = db.scalar(
        select(CodeArtifact)
        .options(selectinload(CodeArtifact.attestations))
        .where(CodeArtifact.passport_id == passport_id)
    )
    if artifact is None:
        raise HTTPException(status_code=404, detail="Passport not found")
    if not artifact.attestations or not artifact.attestations[0].rekor_uuid:
        raise HTTPException(status_code=404, detail="Passport has no Rekor entry")
    settings = get_settings()
    if not settings.rekor_public_key:
        raise HTTPException(
            status_code=503, detail="REKOR_PUBLIC_KEY trust anchor is not configured"
        )
    attestation = artifact.attestations[0]
    client = RekorClient(base_url=settings.rekor_url, enabled=True)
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
        verified = verify_rekor_inclusion(
            canonicalized_entry=canonicalized,
            inclusion_proof=proof,
            trusted_log_public_key_pem=settings.rekor_public_key,
            expected_origin=settings.rekor_origin,
        )
    except (RekorProofError, ValueError, TypeError) as exc:
        attestation.rekor_verified = False
        attestation.rekor_inclusion_proof = proof
        db.commit()
        return {
            "data": {
                "valid": False,
                "error": str(exc),
                "uuid": attestation.rekor_uuid,
            }
        }
    attestation.rekor_inclusion_proof = proof
    attestation.rekor_verified = True
    db.commit()
    return {
        "data": {
            "valid": True,
            "uuid": attestation.rekor_uuid,
            "log_index": fetched.get("log_index"),
            "integrated_time": fetched.get("integrated_time"),
            "log_id": fetched.get("log_id"),
            "entry_url": fetched.get("entry_url"),
            "inclusion": verified,
        }
    }
