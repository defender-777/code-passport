from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Generic, TypeVar
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    computed_field,
    field_validator,
)

from app.models import ArtifactApprovalStatus, AuthorshipType, RiskClass

T = TypeVar("T")


class ApiResponse(BaseModel, Generic[T]):
    data: T


class ArtifactCreate(BaseModel):
    source_code: str = Field(min_length=1)
    language: str = Field(min_length=1, max_length=80)
    authorship_type: AuthorshipType = AuthorshipType.INCONCLUSIVE
    human_author: str | None = Field(default=None, max_length=255)
    ai_model: str | None = Field(default=None, max_length=255)
    prompt: str | None = None

    @field_validator("source_code", "language")
    @classmethod
    def reject_blank_values(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be blank")
        return value

    @computed_field
    @property
    def content_hash(self) -> str:
        return hashlib.sha256(self.source_code.encode("utf-8")).hexdigest()

    @computed_field
    @property
    def prompt_hash(self) -> str | None:
        if self.prompt is None:
            return None
        return hashlib.sha256(self.prompt.encode("utf-8")).hexdigest()


class ArtifactRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    passport_id: str
    source_code: str
    language: str
    authorship_type: AuthorshipType
    human_author: str | None
    ai_model: str | None
    prompt_hash: str | None
    content_hash: str
    risk_class: RiskClass
    approval_status: ArtifactApprovalStatus
    created_at: datetime


class ArtifactCreated(BaseModel):
    id: UUID
    passport_id: str


class ArtifactList(BaseModel):
    items: list[ArtifactRead]
    total: int
    limit: int
    offset: int


class ApprovalResult(BaseModel):
    artifact: ArtifactRead


class AttestationRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    artifact_id: UUID
    predicate_type: str
    statement: dict
    dsse_envelope: dict
    signature: str
    rekor_uuid: str | None
    rekor_log_index: int | None
    rekor_integrated_time: int | None
    rekor_log_id: str | None
    rekor_entry_url: str | None
    rekor_inclusion_proof: dict | None
    rekor_verified: bool
    created_at: datetime


class PassportRead(BaseModel):
    passport_id: str
    artifact: ArtifactRead
    attestations: list[AttestationRead]


class GenerationRequest(BaseModel):
    prompt: str = Field(min_length=1)
    language: str = Field(min_length=1, max_length=80)

    @field_validator("prompt", "language")
    @classmethod
    def reject_blank_values(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be blank")
        return value


class GenerationResultRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    source_code: str
    language: str
    ai_model: str | None
    prompt_hash: str
    content_hash: str


class HealthRead(BaseModel):
    status: str
    database: str


class UserCreate(BaseModel):
    email: EmailStr
    username: str = Field(min_length=1, max_length=100)


class UserRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    email: EmailStr
    username: str
    created_at: datetime


class ProvenanceAnalyzeRequest(BaseModel):
    source_code: str = Field(min_length=1)
    evidence: list[dict] = Field(default_factory=list, max_length=50)

    @field_validator("source_code")
    @classmethod
    def reject_blank_source(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be blank")
        return value


class ProvenanceAnalyzeResult(BaseModel):
    attribution: str
    confidence: float
    basis: str
    content_hash: str
    evidence: list[dict]
    limitations: list[str]
    next_evidence_required: list[str]
