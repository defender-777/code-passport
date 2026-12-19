from __future__ import annotations

import enum
import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, JSON, String, Text, Uuid, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


class AuthorshipType(str, enum.Enum):
    HUMAN_ONLY = "human_only"
    AI_ASSISTED = "ai_assisted"
    AI_AUTONOMOUS = "ai_autonomous"
    INCONCLUSIVE = "inconclusive"


class RiskClass(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ArtifactApprovalStatus(str, enum.Enum):
    NOT_REQUIRED = "not_required"
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    username: Mapped[str] = mapped_column(String(100), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class CodeArtifact(Base):
    __tablename__ = "code_artifacts"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    passport_id: Mapped[str] = mapped_column(
        String(48), unique=True, index=True, default=lambda: f"CP-{uuid.uuid4()}"
    )
    source_code: Mapped[str] = mapped_column(Text)
    language: Mapped[str] = mapped_column(String(80))
    authorship_type: Mapped[str] = mapped_column(String(32), index=True)
    human_author: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ai_model: Mapped[str | None] = mapped_column(String(255), nullable=True)
    prompt_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    content_hash: Mapped[str] = mapped_column(String(64), index=True)
    risk_class: Mapped[str] = mapped_column(String(16))
    approval_status: Mapped[str] = mapped_column(String(16), index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    attestations: Mapped[list[Attestation]] = relationship(
        back_populates="artifact",
        cascade="all, delete-orphan",
        order_by="Attestation.created_at",
    )


class Attestation(Base):
    __tablename__ = "attestations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    artifact_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("code_artifacts.id", ondelete="CASCADE"), index=True
    )
    predicate_type: Mapped[str] = mapped_column(String(255))
    statement: Mapped[dict] = mapped_column(JSON)
    dsse_envelope: Mapped[dict] = mapped_column(JSON)
    signature: Mapped[str] = mapped_column(Text)
    rekor_uuid: Mapped[str | None] = mapped_column(
        String(128), nullable=True, index=True
    )
    rekor_log_index: Mapped[int | None] = mapped_column(Integer, nullable=True)
    rekor_integrated_time: Mapped[int | None] = mapped_column(Integer, nullable=True)
    rekor_log_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    rekor_entry_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    rekor_inclusion_proof: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    rekor_verified: Mapped[bool] = mapped_column(default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    artifact: Mapped[CodeArtifact] = relationship(back_populates="attestations")
