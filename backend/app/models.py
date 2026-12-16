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
    password_hash: Mapped[str | None] = mapped_column(String(512), nullable=True)
    role: Mapped[str] = mapped_column(String(20), default="user", index=True)
    is_active: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class CodeArtifact(Base):
    __tablename__ = "code_artifacts"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    passport_id: Mapped[str] = mapped_column(
        String(48), unique=True, index=True, default=lambda: f"CP-{uuid.uuid4()}"
    )
    owner_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id"), nullable=True, index=True)
    source_code: Mapped[str] = mapped_column(Text)
    language: Mapped[str] = mapped_column(String(80))
    authorship_type: Mapped[str] = mapped_column(String(32), index=True)
    human_author: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ai_model: Mapped[str | None] = mapped_column(String(255), nullable=True)
    prompt_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    content_hash: Mapped[str] = mapped_column(String(64), index=True)
    risk_class: Mapped[str] = mapped_column(String(16))
    approval_status: Mapped[str] = mapped_column(String(16), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    attestations: Mapped[list[Attestation]] = relationship(
        back_populates="artifact",
        cascade="all, delete-orphan",
        order_by="Attestation.created_at",
    )
    approval_events: Mapped[list[ApprovalAuditLog]] = relationship(back_populates="artifact")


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
    rekor_log_index: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    artifact: Mapped[CodeArtifact] = relationship(back_populates="attestations")


class ApprovalAuditLog(Base):
    """Append-only decision record. No API exposes update or delete operations."""

    __tablename__ = "approval_audit_logs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    artifact_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("code_artifacts.id"), index=True)
    reviewer_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), index=True)
    decision: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    artifact: Mapped[CodeArtifact] = relationship(back_populates="approval_events")
    reviewer: Mapped[User] = relationship()
