from __future__ import annotations

import enum
import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    false,
    func,
    text,
)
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


class DevelopmentSessionStatus(str, enum.Enum):
    ACTIVE = "active"
    PAUSED = "paused"
    COMPLETED = "completed"


class EvidenceEventType(str, enum.Enum):
    FILE_CREATED = "file_created"
    FILE_MODIFIED = "file_modified"
    FILE_DELETED = "file_deleted"
    FILE_RENAMED = "file_renamed"
    SESSION_STARTED = "session_started"
    SESSION_STOPPED = "session_stopped"
    BRANCH_CHANGED = "branch_changed"
    COMMIT_CREATED = "commit_created"
    REPOSITORY_CHANGED = "repository_changed"
    TEST_RUN = "test_run"
    BUILD_RUN = "build_run"
    AGENT_ACTIVITY = "agent_activity"
    SESSION_PAUSED = "session_paused"
    SESSION_RESUMED = "session_resumed"
    AUTHORSHIP_CONFIRMED = "authorship_confirmed"


class ArtifactApprovalStatus(str, enum.Enum):
    NOT_REQUIRED = "not_required"
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(
            "role IN ('user', 'reviewer', 'admin')", name="ck_users_role_valid"
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    username: Mapped[str] = mapped_column(String(100), unique=True, index=True)
    password_hash: Mapped[str | None] = mapped_column(String(512), nullable=True)
    role: Mapped[str] = mapped_column(
        String(20), default="user", server_default="user", index=True
    )
    is_active: Mapped[bool] = mapped_column(default=True, server_default="1")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class GenerationRecord(Base):
    """Server-recorded OpenRouter output and hashes; never accepted from a client."""

    __tablename__ = "generation_records"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    owner_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id"), index=True
    )
    ai_model: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Additive generation-provenance metadata (migration 0008). All nullable:
    # rows recorded before this migration keep NULLs and are never assigned
    # invented identities.
    requested_model: Mapped[str | None] = mapped_column(String(255), nullable=True)
    provider: Mapped[str | None] = mapped_column(String(255), nullable=True)
    provider_response_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    temperature: Mapped[float | None] = mapped_column(Float, nullable=True)
    usage: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    finish_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    provider_metadata: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    generation_timestamp: Mapped[str | None] = mapped_column(String(64), nullable=True)
    prompt_hash: Mapped[str] = mapped_column(String(64))
    content_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class CodeArtifact(Base):
    __tablename__ = "code_artifacts"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    passport_id: Mapped[str] = mapped_column(
        String(48), unique=True, index=True, default=lambda: f"CP-{uuid.uuid4()}"
    )
    owner_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id"), nullable=True, index=True
    )
    generation_record_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("generation_records.id"), nullable=True, unique=True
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
    approval_events: Mapped[list[ApprovalAuditLog]] = relationship(
        back_populates="artifact"
    )


class Attestation(Base):
    __tablename__ = "attestations"
    __table_args__ = (
        UniqueConstraint("artifact_id", name="uq_attestations_artifact_id"),
    )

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
    rekor_verified: Mapped[bool] = mapped_column(
        default=False, server_default=false(), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    artifact: Mapped[CodeArtifact] = relationship(back_populates="attestations")

    @property
    def rekor_status(self) -> str:
        evidence = self.rekor_inclusion_proof or {}
        status = evidence.get("status") if isinstance(evidence, dict) else None
        if isinstance(status, str):
            return status
        if self.rekor_verified:
            return "inclusion_verified"
        if self.rekor_uuid:
            return "submission_succeeded_entry_retrieval_pending"
        return "rekor_not_configured"


class ApprovalAuditLog(Base):
    """Append-only decision record. No API exposes update or delete operations."""

    __tablename__ = "approval_audit_logs"
    __table_args__ = (
        CheckConstraint(
            "decision IN ('approved', 'rejected')", name="ck_approval_decision_valid"
        ),
        UniqueConstraint("artifact_id", name="uq_approval_audit_logs_artifact_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    artifact_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("code_artifacts.id")
    )
    reviewer_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id"), index=True
    )
    decision: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    artifact: Mapped[CodeArtifact] = relationship(back_populates="approval_events")
    reviewer: Mapped[User] = relationship()


def _evidence_event_type_values() -> str:
    return ", ".join(f"'{event_type.value}'" for event_type in EvidenceEventType)


class DevelopmentSession(Base):
    """A developer's tracked IDE work session for one repository.

    Sessions and their evidence are supporting records only: they never assert
    human or AI authorship.
    """

    __tablename__ = "development_sessions"
    __table_args__ = (
        CheckConstraint(
            "status IN ('active', 'paused', 'completed')",
            name="ck_development_sessions_status_valid",
        ),
        Index(
            "uq_development_sessions_active_owner_repo",
            "owner_id",
            "repository_identifier",
            unique=True,
            sqlite_where=text("status = 'active'"),
            postgresql_where=text("status = 'active'"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    owner_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id"), index=True
    )
    repository_identifier: Mapped[str] = mapped_column(String(255), index=True)
    repository_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    git_branch: Mapped[str | None] = mapped_column(String(255), nullable=True)
    start_commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    end_commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(
        String(16), default=DevelopmentSessionStatus.ACTIVE.value, index=True
    )
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ended_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    events: Mapped[list[EvidenceEvent]] = relationship(
        back_populates="session",
        cascade="all, delete-orphan",
        order_by="EvidenceEvent.occurred_at",
    )


class EvidenceEvent(Base):
    """Supporting evidence from an IDE session. Never stores source content.

    Newer events carry a per-session hash chain (sequence, prev_hash, event_hash)
    computed server-side from canonical JSON. Legacy events created before the
    chain existed keep null chain fields and are reported as unverifiable.
    """

    __tablename__ = "evidence_events"
    __table_args__ = (
        CheckConstraint(
            f"event_type IN ({_evidence_event_type_values()})",
            name="ck_evidence_events_type_valid",
        ),
        UniqueConstraint(
            "session_id", "event_id", name="uq_evidence_events_session_event"
        ),
        Index(
            "uq_evidence_events_session_commit",
            "session_id",
            "commit_sha",
            unique=True,
            sqlite_where=text("event_type = 'commit_created'"),
            postgresql_where=text("event_type = 'commit_created'"),
        ),
        Index(
            "ix_evidence_events_session_sequence",
            "session_id",
            "sequence",
            unique=False,
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    event_id: Mapped[str] = mapped_column(String(64))
    session_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("development_sessions.id", ondelete="CASCADE"), index=True
    )
    owner_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id"), index=True
    )
    event_type: Mapped[str] = mapped_column(String(32), index=True)
    relative_path: Mapped[str] = mapped_column(String(1024))
    previous_relative_path: Mapped[str | None] = mapped_column(
        String(1024), nullable=True
    )
    content_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    git_branch: Mapped[str | None] = mapped_column(String(255), nullable=True)
    commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    parent_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    repository_identifier: Mapped[str | None] = mapped_column(
        String(255), nullable=True
    )
    artifact_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("code_artifacts.id", ondelete="SET NULL"), nullable=True
    )
    details: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    sequence: Mapped[int | None] = mapped_column(Integer, nullable=True)
    prev_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    event_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    evidence_source: Mapped[str] = mapped_column(
        String(100), default="vscode-extension"
    )
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    session: Mapped[DevelopmentSession] = relationship(back_populates="events")


class RoleAuditLog(Base):
    """Append-only administrative role-change record.

    Written by the admin user-management API and the provisioning CLI. No API
    exposes update or delete operations. ``admin_id`` is NULL only for
    trusted local CLI bootstrap runs that happen outside any session.
    """

    __tablename__ = "role_audit_logs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    admin_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id"), nullable=True, index=True
    )
    target_user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id"), index=True
    )
    previous_role: Mapped[str] = mapped_column(String(20))
    new_role: Mapped[str] = mapped_column(String(20))
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class DevelopmentPassport(Base):
    """Consolidated development-session evidence bound to one review artifact.

    ``evidence_summary`` is the canonical, server-built snapshot of the linked
    sessions; ``evidence_digest`` is its SHA-256. Submission creates the
    standard review artifact whose content hash equals the digest, so the
    existing reviewer-approval, owner-attestation and DSSE/Rekor flow signs
    exactly this evidence. No authorship claim is stored: attribution remains
    inconclusive, and observed agent events keep their own classification.
    """

    __tablename__ = "development_passports"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    passport_id: Mapped[str] = mapped_column(
        String(48), unique=True, index=True, default=lambda: f"CP-{uuid.uuid4()}"
    )
    owner_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(255))
    repository_identifier: Mapped[str] = mapped_column(String(255), index=True)
    git_branch: Mapped[str | None] = mapped_column(String(255), nullable=True)
    session_ids: Mapped[list] = mapped_column(JSON, default=list)
    evidence_summary: Mapped[dict] = mapped_column(JSON)
    evidence_digest: Mapped[str] = mapped_column(String(64), index=True)
    event_count: Mapped[int] = mapped_column(Integer, default=0)
    commit_count: Mapped[int] = mapped_column(Integer, default=0)
    agent_event_count: Mapped[int] = mapped_column(Integer, default=0)
    attribution_classification: Mapped[str] = mapped_column(
        String(32), default="inconclusive", server_default="inconclusive"
    )
    artifact_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("code_artifacts.id"), nullable=True, unique=True
    )
    submitted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


_DEVELOPMENT_SESSIONS_ID = "development_sessions.id"
_CODE_FILE_REVISIONS_ID = "code_file_revisions.id"
_ON_DELETE_SET_NULL = "SET NULL"


class AttributionProvenance(str, enum.Enum):
    VERIFIED = "verified"
    USER_CONFIRMED = "user_confirmed"
    OBSERVED = "observed"
    INFERRED = "inferred"
    UNKNOWN = "unknown"


class ContributionType(str, enum.Enum):
    AI_GENERATED = "ai_generated"
    HUMAN_WRITTEN = "human_written"
    HUMAN_MODIFIED = "human_modified"
    COLLABORATIVE = "collaborative"
    UNKNOWN = "unknown"


class ContributorType(str, enum.Enum):
    HUMAN = "human"
    AI_AGENT = "ai_agent"
    MIXED = "mixed"
    UNKNOWN = "unknown"


def _enum_values(enum_type: type[enum.Enum]) -> str:
    return ", ".join(f"'{member.value}'" for member in enum_type)


class CodeFileRevision(Base):
    """One hashed snapshot of one file at one revision.

    Only per-line SHA-256 digests and a file digest are stored: source content
    never leaves the developer machine. Revisions form the deterministic anchor
    used to map attribution from an earlier snapshot to the next one.
    """

    __tablename__ = "code_file_revisions"
    __table_args__ = (
        UniqueConstraint(
            "owner_id",
            "repository_identifier",
            "relative_path",
            "revision_label",
            name="uq_code_file_revisions_owner_file_revision",
        ),
        Index(
            "ix_code_file_revisions_owner_repository_path",
            "owner_id",
            "repository_identifier",
            "relative_path",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    owner_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id"), index=True
    )
    session_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid,
        ForeignKey(_DEVELOPMENT_SESSIONS_ID, ondelete=_ON_DELETE_SET_NULL),
        nullable=True,
    )
    repository_identifier: Mapped[str] = mapped_column(String(255), index=True)
    relative_path: Mapped[str] = mapped_column(String(1024), index=True)
    previous_relative_path: Mapped[str | None] = mapped_column(
        String(1024), nullable=True
    )
    revision_label: Mapped[str] = mapped_column(String(100), index=True)
    commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    parent_commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    git_branch: Mapped[str | None] = mapped_column(String(255), nullable=True)
    change_kind: Mapped[str | None] = mapped_column(String(16), nullable=True)
    file_digest: Mapped[str] = mapped_column(String(64))
    line_hashes: Mapped[list] = mapped_column(JSON, default=list)
    # Digest of the evidence that produced this revision's attribution. A
    # repeated submission for the same snapshot with a different signature is
    # reconciled as a new superseding revision instead of returning stale data.
    evidence_signature: Mapped[str | None] = mapped_column(String(64), nullable=True)
    supersedes_revision_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid,
        ForeignKey(_CODE_FILE_REVISIONS_ID, ondelete=_ON_DELETE_SET_NULL),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class CodeAttribution(Base):
    """An evidence-backed attribution for one contiguous line region.

    Rows are append-only history: a later revision creates new rows that point
    at the row they were derived from (``source_attribution_id``), so earlier
    contribution history is preserved rather than overwritten.
    """

    __tablename__ = "code_attributions"
    __table_args__ = (
        CheckConstraint(
            f"provenance IN ({_enum_values(AttributionProvenance)})",
            name="ck_code_attributions_provenance_valid",
        ),
        CheckConstraint(
            f"contribution_type IN ({_enum_values(ContributionType)})",
            name="ck_code_attributions_contribution_valid",
        ),
        CheckConstraint(
            f"contributor_type IN ({_enum_values(ContributorType)})",
            name="ck_code_attributions_contributor_valid",
        ),
        CheckConstraint(
            "start_line >= 1 AND end_line >= start_line",
            name="ck_code_attributions_line_range_valid",
        ),
        Index(
            "ix_code_attributions_owner_repository_path",
            "owner_id",
            "repository_identifier",
            "relative_path",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    owner_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id"), index=True
    )
    revision_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey(_CODE_FILE_REVISIONS_ID, ondelete="CASCADE"), index=True
    )
    repository_identifier: Mapped[str] = mapped_column(String(255), index=True)
    relative_path: Mapped[str] = mapped_column(String(1024), index=True)
    commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    parent_commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    start_line: Mapped[int] = mapped_column(Integer)
    end_line: Mapped[int] = mapped_column(Integer)
    line_hashes: Mapped[list] = mapped_column(JSON, default=list)
    region_hash: Mapped[str] = mapped_column(String(64))
    contribution_type: Mapped[str] = mapped_column(String(32), index=True)
    contributor_type: Mapped[str] = mapped_column(String(16))
    provenance: Mapped[str] = mapped_column(String(16), index=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    basis: Mapped[str] = mapped_column(String(120))
    agent_identity: Mapped[str | None] = mapped_column(String(120), nullable=True)
    model_identifier: Mapped[str | None] = mapped_column(String(255), nullable=True)
    session_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid,
        ForeignKey(_DEVELOPMENT_SESSIONS_ID, ondelete=_ON_DELETE_SET_NULL),
        nullable=True,
    )
    evidence_event_ids: Mapped[list] = mapped_column(JSON, default=list)
    source_attribution_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid,
        ForeignKey("code_attributions.id", ondelete=_ON_DELETE_SET_NULL),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class CodeAttributionEvent(Base):
    """History of how an attribution changed between revisions."""

    __tablename__ = "code_attribution_events"
    __table_args__ = (
        CheckConstraint(
            "event_type IN ('created', 'preserved', 'modified', 'renamed', "
            "'deleted', 'uncertain', 'conflict', 'inserted')",
            name="ck_code_attribution_events_type_valid",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    owner_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id"), index=True
    )
    attribution_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("code_attributions.id", ondelete="CASCADE"), nullable=True
    )
    revision_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey(_CODE_FILE_REVISIONS_ID, ondelete="CASCADE"), index=True
    )
    repository_identifier: Mapped[str] = mapped_column(String(255), index=True)
    relative_path: Mapped[str] = mapped_column(String(1024))
    event_type: Mapped[str] = mapped_column(String(16), index=True)
    from_commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    to_commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    detail: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class VerificationScorecard(Base):
    """Append-only verification scorecard bound to one evidence snapshot.

    Each row records the exact evidence snapshot it was computed from, so a
    stored score is never presented as current when the underlying evidence
    changes: the API compares the stored ``snapshot_digest`` with a freshly
    built snapshot. Historical rows are preserved and never mutated, and no
    previously signed artifact or attestation is touched.
    """

    __tablename__ = "verification_scorecards"
    __table_args__ = (
        CheckConstraint(
            "(artifact_id IS NOT NULL AND development_passport_id IS NULL) "
            "OR (artifact_id IS NULL AND development_passport_id IS NOT NULL)",
            name="ck_verification_scorecards_subject",
        ),
        UniqueConstraint(
            "subject_key",
            "snapshot_digest",
            "scoring_definition_version",
            name="uq_verification_scorecards_snapshot",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    subject_key: Mapped[str] = mapped_column(String(80), index=True)
    artifact_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("code_artifacts.id"), nullable=True, index=True
    )
    development_passport_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("development_passports.id"), nullable=True, index=True
    )
    requested_by: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id"), index=True
    )
    snapshot_digest: Mapped[str] = mapped_column(String(64), index=True)
    snapshot: Mapped[dict] = mapped_column(JSON)
    result: Mapped[dict] = mapped_column(JSON)
    overall_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    classification: Mapped[str] = mapped_column(String(32))
    evidence_completeness: Mapped[float] = mapped_column(Float, default=0.0)
    scoring_definition_version: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
