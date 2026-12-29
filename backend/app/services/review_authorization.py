"""Centralized reviewer authorization for review decisions and attestation issuance.

Every path that records a review decision or issues an attestation must go
through these checks. Reviewer identity always comes from the authenticated
server-side principal; client payloads can never supply or alter it, and the
persisted review record — never a client flag — authorizes attestation.
"""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import ApprovalAuditLog, ArtifactApprovalStatus, CodeArtifact, User

# Read access to artifacts (reviewer queue inspection, admin oversight).
_REVIEWER_ROLES = {"reviewer", "admin"}
# Approval/rejection decisions are reviewer-only: admins manage accounts and
# must never decide artifact outcomes (separation of duties).
_DECISION_ROLES = {"reviewer"}
# Owner attestation is performed by the artifact owner's account only.
_OWNER_ROLES = {"user"}


class ReviewAuthorizationError(Exception):
    """Raised when a review decision or attestation issuance is not authorized."""

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def can_read_artifact(artifact: CodeArtifact, user: User) -> bool:
    return user.role in _REVIEWER_ROLES or artifact.owner_id == user.id


def load_artifact_for_review(db: Session, artifact_id: UUID) -> CodeArtifact:
    """Fetch the artifact with a row-level lock.

    The lock serializes concurrent decisions and attestations on the same
    artifact so the authorization check and the state change that depends on
    it share one serialization point (time-of-check/time-of-use guard).
    """

    artifact = db.scalar(
        select(CodeArtifact).where(CodeArtifact.id == artifact_id).with_for_update()
    )
    if artifact is None:
        raise ReviewAuthorizationError(404, "Artifact not found")
    return artifact


def authorize_review_decision(artifact: CodeArtifact, reviewer: User) -> None:
    """Reviewer identity is the authenticated principal; independence is enforced."""

    if reviewer.role not in _DECISION_ROLES:
        raise ReviewAuthorizationError(
            403,
            "Artifact approval and rejection require the reviewer role; "
            "administrators cannot decide artifact outcomes",
        )
    if artifact.owner_id is None:
        raise ReviewAuthorizationError(
            409,
            "Legacy artifact requires verified ownership before review",
        )
    if artifact.owner_id == reviewer.id:
        raise ReviewAuthorizationError(
            403,
            "Independent review required: users cannot approve or reject their own artifacts",
        )


def ensure_pending_review(artifact: CodeArtifact) -> None:
    """Only artifacts still pending review accept a decision (lifecycle guard)."""

    if artifact.approval_status != ArtifactApprovalStatus.PENDING.value:
        raise ReviewAuthorizationError(
            409,
            f"Artifact approval is already {artifact.approval_status}",
        )


def authorize_attestation(db: Session, artifact: CodeArtifact, requester: User) -> None:
    """Gate every attestation issuance path.

    Independently revalidates the persisted review decision for the exact
    artifact being attested: the artifact must be APPROVED, a persisted
    approval audit record must exist for THIS artifact, its reviewer must be
    independent of the artifact owner, and that reviewer must still be an
    active reviewer/admin. Client-supplied ``approved`` flags, reviewer ids,
    or cached frontend state can never satisfy this gate.

    Callers must hold the artifact row lock (see ``load_artifact_for_review``)
    from this check until the attestation commit, so a concurrent rejection
    cannot invalidate the decision after it is made.
    """

    if not can_read_artifact(artifact, requester):
        raise ReviewAuthorizationError(404, "Artifact not found")
    if artifact.approval_status != ArtifactApprovalStatus.APPROVED.value:
        raise ReviewAuthorizationError(
            409,
            "Artifact must be approved before it can be attested",
        )
    if requester.role not in _OWNER_ROLES or artifact.owner_id != requester.id:
        raise ReviewAuthorizationError(
            403,
            "Only the artifact owner can perform owner attestation",
        )
    approval = db.scalar(
        select(ApprovalAuditLog)
        .where(
            ApprovalAuditLog.artifact_id == artifact.id,
            ApprovalAuditLog.decision == ArtifactApprovalStatus.APPROVED.value,
        )
        .order_by(ApprovalAuditLog.created_at.desc())
        # Lock the approval row so a concurrent transaction cannot invalidate
        # or rewrite the decision between this check and issuance.
        .with_for_update()
    )
    if approval is None:
        approver = None
    else:
        # Lock the approver account row: a concurrent role change or
        # deactivation blocks until this transaction commits, so the gate
        # and the account state it validated cannot diverge (TOCTOU guard).
        approver = db.scalar(
            select(User).where(User.id == approval.reviewer_id).with_for_update()
        )
    if (
        artifact.owner_id is None
        or approval is None
        or approval.reviewer_id == artifact.owner_id
        or approver is None
        or not approver.is_active
        or approver.role not in _DECISION_ROLES
    ):
        raise ReviewAuthorizationError(
            409,
            "A recorded independent reviewer approval is required",
        )
