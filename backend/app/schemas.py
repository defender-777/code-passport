from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Generic, Literal, TypeVar
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    computed_field,
    field_validator,
    model_validator,
)

from app.models import (
    ArtifactApprovalStatus,
    AuthorshipType,
    EvidenceEventType,
    RiskClass,
)

T = TypeVar("T")


class ApiResponse(BaseModel, Generic[T]):
    data: T


class ArtifactCreate(BaseModel):
    source_code: str = Field(min_length=1)
    language: str = Field(min_length=1, max_length=80)
    generation_id: UUID | None = None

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


class ArtifactRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    passport_id: str
    owner_id: UUID | None
    generation_record_id: UUID | None
    source_code: str
    language: str
    authorship_type: AuthorshipType
    human_author: str | None
    ai_model: str | None
    prompt_hash: str | None
    content_hash: str
    risk_class: RiskClass

    @computed_field
    @property
    def source_origin(self) -> Literal["server_generated", "user_submitted"]:
        # This records the intake path, not proof of human or AI authorship.
        if self.generation_record_id is not None:
            return "server_generated"
        return "user_submitted"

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


class ApprovalRequest(BaseModel):
    reason: str | None = Field(default=None, max_length=2000)


class ApprovalResult(BaseModel):
    artifact: ArtifactRead


class ApprovalAuditRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    artifact_id: UUID
    reviewer_id: UUID
    decision: str
    reason: str | None
    created_at: datetime


class GitEvidencePayload(BaseModel):
    """Raw Git object evidence submitted for independent server-side verification."""

    model_config = ConfigDict(extra="forbid")

    repository_identifier: str = Field(min_length=1, max_length=255)
    file_path: str = Field(min_length=1, max_length=1024)
    commit_sha: str = Field(pattern=r"^[a-f0-9]{40}([a-f0-9]{24})?$")
    blob_sha: str | None = Field(default=None, pattern=r"^[a-f0-9]{40}([a-f0-9]{24})?$")
    committed: bool = True
    commit_object: str | None = Field(
        default=None, description="base64 zlib-compressed commit object"
    )
    tree_objects: dict[str, str] | None = Field(
        default=None, description="oid -> base64 zlib-compressed tree objects"
    )
    blob_object: str | None = Field(
        default=None, description="base64 zlib-compressed blob object"
    )
    repository_config: str | None = Field(default=None, max_length=65536)


class AttestationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    git_evidence: GitEvidencePayload | None = None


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
    rekor_status: str = "rekor_not_configured"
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
    generation_id: UUID
    ai_model: str | None
    requested_model: str | None = None
    provider: str | None = None
    provider_response_id: str | None = None
    temperature: float | None = None
    generation_timestamp: str | None = None
    prompt_hash: str
    content_hash: str


class HealthRead(BaseModel):
    status: str
    database: str


class RegisterRequest(BaseModel):
    email: EmailStr
    username: str = Field(min_length=3, max_length=100, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: str = Field(min_length=12, max_length=128)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)
    # Optional login-section selector from the unified portal. The server
    # compares the stored database role against the requested section;
    # selecting a section can never grant a role.
    expected_role: Literal["owner", "reviewer", "admin"] | None = None


class AuthToken(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = 1800


class UserRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    email: EmailStr
    username: str
    role: str
    created_at: datetime


class UserAdminRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    email: EmailStr
    username: str
    role: str
    is_active: bool
    created_at: datetime


class AdminUserList(BaseModel):
    items: list[UserAdminRead]
    total: int


class RoleChangeRequest(BaseModel):
    # Administrator actions can promote to reviewer or revoke to the standard
    # owner role. Admin accounts are provisioned only through the protected
    # local CLI; no API creates or grants the admin role.
    role: Literal["user", "reviewer"]
    reason: str | None = Field(default=None, max_length=500)


class RoleAuditRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    admin_id: UUID | None
    target_user_id: UUID
    previous_role: str
    new_role: str
    reason: str | None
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


_SHA256_PATTERN = r"^[a-f0-9]{64}$"
_COMMIT_SHA_PATTERN = r"^[a-f0-9]{40}([a-f0-9]{24})?$"
_COMMIT_SHA_FULL_PATTERN = re.compile(r"^[a-f0-9]{40}([a-f0-9]{24})?$")
_EVENT_ID_PATTERN = r"^[A-Za-z0-9_.:-]+$"
_SOURCE_PATTERN = r"^[A-Za-z0-9_.:-]+$"
_SESSION_PATH_EVENT_TYPES = {
    EvidenceEventType.SESSION_STARTED,
    EvidenceEventType.SESSION_STOPPED,
    EvidenceEventType.BRANCH_CHANGED,
    EvidenceEventType.COMMIT_CREATED,
    EvidenceEventType.REPOSITORY_CHANGED,
    EvidenceEventType.TEST_RUN,
    EvidenceEventType.BUILD_RUN,
}
_OPERATION_EVENT_TYPES = {
    EvidenceEventType.TEST_RUN: "test",
    EvidenceEventType.BUILD_RUN: "build",
}


def _require_utc_datetime(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("must include a timezone offset")
    return value


def _ensure_utc_datetime(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _reject_blank_text(value: str, field_name: str) -> str:
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} must not be blank")
    if any(ord(char) < 0x20 for char in stripped):
        raise ValueError(f"{field_name} must not contain control characters")
    return stripped


def _validate_relative_path(value: str, *, allow_root: bool) -> str:
    if value == ".":
        if not allow_root:
            raise ValueError("relative_path must point to a file")
        return value
    if "\\" in value or "\x00" in value:
        raise ValueError("relative_path must be a normalized POSIX relative path")
    if any(ord(char) < 0x20 for char in value):
        raise ValueError("relative_path must not contain control characters")
    if value.startswith("/"):
        raise ValueError("relative_path must be relative to the repository root")
    segments = value.split("/")
    if any(segment in {"", ".", ".."} for segment in segments):
        raise ValueError("relative_path must not contain empty, '.', or '..' segments")
    return value


def _validate_details_path(value: str, field_name: str = "path") -> str:
    if not value or len(value) > 1024:
        raise ValueError(f"{field_name} must be between 1 and 1024 characters")
    try:
        return _validate_relative_path(value, allow_root=False)
    except ValueError as exc:
        raise ValueError(f"{field_name}: {exc}") from None


class CommitChangedPath(BaseModel):
    """Metadata about one path changed by a commit; never file content."""

    model_config = ConfigDict(extra="forbid")

    path: str = Field(min_length=1, max_length=1024)
    change_type: Literal["created", "modified", "deleted", "renamed"]
    previous_path: str | None = Field(default=None, max_length=1024)

    @field_validator("path")
    @classmethod
    def validate_path(cls, value: str) -> str:
        return _validate_details_path(value)

    @field_validator("previous_path")
    @classmethod
    def validate_previous_path(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_details_path(value, "previous_path")

    @model_validator(mode="after")
    def validate_rename(self) -> CommitChangedPath:
        if self.change_type == "renamed":
            if self.previous_path is None:
                raise ValueError("previous_path is required for renamed paths")
        elif self.previous_path is not None:
            raise ValueError("previous_path is only valid for renamed paths")
        return self


class CommitStats(BaseModel):
    model_config = ConfigDict(extra="forbid")

    files_changed: int = Field(ge=0, le=1_000_000)
    insertions: int = Field(ge=0, le=1_000_000_000)
    deletions: int = Field(ge=0, le=1_000_000_000)


class CommitDetails(BaseModel):
    """Commit evidence: paths, change types and diff stats only, no diffs."""

    model_config = ConfigDict(extra="forbid")

    changed_paths: list[CommitChangedPath] = Field(default_factory=list, max_length=500)
    changed_paths_truncated: bool = False
    stats: CommitStats
    is_merge: bool = False
    parent_shas: list[str] = Field(default_factory=list, max_length=64)

    @field_validator("parent_shas")
    @classmethod
    def validate_parent_shas(cls, value: list[str]) -> list[str]:
        normalized: list[str] = []
        for sha in value:
            candidate = sha.strip().lower()
            if not _COMMIT_SHA_FULL_PATTERN.fullmatch(candidate):
                raise ValueError("parent_shas must contain 40 or 64 character SHAs")
            if candidate not in normalized:
                normalized.append(candidate)
        return normalized


class OperationDetails(BaseModel):
    """Explicitly triggered test/build execution evidence. No output or secrets."""

    model_config = ConfigDict(extra="forbid")

    operation_type: Literal["test", "build"]
    command_label: str = Field(min_length=1, max_length=120)
    task_id: str | None = Field(default=None, max_length=120)
    started_at: datetime
    completed_at: datetime
    exit_status: int | None = Field(default=None, ge=-255, le=255)
    success: bool
    source: Literal["manual-command", "vscode-task", "detected-task"]

    @field_validator("started_at", "completed_at")
    @classmethod
    def validate_operation_times(cls, value: datetime) -> datetime:
        return _require_utc_datetime(value)

    @field_validator("command_label", "task_id")
    @classmethod
    def validate_labels(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _reject_blank_text(value, "label")

    @model_validator(mode="after")
    def validate_operation_shape(self) -> OperationDetails:
        if self.completed_at < self.started_at:
            raise ValueError("completed_at must not be earlier than started_at")
        if self.success and self.exit_status != 0:
            raise ValueError(
                "success may only be claimed when exit_status is an actual zero exit"
            )
        return self


class RepositoryChangeDetails(BaseModel):
    model_config = ConfigDict(extra="forbid")

    previous_repository_identifier: str = Field(min_length=1, max_length=255)
    current_repository_identifier: str = Field(min_length=1, max_length=255)

    @field_validator("previous_repository_identifier", "current_repository_identifier")
    @classmethod
    def validate_identifiers(cls, value: str) -> str:
        return _reject_blank_text(value, "repository_identifier")


class LineScope(BaseModel):
    """One inclusive 1-based line range plus the sha-256 digest of each line.

    Positions identify an exact occurrence; digests let the backend validate
    the positions against the recorded revision snapshot so client-supplied
    positions are never trusted on their own.
    """

    model_config = ConfigDict(extra="forbid")

    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    line_hashes: list[str] = Field(min_length=1, max_length=50000)

    @field_validator("line_hashes")
    @classmethod
    def validate_line_hashes(cls, value: list[str]) -> list[str]:
        for item in value:
            if len(item) != 64 or any(c not in "0123456789abcdef" for c in item):
                raise ValueError("line hashes must be sha-256 hex digests")
        return value

    @model_validator(mode="after")
    def validate_scope_shape(self) -> "LineScope":
        if self.end_line < self.start_line:
            raise ValueError("end_line must not be earlier than start_line")
        expected = self.end_line - self.start_line + 1
        if len(self.line_hashes) != expected:
            raise ValueError(
                "line_hashes must contain exactly one digest per line in the range"
            )
        return self


class AuthorshipConfirmationDetails(BaseModel):
    """Developer-confirmed authorship for specific line ranges of one file.

    Confirms authorship only for the validated line positions; it never
    establishes authorship of the rest of the file. Hashes only — no content.
    """

    model_config = ConfigDict(extra="forbid")

    attribution: Literal["human", "ai_agent"]
    agent_name: str | None = Field(default=None, max_length=120)
    model_id: str | None = Field(default=None, max_length=255)
    line_scopes: list[LineScope] = Field(min_length=1, max_length=50)
    content_sha256: str = Field(pattern=_SHA256_PATTERN)
    notes: str | None = Field(default=None, max_length=1000)

    @model_validator(mode="after")
    def validate_confirmation_shape(self) -> "AuthorshipConfirmationDetails":
        if self.attribution == "ai_agent" and not self.agent_name:
            raise ValueError(
                "agent_name is required when confirming AI agent authorship"
            )
        if self.attribution == "human" and self.agent_name:
            raise ValueError("agent_name is only valid for AI agent confirmation")
        return self


class AgentActivityDetails(BaseModel):
    """Metadata-only coding-agent activity observation.

    Carries agent identity, classification, and optional hashes only. Prompt
    text, model output, and source content are rejected by the extra="forbid"
    contract; classification must reflect how the evidence was obtained.
    """

    model_config = ConfigDict(extra="forbid")

    agent_name: str = Field(min_length=1, max_length=120)
    agent_version: str | None = Field(default=None, max_length=64)
    agent_session_id: str | None = Field(default=None, max_length=120)
    conversation_id: str | None = Field(default=None, max_length=120)
    event_kind: str = Field(min_length=1, max_length=80)
    started_at: datetime | None = None
    completed_at: datetime | None = None
    affected_paths: list[str] = Field(default_factory=list, max_length=50)
    prompt_hash: str | None = Field(default=None, pattern=_SHA256_PATTERN)
    response_hash: str | None = Field(default=None, pattern=_SHA256_PATTERN)
    model_id: str | None = Field(default=None, max_length=255)
    classification: Literal[
        "DIRECT_AGENT_EVENT",
        "USER_CONFIRMED_AGENT_ACTIVITY",
        "EDITOR_FILE_ACTIVITY",
        "GIT_EVIDENCE",
        "UNOBSERVED_AGENT_ACTIVITY",
    ]
    notes: str | None = Field(default=None, max_length=1000)
    # Optional occurrence-aware attribution scope: validated line ranges (with
    # one SHA-256 digest per line) the confirmed agent activity produced, keyed
    # by repository-relative path. Hashes only — never source content.
    line_scopes_by_path: dict[str, list[LineScope]] | None = Field(default=None)
    # Optional content digest the activity applies to, for whole-file scope.
    affected_content_sha256: str | None = Field(default=None, pattern=_SHA256_PATTERN)

    @field_validator("line_scopes_by_path")
    @classmethod
    def validate_line_scopes_by_path(
        cls, value: dict[str, list[LineScope]] | None
    ) -> dict[str, list[LineScope]] | None:
        if value is None:
            return None
        if len(value) > 50:
            raise ValueError("line_scopes_by_path accepts at most 50 paths")
        normalized: dict[str, list[LineScope]] = {}
        for path, scopes in value.items():
            key = _validate_relative_path(path, allow_root=False)
            if not scopes:
                raise ValueError("each path needs at least one line scope")
            normalized[key] = list(scopes)
        return normalized

    @field_validator("started_at", "completed_at")
    @classmethod
    def validate_activity_times(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return _require_utc_datetime(value)

    @field_validator("agent_name", "agent_version", "agent_session_id")
    @classmethod
    def validate_agent_labels(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _reject_blank_text(value, "agent label")

    @field_validator("affected_paths")
    @classmethod
    def validate_affected_paths(cls, value: list[str]) -> list[str]:
        normalized = [_validate_relative_path(path, allow_root=False) for path in value]
        return sorted(set(normalized))

    @model_validator(mode="after")
    def validate_activity_shape(self) -> AgentActivityDetails:
        if (
            self.started_at is not None
            and self.completed_at is not None
            and self.completed_at < self.started_at
        ):
            raise ValueError("completed_at must not be earlier than started_at")
        return self


class DevelopmentPassportCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=255)
    session_ids: list[UUID] = Field(min_length=1, max_length=20)


class DevelopmentPassportRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    passport_id: str
    title: str
    repository_identifier: str
    git_branch: str | None
    session_ids: list[str]
    evidence_digest: str
    event_count: int
    commit_count: int
    agent_event_count: int
    attribution_classification: str
    artifact_id: UUID | None
    submitted_at: datetime | None
    created_at: datetime

    @field_validator("submitted_at", "created_at")
    @classmethod
    def normalize_timestamps(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return _ensure_utc_datetime(value)


class DevelopmentPassportList(BaseModel):
    items: list[DevelopmentPassportRead]
    total: int
    limit: int
    offset: int


class DevelopmentSessionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repository_identifier: str = Field(min_length=1, max_length=255)
    repository_name: str | None = Field(default=None, max_length=255)
    git_branch: str | None = Field(default=None, max_length=255)
    start_commit_sha: str | None = Field(default=None, pattern=_COMMIT_SHA_PATTERN)
    started_at: datetime | None = None

    @field_validator("repository_identifier")
    @classmethod
    def validate_repository_identifier(cls, value: str) -> str:
        return _reject_blank_text(value, "repository_identifier")

    @field_validator("repository_name", "git_branch")
    @classmethod
    def validate_optional_labels(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _reject_blank_text(value, "label")

    @field_validator("started_at")
    @classmethod
    def validate_started_at(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return _require_utc_datetime(value)


class DevelopmentSessionComplete(BaseModel):
    model_config = ConfigDict(extra="forbid")

    end_commit_sha: str | None = Field(default=None, pattern=_COMMIT_SHA_PATTERN)
    ended_at: datetime | None = None

    @field_validator("ended_at")
    @classmethod
    def validate_ended_at(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return _require_utc_datetime(value)


class EvidenceEventCreate(BaseModel):
    """Metadata-only evidence. Unknown fields (for example source code) are rejected."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(min_length=8, max_length=64, pattern=_EVENT_ID_PATTERN)
    session_id: UUID | None = None
    repository_identifier: str | None = Field(default=None, max_length=255)
    event_type: EvidenceEventType
    relative_path: str = Field(min_length=1, max_length=1024)
    previous_relative_path: str | None = Field(default=None, max_length=1024)
    content_sha256: str | None = Field(default=None, pattern=_SHA256_PATTERN)
    git_branch: str | None = Field(default=None, max_length=255)
    commit_sha: str | None = Field(default=None, pattern=_COMMIT_SHA_PATTERN)
    parent_sha: str | None = Field(default=None, pattern=_COMMIT_SHA_PATTERN)
    artifact_id: UUID | None = None
    details: dict | None = None
    occurred_at: datetime
    evidence_source: str = Field(
        default="vscode-extension",
        min_length=1,
        max_length=100,
        pattern=_SOURCE_PATTERN,
    )

    @field_validator("event_id")
    @classmethod
    def validate_event_id(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("event_id must not be blank")
        return value

    @field_validator("occurred_at")
    @classmethod
    def validate_occurred_at(cls, value: datetime) -> datetime:
        return _require_utc_datetime(value)

    @field_validator("repository_identifier", "git_branch")
    @classmethod
    def validate_optional_labels(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _reject_blank_text(value, "label")

    @field_validator("relative_path", "previous_relative_path")
    @classmethod
    def validate_path_string(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value or len(value) > 1024:
            raise ValueError("path must be between 1 and 1024 characters")
        if "\\" in value or "\x00" in value or value.startswith("/"):
            raise ValueError("path must be a normalized POSIX relative path")
        if any(ord(char) < 0x20 for char in value):
            raise ValueError("path must not contain control characters")
        return value

    @model_validator(mode="after")
    def validate_event_shape(self) -> EvidenceEventCreate:
        is_session_event = self.event_type in _SESSION_PATH_EVENT_TYPES
        _validate_relative_path(self.relative_path, allow_root=is_session_event)
        if self.event_type == EvidenceEventType.FILE_RENAMED:
            if self.previous_relative_path is None:
                raise ValueError("previous_relative_path is required for renames")
            _validate_relative_path(self.previous_relative_path, allow_root=False)
            if self.previous_relative_path == self.relative_path:
                raise ValueError(
                    "previous_relative_path must differ from relative_path"
                )
        elif self.previous_relative_path is not None:
            raise ValueError(
                "previous_relative_path is only valid for file_renamed events"
            )
        self._validate_event_specific_fields()
        return self

    def _validate_event_specific_fields(self) -> None:
        validated: BaseModel | None = None
        if self.event_type == EvidenceEventType.COMMIT_CREATED:
            if self.commit_sha is None:
                raise ValueError("commit_sha is required for commit_created events")
            if self.details is None:
                raise ValueError("details are required for commit_created events")
            validated = CommitDetails.model_validate(self.details)
        elif self.event_type in _OPERATION_EVENT_TYPES:
            expected = _OPERATION_EVENT_TYPES[self.event_type]
            if self.details is None:
                raise ValueError(
                    "details are required for test/build execution evidence"
                )
            validated = OperationDetails.model_validate(self.details)
            if validated.operation_type != expected:
                raise ValueError(
                    f"operation_type must be {expected!r} for {self.event_type.value}"
                )
            if self.commit_sha is None:
                raise ValueError(
                    "commit_sha is required for test/build execution evidence"
                )
        elif self.event_type == EvidenceEventType.REPOSITORY_CHANGED:
            if self.details is None:
                raise ValueError("details are required for repository_changed events")
            validated = RepositoryChangeDetails.model_validate(self.details)
        elif self.event_type == EvidenceEventType.AGENT_ACTIVITY:
            if self.details is None:
                raise ValueError("details are required for agent_activity events")
            validated = AgentActivityDetails.model_validate(self.details)
        elif self.event_type == EvidenceEventType.AUTHORSHIP_CONFIRMED:
            if self.details is None:
                raise ValueError("details are required for authorship_confirmed events")
            validated = AuthorshipConfirmationDetails.model_validate(self.details)
        elif self.details is not None:
            raise ValueError(
                "details are only valid for commit/test/build/repository events"
            )
        if (
            self.parent_sha is not None
            and self.event_type != EvidenceEventType.COMMIT_CREATED
        ):
            raise ValueError("parent_sha is only valid for commit_created events")
        if validated is not None:
            # Store the validated, normalized representation only.
            self.details = validated.model_dump(mode="json")


class EvidenceBatchCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    events: list[EvidenceEventCreate] = Field(min_length=1, max_length=200)


class EvidenceSubmitResult(BaseModel):
    accepted: int
    duplicates: int
    total_events: int


class ValidationIssue(BaseModel):
    code: str
    message: str
    severity: Literal["warning", "error"] = "warning"


class EventValidation(BaseModel):
    status: Literal["valid", "warning", "invalid", "unverifiable"]
    issues: list[ValidationIssue] = Field(default_factory=list)


class EvidenceEventRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    event_id: str
    session_id: UUID
    event_type: EvidenceEventType
    relative_path: str
    previous_relative_path: str | None
    content_sha256: str | None
    git_branch: str | None
    commit_sha: str | None
    parent_sha: str | None = None
    repository_identifier: str | None = None
    artifact_id: UUID | None = None
    details: dict | None = None
    sequence: int | None = None
    prev_hash: str | None = None
    event_hash: str | None = None
    evidence_source: str
    occurred_at: datetime
    created_at: datetime
    validation: EventValidation | None = None

    @field_validator("occurred_at", "created_at")
    @classmethod
    def normalize_timestamps(cls, value: datetime) -> datetime:
        return _ensure_utc_datetime(value)


class EvidenceEventList(BaseModel):
    items: list[EvidenceEventRead]
    total: int
    limit: int
    offset: int
    event_counts: dict[str, int] = Field(default_factory=dict)


class DevelopmentSessionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    repository_identifier: str
    repository_name: str | None
    git_branch: str | None
    start_commit_sha: str | None
    end_commit_sha: str | None
    status: str
    started_at: datetime
    ended_at: datetime | None
    created_at: datetime
    event_count: int = 0

    @field_validator("started_at", "ended_at", "created_at")
    @classmethod
    def normalize_timestamps(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return _ensure_utc_datetime(value)


class DevelopmentSessionList(BaseModel):
    items: list[DevelopmentSessionRead]
    total: int
    limit: int
    offset: int


class DevelopmentSessionActivity(BaseModel):
    session: DevelopmentSessionRead
    events: list[EvidenceEventRead]
    total_events: int
    event_counts: dict[str, int]
    limit: int
    offset: int


class IntegritySummary(BaseModel):
    status: Literal["valid", "partial", "broken", "tampered", "empty"]
    verified_events: int = 0
    unverifiable_events: int = 0
    tampered_events: int = 0
    missing_sequences: list[int] = Field(default_factory=list)
    issues: list[ValidationIssue] = Field(default_factory=list)
    checked_at: datetime


class CommitSummary(BaseModel):
    event_id: str
    commit_sha: str
    parent_sha: str | None
    git_branch: str | None
    occurred_at: datetime
    changed_paths: list[CommitChangedPath] = Field(default_factory=list)
    changed_paths_truncated: bool = False
    stats: CommitStats | None = None
    is_merge: bool = False
    validation: EventValidation


class FileActivitySummary(BaseModel):
    total_events: int = 0
    unique_paths: int = 0
    created: int = 0
    modified: int = 0
    deleted: int = 0
    renamed: int = 0


class OperationSummary(BaseModel):
    event_id: str
    operation_type: Literal["test", "build"]
    command_label: str | None
    task_id: str | None
    started_at: datetime | None
    completed_at: datetime | None
    exit_status: int | None
    success: bool
    commit_sha: str | None
    git_branch: str | None
    source: str | None
    validation: EventValidation


class LinkedArtifact(BaseModel):
    id: UUID
    passport_id: str
    language: str
    content_hash: str
    authorship_type: str
    link_basis: Literal["artifact_id", "content_hash_match"]
    note: str


class TimelineEntry(BaseModel):
    kind: Literal[
        "session",
        "commit",
        "branch",
        "file_activity",
        "test",
        "build",
        "repository",
        "other",
    ]
    timestamp: datetime
    event_id: str
    event_type: EvidenceEventType
    summary: str
    relative_path: str | None = None
    previous_relative_path: str | None = None
    commit_sha: str | None = None
    git_branch: str | None = None
    validation: EventValidation


class TimelineValidationSummary(BaseModel):
    status: Literal["valid", "warning", "invalid", "unverifiable"]
    total_events: int
    valid_events: int
    warning_events: int
    invalid_events: int
    unverifiable_events: int
    issue_counts: dict[str, int] = Field(default_factory=dict)
    issues: list[ValidationIssue] = Field(default_factory=list)


class SessionTimeline(BaseModel):
    session: DevelopmentSessionRead
    entries: list[TimelineEntry]
    commits: list[CommitSummary]
    file_activity_summary: FileActivitySummary
    operations: list[OperationSummary]
    linked_artifacts: list[LinkedArtifact]
    validation: TimelineValidationSummary
    integrity: IntegritySummary
    total_entries: int
    limit: int
    offset: int


# --- Human-AI code attribution -------------------------------------------


class AttributionRevisionCreate(BaseModel):
    """Hash-only snapshot of one file at one revision.

    Source content is never submitted: the client sends the file digest and
    one SHA-256 digest per normalized line. Provenance is never accepted from
    the client; it is derived server-side from recorded evidence.
    """

    model_config = ConfigDict(extra="forbid")

    repository_identifier: str = Field(min_length=1, max_length=255)
    relative_path: str = Field(min_length=1, max_length=1024)
    revision_label: str | None = Field(default=None, max_length=100)
    commit_sha: str | None = Field(default=None, pattern=_COMMIT_SHA_PATTERN)
    parent_commit_sha: str | None = Field(default=None, pattern=_COMMIT_SHA_PATTERN)
    parent_commit_shas: list[str] = Field(default_factory=list, max_length=4)
    git_branch: str | None = Field(default=None, max_length=255)
    session_id: UUID | None = None
    file_digest: str = Field(pattern=_SHA256_PATTERN)
    line_hashes: list[str] = Field(min_length=0, max_length=50000)
    previous_relative_path: str | None = Field(default=None, max_length=1024)
    previous_revision_label: str | None = Field(default=None, max_length=100)
    change_kind: Literal["created", "modified", "renamed", "deleted"] | None = None
    generation_record_id: UUID | None = None

    @field_validator("line_hashes")
    @classmethod
    def validate_line_hashes(cls, value: list[str]) -> list[str]:
        for item in value:
            if len(item) != 64 or any(c not in "0123456789abcdef" for c in item):
                raise ValueError("line_hashes must contain sha-256 hex digests")
        return value

    @field_validator("relative_path", "previous_relative_path")
    @classmethod
    def validate_relative_path(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.replace("\\", "/").strip()
        if (
            not normalized
            or normalized.startswith("/")
            or ".." in normalized.split("/")
        ):
            raise ValueError("path must be repository-relative")
        return normalized

    @model_validator(mode="after")
    def validate_rename_relationship(self) -> "AttributionRevisionCreate":
        if self.change_kind == "renamed" and not self.previous_relative_path:
            raise ValueError(
                "change_kind 'renamed' requires previous_relative_path as rename evidence"
            )
        if self.previous_relative_path and self.change_kind != "renamed":
            raise ValueError(
                "previous_relative_path is only valid when change_kind is 'renamed'"
            )
        return self


class AttributionRegionRead(BaseModel):
    id: UUID
    start_line: int
    end_line: int
    contribution_type: str
    contributor_type: str
    provenance: str
    confidence: float
    basis: str
    agent_identity: str | None
    model_identifier: str | None
    session_id: UUID | None
    evidence_event_ids: list[str]
    source_attribution_id: UUID | None
    commit_sha: str | None
    parent_commit_sha: str | None


class AttributionHistoryEventRead(BaseModel):
    id: UUID
    event_type: str
    relative_path: str
    attribution_id: UUID | None
    from_commit_sha: str | None
    to_commit_sha: str | None
    detail: dict | None
    occurred_at: datetime

    @field_validator("occurred_at")
    @classmethod
    def normalize_occurred_at(cls, value: datetime) -> datetime:
        return _ensure_utc_datetime(value)


class AttributionSummary(BaseModel):
    classification: str
    provenance: str
    coverage: dict[str, int]
    contribution_lines: dict[str, int]
    noted_limitations: list[str] = Field(default_factory=list)


class AttributionRevisionRead(BaseModel):
    revision_id: UUID
    repository_identifier: str
    relative_path: str
    revision_label: str
    commit_sha: str | None
    parent_commit_sha: str | None
    file_digest: str
    line_count: int
    summary: AttributionSummary
    regions: list[AttributionRegionRead]
    history_events: list[AttributionHistoryEventRead]
    uncertain_regions: int
    evidence_event_ids_used: list[str]
    lineage_status: Literal["complete", "incomplete", "none"]
    lineage_notes: list[str] = Field(default_factory=list)
    rejected_claims: list[dict] = Field(default_factory=list)
    unscoped_evidence_events: list[str] = Field(default_factory=list)
    supersedes_revision_id: UUID | None = None
    reconciled: bool = False


class AttributionFileSummary(BaseModel):
    repository_identifier: str
    relative_path: str
    revision_label: str
    commit_sha: str | None
    parent_commit_sha: str | None
    file_digest: str
    line_count: int
    summary: AttributionSummary
    updated_at: datetime

    @field_validator("updated_at")
    @classmethod
    def normalize_updated_at(cls, value: datetime) -> datetime:
        return _ensure_utc_datetime(value)


class AttributionFileList(BaseModel):
    items: list[AttributionFileSummary]
    total: int
    limit: int
    offset: int


class ScorecardCriterionRead(BaseModel):
    key: str
    title: str
    score: int
    max_score: int
    status: str
    reason: str
    evidence: list[dict] = Field(default_factory=list)
    missing_requirements: list[str] = Field(default_factory=list)


class ScorecardDimensionRead(BaseModel):
    key: str
    title: str
    weight: int
    score: int
    max_score: int
    provenance_status: str
    reason: str
    evidence: list[dict] = Field(default_factory=list)
    missing_requirements: list[str] = Field(default_factory=list)
    criteria_with_evidence: int = 0
    criteria_total: int = 0
    criteria: list[ScorecardCriterionRead] = Field(default_factory=list)


class ScorecardOverallRead(BaseModel):
    score: int | None
    max_score: int
    classification: str
    evidence_completeness: dict
    insufficient_evidence: bool
    insufficient_reasons: list[str] = Field(default_factory=list)
    gating_failures: list[str] = Field(default_factory=list)


class ScorecardWarningRead(BaseModel):
    code: str
    severity: str
    message: str


class ScorecardActionRead(BaseModel):
    code: str
    action: str
    reason: str


class ScorecardResultRead(BaseModel):
    schema_version: str
    scoring_definition_version: str
    snapshot_digest: str
    result_digest: str
    evaluated_at: str
    overall: ScorecardOverallRead
    dimensions: list[ScorecardDimensionRead] = Field(default_factory=list)
    warnings: list[ScorecardWarningRead] = Field(default_factory=list)
    recommended_actions: list[ScorecardActionRead] = Field(default_factory=list)
    attribution: dict
    test_summary: dict
    navigation: dict
    limitations: list[str] = Field(default_factory=list)


class ScorecardRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    subject_key: str
    artifact_id: UUID | None
    development_passport_id: UUID | None
    requested_by: UUID
    snapshot_digest: str
    overall_score: int | None
    classification: str
    evidence_completeness: float
    scoring_definition_version: str
    created_at: datetime
    result: ScorecardResultRead
    evidence_changed: bool = False
    current_snapshot_digest: str | None = None
    reused: bool = False


class ScorecardSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    snapshot_digest: str
    overall_score: int | None
    classification: str
    evidence_completeness: float
    scoring_definition_version: str
    created_at: datetime


class ScorecardList(BaseModel):
    items: list[ScorecardSummary]
    total: int
    limit: int
    offset: int


class AttributionFileDetail(BaseModel):
    file: AttributionFileSummary
    regions: list[AttributionRegionRead]
    history: list[AttributionHistoryEventRead]
    revisions: list[dict]


class AttributionGraphBucket(BaseModel):
    contribution_type: str
    lines: int
    regions: int


class AttributionCommitChange(BaseModel):
    commit_sha: str | None
    relative_path: str
    event_type: str
    detail: dict | None
    occurred_at: datetime

    @field_validator("occurred_at")
    @classmethod
    def normalize_commit_change_time(cls, value: datetime) -> datetime:
        return _ensure_utc_datetime(value)


class AttributionGraph(BaseModel):
    repository_identifier: str | None
    session_id: UUID | None
    total_files: int
    total_lines: int
    attributed_lines: int
    unknown_lines: int
    buckets: list[AttributionGraphBucket]
    file_classifications: dict[str, int]
    files: list[AttributionFileSummary]
    commit_changes: list[AttributionCommitChange]
    provenance_counts: dict[str, int]
    noted_limitations: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Bug-to-origin investigation
# ---------------------------------------------------------------------------

_INVESTIGATION_COMMIT_PATTERN = r"^[0-9a-fA-F]{7,64}$"


def _normalize_investigation_path(value: str) -> str:
    normalized = value.strip()
    if normalized.startswith("./"):
        normalized = normalized[2:]
    return _validate_relative_path(normalized, allow_root=False)


class InvestigationCreate(BaseModel):
    """Investigation request. Only the fields relevant to the chosen input type
    are required; every other field is optional supporting context."""

    model_config = ConfigDict(extra="forbid")

    investigation_type: Literal["commit", "file", "bug_description", "regression"]
    commit_sha: str | None = Field(default=None, pattern=_INVESTIGATION_COMMIT_PATTERN)
    base_commit: str | None = Field(default=None, pattern=_INVESTIGATION_COMMIT_PATTERN)
    head_commit: str | None = Field(default=None, pattern=_INVESTIGATION_COMMIT_PATTERN)
    file_path: str | None = Field(default=None, max_length=1024)
    bug_description: str | None = Field(default=None, min_length=3, max_length=4000)
    error_message: str | None = Field(default=None, max_length=4000)
    stack_trace: str | None = Field(default=None, max_length=8000)
    repository_identifier: str | None = Field(default=None, max_length=255)

    @field_validator(
        "commit_sha",
        "base_commit",
        "head_commit",
        mode="before",
    )
    @classmethod
    def normalize_commit_fields(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("file_path")
    @classmethod
    def validate_file_path(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _normalize_investigation_path(value)

    @field_validator("repository_identifier")
    @classmethod
    def validate_repository_identifier(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _reject_blank_text(value, "repository_identifier")

    @field_validator("bug_description", "error_message", "stack_trace")
    @classmethod
    def reject_blank_text_fields(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value.strip():
            return None
        return value

    @model_validator(mode="after")
    def validate_investigation_shape(self) -> InvestigationCreate:
        if self.investigation_type == "commit" and self.commit_sha is None:
            raise ValueError("commit_sha is required for a commit investigation")
        if self.investigation_type == "file" and self.file_path is None:
            raise ValueError("file_path is required for a file investigation")
        if (
            self.investigation_type == "bug_description"
            and self.bug_description is None
            and self.error_message is None
            and self.stack_trace is None
        ):
            raise ValueError(
                "bug_description, error_message or stack_trace is required for a "
                "bug description investigation"
            )
        if self.investigation_type == "regression":
            if self.base_commit is None or self.head_commit is None:
                raise ValueError(
                    "base_commit and head_commit are required for a regression "
                    "investigation"
                )
            if self.base_commit == self.head_commit:
                raise ValueError("base_commit and head_commit must differ")
        return self


class InvestigationInputEcho(BaseModel):
    investigation_type: Literal["commit", "file", "bug_description", "regression"]
    commit_sha: str | None = None
    resolved_commit_sha: str | None = None
    commit_resolution_kind: str | None = None
    base_commit: str | None = None
    resolved_base_commit: str | None = None
    base_resolution_kind: str | None = None
    head_commit: str | None = None
    resolved_head_commit: str | None = None
    head_resolution_kind: str | None = None
    file_path: str | None = None
    bug_description: str | None = None
    error_message: str | None = None
    stack_trace: str | None = None
    repository_identifier: str | None = None
    extracted_path_hints: list[str] = Field(default_factory=list)
    extracted_keywords: list[str] = Field(default_factory=list)


class EvidenceRef(BaseModel):
    kind: Literal[
        "evidence_event",
        "development_session",
        "git_commit",
        "artifact",
        "development_passport",
        "review_decision",
        "attestation",
        "file",
    ]
    id: str
    detail: str | None = None


class AffectedFile(BaseModel):
    path: str
    change_types: list[str] = Field(default_factory=list)
    commit_shas: list[str] = Field(default_factory=list)
    evidence_event_ids: list[str] = Field(default_factory=list)
    matched_by: list[str] = Field(default_factory=list)


class RelevantCommit(BaseModel):
    commit_sha: str
    short_sha: str
    relation: Literal[
        "requested",
        "ancestor",
        "regression_range",
        "changed_file",
        "file_activity_reference",
        "shared_file",
        "keyword_match",
        "base_commit",
    ]
    certainty: Literal["confirmed", "probable", "unknown"]
    evidence_status: Literal[
        "independently_recorded",
        "event_referenced",
        "parent_reference",
        "session_boundary_reference",
        "unknown",
    ] = "unknown"
    basis: str
    repository_identifiers: list[str] = Field(default_factory=list)
    git_branch: str | None = None
    parent_shas: list[str] = Field(default_factory=list)
    occurred_at: datetime | None = None
    changed_paths: list[CommitChangedPath] = Field(default_factory=list)
    changed_paths_truncated: bool = False
    stats: CommitStats | None = None
    is_merge: bool = False
    evidence_event_ids: list[str] = Field(default_factory=list)
    parent_reference_child_shas: list[str] = Field(default_factory=list)
    parent_reference_event_ids: list[str] = Field(default_factory=list)
    session_ids: list[str] = Field(default_factory=list)


class InvestigationOverview(BaseModel):
    input_summary: str
    repository_identifiers: list[str] = Field(default_factory=list)
    affected_files: list[AffectedFile] = Field(default_factory=list)
    relevant_commits: list[RelevantCommit] = Field(default_factory=list)
    regression_range_complete: bool | None = None
    regression_incomplete_reasons: list[str] = Field(default_factory=list)


class CodeChangeRegion(BaseModel):
    commit_sha: str
    path: str
    previous_path: str | None = None
    change_type: str
    description: str
    certainty: Literal["confirmed", "probable"] = "confirmed"
    basis: str
    diff_available: bool = False
    evidence_event_ids: list[str] = Field(default_factory=list)


class SessionEvidenceRef(BaseModel):
    event_id: str
    event_type: str
    occurred_at: datetime
    summary: str
    relative_path: str | None = None
    commit_sha: str | None = None


class CorrelationBasisItem(BaseModel):
    basis: str
    description: str
    certainty: Literal["confirmed", "probable"]
    establishes: Literal[
        "commit_link",
        "file_activity",
        "keyword_activity",
        "ancestry",
    ] = "commit_link"
    commit_sha: str | None = None
    evidence_event_ids: list[str] = Field(default_factory=list)


class SessionOrigin(BaseModel):
    """Session origin assessment.

    ``certainty`` describes the origin relationship only: "confirmed" requires
    a direct recorded commit-to-session relationship; a session linked through
    file activity alone stays a "probable" origin candidate. ``certainty``
    never asserts that a session introduced a bug or specific code.
    """

    session: DevelopmentSessionRead
    certainty: Literal["confirmed", "probable"]
    file_activity_confirmed: bool = False
    code_introduction_established: Literal[False] = False
    correlation_basis: list[CorrelationBasisItem] = Field(default_factory=list)
    related_commits: list[str] = Field(default_factory=list)
    evidence: list[SessionEvidenceRef] = Field(default_factory=list)
    total_events: int = 0
    integrity_status: str = "empty"
    integrity_issues: list[ValidationIssue] = Field(default_factory=list)


class DevelopmentOrigin(BaseModel):
    linkage_status: Literal["linked_confirmed", "linked_probable", "not_linked"]
    sessions: list[SessionOrigin] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class AIContributionEntry(BaseModel):
    evidence_event_id: str
    session_id: UUID
    agent_name: str
    agent_version: str | None = None
    agent_session_id: str | None = None
    event_kind: str
    classification: str
    classification_basis: str
    directly_observed: bool = False
    user_confirmed: bool = False
    model_id: str | None = None
    model_identification_provenance: Literal["reported_in_agent_event", "unknown"] = (
        "unknown"
    )
    affected_paths: list[str] = Field(default_factory=list)
    overlapping_changed_paths: list[str] = Field(default_factory=list)
    occurred_at: datetime
    link_basis: str
    link_certainty: Literal["confirmed", "probable"]


class ModelEvidence(BaseModel):
    model_id: str
    identification_provenance: str = "reported_in_agent_event"
    agent_names: list[str] = Field(default_factory=list)
    evidence_event_ids: list[str] = Field(default_factory=list)


class AIContribution(BaseModel):
    entries: list[AIContributionEntry] = Field(default_factory=list)
    agent_identities: list[str] = Field(default_factory=list)
    model_evidence: list[ModelEvidence] = Field(default_factory=list)
    entries_without_model: int = 0
    human_ai_attribution: Literal["inconclusive"] = "inconclusive"
    attribution_note: str
    limitations: list[str] = Field(default_factory=list)


class TestExecution(BaseModel):
    evidence_event_id: str
    session_id: UUID
    command_label: str | None = None
    task_id: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    occurred_at: datetime
    exit_status: int | None = None
    success: bool
    commit_sha: str | None = None
    git_branch: str | None = None
    source: str | None = None
    association: Literal["same_commit", "linked_session"]
    association_certainty: Literal["confirmed", "probable"]
    subsequent_to_target_commit: bool | None = None
    coverage_certainty: Literal["unknown"] = "unknown"


class TestEvidence(BaseModel):
    executions: list[TestExecution] = Field(default_factory=list)
    missing_test_evidence: bool = True
    notes: list[str] = Field(default_factory=list)


class ReviewDecisionRecord(BaseModel):
    audit_id: UUID
    decision: str
    reviewer_id: UUID
    reviewer_username: str | None = None
    reason: str | None = None
    created_at: datetime


class AttestationRecord(BaseModel):
    attestation_id: UUID
    created_at: datetime
    rekor_status: str
    rekor_verified: bool
    rekor_uuid: str | None = None


class ArtifactReviewRecord(BaseModel):
    artifact_id: UUID
    passport_id: str
    language: str | None = None
    content_hash: str
    authorship_type: str
    approval_status: str
    link_basis: list[str] = Field(default_factory=list)
    linked_session_ids: list[str] = Field(default_factory=list)
    review_decisions: list[ReviewDecisionRecord] = Field(default_factory=list)
    reviewer_approval_status: Literal[
        "approved", "rejected", "pending", "not_required", "none"
    ] = "none"
    owner_attestation_status: Literal["attested", "not_attested"] = "not_attested"
    attestations: list[AttestationRecord] = Field(default_factory=list)
    artifact_verification_status: str = "not_attested"
    separation_note: str = (
        "Reviewer approval is an independent review decision; owner attestation "
        "is issued by the artifact owner and does not replace reviewer approval."
    )


class DevelopmentPassportRef(BaseModel):
    development_passport_id: UUID
    passport_id: str
    title: str
    submitted_at: datetime | None = None
    artifact_id: UUID | None = None
    session_ids: list[str] = Field(default_factory=list)


class ReviewAndVerification(BaseModel):
    artifacts: list[ArtifactReviewRecord] = Field(default_factory=list)
    development_passports: list[DevelopmentPassportRef] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class EvidenceGap(BaseModel):
    code: str
    message: str
    severity: Literal["info", "warning"] = "warning"
    related: list[EvidenceRef] = Field(default_factory=list)


class Finding(BaseModel):
    statement: str
    certainty: Literal["confirmed", "probable"]
    basis: str
    evidence_refs: list[EvidenceRef] = Field(default_factory=list)


class InvestigationConclusion(BaseModel):
    confirmed_findings: list[Finding] = Field(default_factory=list)
    probable_correlations: list[Finding] = Field(default_factory=list)
    unresolved_questions: list[str] = Field(default_factory=list)


class GraphNode(BaseModel):
    node_id: str
    kind: Literal[
        "investigation",
        "git_commit",
        "changed_file",
        "code_artifact",
        "development_session",
        "development_passport",
        "agent_identity",
        "model_metadata",
        "evidence_event",
        "test_execution",
        "reviewer_decision",
        "owner_attestation",
    ]
    label: str
    certainty: Literal["confirmed", "probable", "unknown"] = "confirmed"
    attributes: dict = Field(default_factory=dict)
    navigation: dict = Field(default_factory=dict)


class GraphEdge(BaseModel):
    source: str
    target: str
    relationship: str
    certainty: Literal["confirmed", "probable", "unknown"]
    basis: str
    establishes: str | None = None
    evidence_event_ids: list[str] = Field(default_factory=list)


class InvestigationGraph(BaseModel):
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
    reused_evidence_identifiers: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class InvestigationResult(BaseModel):
    investigation_id: str
    generated_at: datetime
    input: InvestigationInputEcho
    overview: InvestigationOverview
    code_changes: list[CodeChangeRegion] = Field(default_factory=list)
    code_change_limitations: list[str] = Field(default_factory=list)
    development_origin: DevelopmentOrigin
    ai_contribution: AIContribution
    tests: TestEvidence
    review: ReviewAndVerification
    evidence_gaps: list[EvidenceGap] = Field(default_factory=list)
    conclusion: InvestigationConclusion
    graph: InvestigationGraph
