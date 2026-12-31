"""Human–AI code attribution API.

Attribution is evidence-backed and hash-only: the client sends a file digest
and one SHA-256 digest per normalized line, never source content. Provenance
is derived server-side — a client cannot submit ``verified``, and existing
evidence can never be promoted beyond what supports it.

Lineage is explicit: a revision derives only from declared parent commits, an
explicit previous revision, verified rename evidence, or the latest revision
on the same branch. It never falls back to a revision from another branch.

Every endpoint is owner-scoped: a user only ever sees attribution for
revisions they submitted.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import (
    CodeAttribution,
    CodeAttributionEvent,
    CodeFileRevision,
    DevelopmentPassport,
    DevelopmentSession,
    EvidenceEvent,
    GenerationRecord,
    User,
)
from app.schemas import (
    ApiResponse,
    AttributionCommitChange,
    AttributionFileDetail,
    AttributionFileList,
    AttributionFileSummary,
    AttributionGraph,
    AttributionGraphBucket,
    AttributionHistoryEventRead,
    AttributionRegionRead,
    AttributionRevisionCreate,
    AttributionRevisionRead,
    AttributionSummary,
)
from app.security import get_current_user
from app.services import code_attribution as attribution_service
from app.services.code_attribution import (
    AttributionRegion,
    AttributionResult,
    ClaimSet,
    PreviousRevision,
    claims_from_evidence,
    claims_from_generation_record,
    compute_revision_attribution,
    evidence_signature,
    normalize_line_hashes,
    summarize_regions,
)

router = APIRouter(prefix="/api/attribution", tags=["code-attribution"])
DbSession = Annotated[Session, Depends(get_db)]
CurrentUser = Annotated[User, Depends(get_current_user)]


NOTED_LIMITATIONS = [
    "Attribution covers only code that recorded evidence accounts for; all other lines stay unknown.",
    "A Git commit records who committed code, not who or what wrote it; commits alone never establish authorship.",
    "A file save proves only that a file changed; it never establishes who authored the changed lines.",
    "A model identifier is stored only when the supporting evidence carried one.",
    "Verified attribution requires a server-recorded generation whose content hash equals the file's digest.",
    "Line mapping uses a deterministic line-digest diff; after a major rewrite only exact preserved regions stay attributed.",
]


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _evidence_event_dict(event: EvidenceEvent) -> dict:
    return {
        "event_id": event.event_id,
        "session_id": str(event.session_id),
        "event_type": event.event_type,
        "relative_path": event.relative_path,
        "previous_relative_path": event.previous_relative_path,
        "content_sha256": event.content_sha256,
        "git_branch": event.git_branch,
        "commit_sha": event.commit_sha,
        "parent_sha": event.parent_sha,
        "details": event.details or {},
        "occurred_at": _utc(event.occurred_at).isoformat(),
        "evidence_source": event.evidence_source,
    }


def _region_from_row(row: CodeAttribution) -> AttributionRegion:
    return AttributionRegion(
        start_line=row.start_line,
        end_line=row.end_line,
        line_hashes=list(row.line_hashes or []),
        contribution_type=row.contribution_type,
        contributor_type=row.contributor_type,
        provenance=row.provenance,
        confidence=row.confidence,
        basis=row.basis,
        agent_identity=row.agent_identity,
        model_identifier=row.model_identifier,
        session_id=str(row.session_id) if row.session_id else None,
        evidence_event_ids=list(row.evidence_event_ids or []),
        # The row id is the lineage anchor for the next revision.
        source_attribution_id=str(row.id),
    )


def _latest_revision(
    db: Session, owner_id: UUID, repository_identifier: str, relative_path: str
) -> CodeFileRevision | None:
    return db.scalar(
        select(CodeFileRevision)
        .where(
            CodeFileRevision.owner_id == owner_id,
            CodeFileRevision.repository_identifier == repository_identifier,
            CodeFileRevision.relative_path == relative_path,
        )
        .order_by(CodeFileRevision.created_at.desc(), CodeFileRevision.id.desc())
        .limit(1)
    )


def _latest_revision_on_branch(
    db: Session,
    owner_id: UUID,
    repository_identifier: str,
    relative_path: str,
    git_branch: str | None,
) -> CodeFileRevision | None:
    if not git_branch:
        return None
    return db.scalar(
        select(CodeFileRevision)
        .where(
            CodeFileRevision.owner_id == owner_id,
            CodeFileRevision.repository_identifier == repository_identifier,
            CodeFileRevision.relative_path == relative_path,
            CodeFileRevision.git_branch == git_branch,
        )
        .order_by(CodeFileRevision.created_at.desc(), CodeFileRevision.id.desc())
        .limit(1)
    )


def _find_revision_by_label(
    db: Session,
    owner_id: UUID,
    repository_identifier: str,
    relative_path: str,
    revision_label: str,
) -> CodeFileRevision | None:
    return db.scalar(
        select(CodeFileRevision).where(
            CodeFileRevision.owner_id == owner_id,
            CodeFileRevision.repository_identifier == repository_identifier,
            CodeFileRevision.relative_path == relative_path,
            CodeFileRevision.revision_label == revision_label,
        )
    )


def _revision_for_commit(
    db: Session,
    owner_id: UUID,
    repository_identifier: str,
    relative_path: str,
    commit_sha: str,
) -> CodeFileRevision | None:
    return db.scalar(
        select(CodeFileRevision)
        .where(
            CodeFileRevision.owner_id == owner_id,
            CodeFileRevision.repository_identifier == repository_identifier,
            CodeFileRevision.relative_path == relative_path,
            CodeFileRevision.commit_sha == commit_sha,
        )
        .order_by(CodeFileRevision.created_at.desc())
        .limit(1)
    )


def _dedupe(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))


def _parent_revisions(
    db: Session, owner_id: UUID, payload: AttributionRevisionCreate, paths: list[str]
) -> tuple[list[CodeFileRevision], list[str], list[str]]:
    """Revisions matching declared parent commits, missing parents, notes."""
    parents = _dedupe(
        sha for sha in [payload.parent_commit_sha, *payload.parent_commit_shas] if sha
    )
    found: list[CodeFileRevision] = []
    missing: list[str] = []
    notes: list[str] = []
    for sha in parents:
        match = None
        for path in paths:
            match = match or _revision_for_commit(
                db, owner_id, payload.repository_identifier, path, sha
            )
        if match is None:
            missing.append(sha)
            notes.append(f"parent_commit_snapshot_missing:{sha}")
            continue
        if all(match.id != item.id for item in found):
            found.append(match)
    return found, missing, notes


def _lineage_by_label(
    db: Session, owner_id: UUID, payload: AttributionRevisionCreate, paths: list[str]
) -> tuple[list[CodeFileRevision], str, list[str]]:
    found = [
        row
        for row in (
            _find_revision_by_label(
                db,
                owner_id,
                payload.repository_identifier,
                path,
                payload.previous_revision_label or "",
            )
            for path in paths
        )
        if row is not None
    ]
    if found:
        return found, "complete", []
    return [], "incomplete", ["previous_revision_label_not_found"]


def _lineage_by_rename(
    db: Session, owner_id: UUID, payload: AttributionRevisionCreate
) -> tuple[list[CodeFileRevision], str, list[str]]:
    if not payload.previous_relative_path:
        return [], "none", []
    if not payload.git_branch:
        # Without branch information no safe source revision exists: never
        # select an arbitrary latest revision from another branch.
        return [], "incomplete", ["rename_branch_unknown"]
    row = _latest_revision_on_branch(
        db,
        owner_id,
        payload.repository_identifier,
        payload.previous_relative_path,
        payload.git_branch,
    )
    if row is None:
        # A rename only inherits from the same branch. Cross-branch lineage
        # requires explicit validated parent-commit evidence and is handled
        # before this helper.
        return [], "incomplete", ["rename_source_snapshot_missing_on_branch"]
    return [row], "complete", []


def _resolve_lineage(
    db: Session, owner_id: UUID, payload: AttributionRevisionCreate
) -> tuple[list[CodeFileRevision], str, list[str]]:
    """Return ``(previous revisions, lineage status, lineage notes)``.

    Lineage is explicit and branch-safe:

    * an explicit ``previous_revision_label`` wins;
    * otherwise declared parent commits are matched (merge commits name both
      parents); a parent with no recorded snapshot is reported incomplete;
    * a newly created file starts a fresh history;
    * a rename follows ``previous_relative_path`` only when rename evidence is
      declared (``change_kind == "renamed"``);
    * otherwise only the latest revision on the same branch is used — there is
      no universal fallback to another branch's latest revision.
    """
    paths = [payload.relative_path]
    if payload.previous_relative_path:
        paths.insert(0, payload.previous_relative_path)

    if payload.previous_revision_label:
        return _lineage_by_label(db, owner_id, payload, paths)

    if payload.parent_commit_sha or payload.parent_commit_shas:
        found, missing, notes = _parent_revisions(db, owner_id, payload, paths)
        if not found:
            return [], "incomplete", notes or ["parent_commit_snapshot_missing"]
        return found, "incomplete" if missing else "complete", notes

    if payload.change_kind == "created":
        return [], "none", []

    if payload.change_kind == "renamed":
        return _lineage_by_rename(db, owner_id, payload)

    row = _latest_revision_on_branch(
        db,
        owner_id,
        payload.repository_identifier,
        payload.relative_path,
        payload.git_branch,
    )
    if row is not None:
        return [row], "complete", []
    if not payload.git_branch:
        return [], "none", ["branch_unknown_no_lineage"]
    return [], "none", ["no_previous_revision_on_branch"]


def _revision_regions(db: Session, revision_id: UUID) -> list[CodeAttribution]:
    return list(
        db.scalars(
            select(CodeAttribution)
            .where(CodeAttribution.revision_id == revision_id)
            .order_by(CodeAttribution.start_line, CodeAttribution.end_line)
        ).all()
    )


def _summary_from_rows(rows: list[CodeAttribution]) -> AttributionSummary:
    regions = [_region_from_row(row) for row in rows]
    classification, provenance, coverage = summarize_regions(regions)
    lines: dict[str, int] = dict.fromkeys(attribution_service.CONTRIBUTION_TYPES, 0)
    for region in regions:
        lines[region.contribution_type] = lines.get(region.contribution_type, 0) + (
            region.end_line - region.start_line + 1
        )
    return AttributionSummary(
        classification=classification,
        provenance=provenance,
        coverage=coverage,
        contribution_lines=lines,
        noted_limitations=list(NOTED_LIMITATIONS),
    )


def _region_read(row: CodeAttribution) -> AttributionRegionRead:
    return AttributionRegionRead(
        id=row.id,
        start_line=row.start_line,
        end_line=row.end_line,
        contribution_type=row.contribution_type,
        contributor_type=row.contributor_type,
        provenance=row.provenance,
        confidence=row.confidence,
        basis=row.basis,
        agent_identity=row.agent_identity,
        model_identifier=row.model_identifier,
        session_id=row.session_id,
        evidence_event_ids=list(row.evidence_event_ids or []),
        source_attribution_id=row.source_attribution_id,
        commit_sha=row.commit_sha,
        parent_commit_sha=row.parent_commit_sha,
    )


def _event_read(row: CodeAttributionEvent) -> AttributionHistoryEventRead:
    return AttributionHistoryEventRead(
        id=row.id,
        event_type=row.event_type,
        relative_path=row.relative_path,
        attribution_id=row.attribution_id,
        from_commit_sha=row.from_commit_sha,
        to_commit_sha=row.to_commit_sha,
        detail=row.detail,
        occurred_at=_utc(row.occurred_at),
    )


def _file_summary(
    revision: CodeFileRevision, rows: list[CodeAttribution]
) -> AttributionFileSummary:
    return AttributionFileSummary(
        repository_identifier=revision.repository_identifier,
        relative_path=revision.relative_path,
        revision_label=revision.revision_label,
        commit_sha=revision.commit_sha,
        parent_commit_sha=revision.parent_commit_sha,
        file_digest=revision.file_digest,
        line_count=len(revision.line_hashes or []),
        summary=_summary_from_rows(rows),
        updated_at=_utc(revision.created_at),
    )


def _revision_read(
    revision: CodeFileRevision,
    rows: list[CodeAttribution],
    events: list[CodeAttributionEvent],
    *,
    uncertain_regions: int,
    lineage_status: str = "none",
    lineage_notes: list[str] | None = None,
    rejected_claims: list[dict] | None = None,
    unscoped_events: list[str] | None = None,
    reconciled: bool = False,
) -> AttributionRevisionRead:
    evidence_ids = sorted(
        {event_id for row in rows for event_id in (row.evidence_event_ids or [])}
    )
    return AttributionRevisionRead(
        revision_id=revision.id,
        repository_identifier=revision.repository_identifier,
        relative_path=revision.relative_path,
        revision_label=revision.revision_label,
        commit_sha=revision.commit_sha,
        parent_commit_sha=revision.parent_commit_sha,
        file_digest=revision.file_digest,
        line_count=len(revision.line_hashes or []),
        summary=_summary_from_rows(rows),
        regions=[_region_read(row) for row in rows],
        history_events=[_event_read(event) for event in events],
        uncertain_regions=uncertain_regions,
        evidence_event_ids_used=evidence_ids,
        lineage_status=lineage_status,  # type: ignore[arg-type]
        lineage_notes=list(lineage_notes or []),
        rejected_claims=list(rejected_claims or []),
        unscoped_evidence_events=list(unscoped_events or []),
        supersedes_revision_id=revision.supersedes_revision_id,
        reconciled=reconciled,
    )


def _default_revision_label(payload: AttributionRevisionCreate) -> str:
    if payload.revision_label:
        return payload.revision_label
    if payload.commit_sha:
        return payload.commit_sha
    digest = hashlib.sha256(
        f"{payload.file_digest}:{len(payload.line_hashes)}".encode("utf-8")
    ).hexdigest()
    return f"worktree:{digest[:12]}"


def _get_owned_session(
    db: Session, user: User, session_id: UUID | None, repository_identifier: str
) -> DevelopmentSession | None:
    if session_id is None:
        return None
    session = db.scalar(
        select(DevelopmentSession).where(
            DevelopmentSession.id == session_id,
            DevelopmentSession.owner_id == user.id,
        )
    )
    if session is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Development session not found",
        )
    if session.repository_identifier != repository_identifier:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Session repository does not match the revision repository",
        )
    return session


def _collect_claims(
    db: Session,
    user: User,
    payload: AttributionRevisionCreate,
    session: DevelopmentSession | None,
    line_hashes: list[str],
) -> ClaimSet:
    claim_set = ClaimSet()
    if session is not None:
        events = list(
            db.scalars(
                select(EvidenceEvent)
                .where(EvidenceEvent.session_id == session.id)
                .order_by(EvidenceEvent.occurred_at, EvidenceEvent.created_at)
            ).all()
        )
        claim_set = claims_from_evidence(
            [_evidence_event_dict(event) for event in events],
            relative_path=payload.relative_path,
            previous_relative_path=payload.previous_relative_path,
            file_digest=payload.file_digest,
            line_hashes=line_hashes,
        )
    if payload.generation_record_id is not None:
        record = db.scalar(
            select(GenerationRecord).where(
                GenerationRecord.id == payload.generation_record_id,
                GenerationRecord.owner_id == user.id,
            )
        )
        if record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Generation record not found",
            )
        claim_set.claims.extend(
            claims_from_generation_record(
                {
                    "content_hash": record.content_hash,
                    "ai_model": record.ai_model,
                    "requested_model": record.requested_model,
                },
                file_digest=payload.file_digest,
            )
        )
    return claim_set


def _previous_revisions(
    db: Session, previous_rows: list[CodeFileRevision]
) -> list[PreviousRevision]:
    previous: list[PreviousRevision] = []
    for row in previous_rows:
        previous.append(
            PreviousRevision(
                revision_id=str(row.id),
                line_hashes=list(row.line_hashes or []),
                regions=[
                    _region_from_row(item) for item in _revision_regions(db, row.id)
                ],
                relative_path=row.relative_path,
            )
        )
    return previous


def _persist_revision(
    db: Session,
    user: User,
    payload: AttributionRevisionCreate,
    *,
    revision_label: str,
    line_hashes: list[str],
    signature: str,
    result: AttributionResult,
    previous_rows: list[CodeFileRevision],
    supersedes: CodeFileRevision | None,
) -> tuple[CodeFileRevision, list[CodeAttribution], list[CodeAttributionEvent]]:
    revision = CodeFileRevision(
        owner_id=user.id,
        session_id=payload.session_id,
        repository_identifier=payload.repository_identifier,
        relative_path=payload.relative_path,
        previous_relative_path=payload.previous_relative_path,
        revision_label=revision_label,
        commit_sha=payload.commit_sha,
        parent_commit_sha=payload.parent_commit_sha
        or (payload.parent_commit_shas[0] if payload.parent_commit_shas else None),
        git_branch=payload.git_branch,
        change_kind=payload.change_kind,
        file_digest=payload.file_digest,
        line_hashes=line_hashes,
        evidence_signature=signature,
        supersedes_revision_id=supersedes.id if supersedes else None,
    )
    db.add(revision)
    db.flush()

    from_commit = previous_rows[0].commit_sha if previous_rows else None
    saved_rows: list[CodeAttribution] = []
    for region in result.regions:
        row = CodeAttribution(
            owner_id=user.id,
            revision_id=revision.id,
            repository_identifier=payload.repository_identifier,
            relative_path=payload.relative_path,
            commit_sha=payload.commit_sha,
            parent_commit_sha=revision.parent_commit_sha,
            start_line=region.start_line,
            end_line=region.end_line,
            line_hashes=list(region.line_hashes),
            region_hash=region.region_hash,
            contribution_type=region.contribution_type,
            contributor_type=region.contributor_type,
            provenance=region.provenance,
            confidence=region.confidence,
            basis=region.basis,
            agent_identity=region.agent_identity,
            model_identifier=region.model_identifier,
            session_id=UUID(region.session_id)
            if region.session_id
            else payload.session_id,
            evidence_event_ids=list(region.evidence_event_ids),
            source_attribution_id=UUID(region.source_attribution_id)
            if region.source_attribution_id
            else None,
        )
        db.add(row)
        saved_rows.append(row)
    db.flush()

    saved_events: list[CodeAttributionEvent] = []
    for event in result.events:
        attribution_id = _event_attribution_id(event, saved_rows)
        record = CodeAttributionEvent(
            owner_id=user.id,
            attribution_id=attribution_id,
            revision_id=revision.id,
            repository_identifier=payload.repository_identifier,
            relative_path=payload.relative_path,
            event_type=event.event_type,
            from_commit_sha=from_commit,
            to_commit_sha=payload.commit_sha,
            detail=event.detail,
        )
        db.add(record)
        saved_events.append(record)
    db.commit()
    for item in [*saved_rows, revision, *saved_events]:
        db.refresh(item)
    return revision, saved_rows, saved_events


def _event_attribution_id(event, saved_rows: list[CodeAttribution]) -> UUID | None:
    if event.region_index is not None and event.region_index < len(saved_rows):
        return saved_rows[event.region_index].id
    if event.event_type in {"modified", "renamed"} and event.detail:
        to_start = event.detail.get("to_start_line")
        if isinstance(to_start, int):
            for row in saved_rows:
                if row.start_line <= to_start <= row.end_line:
                    return row.id
    return None


def _revision_events(db: Session, revision_id: UUID) -> list[CodeAttributionEvent]:
    return list(
        db.scalars(
            select(CodeAttributionEvent)
            .where(CodeAttributionEvent.revision_id == revision_id)
            .order_by(CodeAttributionEvent.occurred_at)
        ).all()
    )


def _find_reconciled_revision(
    db: Session,
    owner_id: UUID,
    repository_identifier: str,
    relative_path: str,
    *,
    file_digest: str,
    line_hashes: list[str],
    signature: str,
) -> CodeFileRevision | None:
    """Latest revision of this exact snapshot already built from this evidence."""
    for row in db.scalars(
        select(CodeFileRevision)
        .where(
            CodeFileRevision.owner_id == owner_id,
            CodeFileRevision.repository_identifier == repository_identifier,
            CodeFileRevision.relative_path == relative_path,
            CodeFileRevision.file_digest == file_digest,
        )
        .order_by(CodeFileRevision.created_at.desc(), CodeFileRevision.id.desc())
    ).all():
        if (
            list(row.line_hashes or []) == line_hashes
            and row.evidence_signature == signature
        ):
            return row
    return None


def _superseding_label(
    db: Session, user: User, payload: AttributionRevisionCreate, base_label: str
) -> str:
    index = 2
    while (
        _find_revision_by_label(
            db,
            user.id,
            payload.repository_identifier,
            payload.relative_path,
            f"{base_label}#{index}",
        )
        is not None
    ):
        index += 1
    return f"{base_label}#{index}"


def _existing_revision_response(
    db: Session,
    existing: CodeFileRevision,
    claim_set: ClaimSet,
    lineage_status: str,
    lineage_notes: list[str],
) -> ApiResponse[AttributionRevisionRead]:
    rows = _revision_regions(db, existing.id)
    events = _revision_events(db, existing.id)
    uncertain = sum(1 for event in events if event.event_type == "uncertain")
    return ApiResponse(
        data=_revision_read(
            existing,
            rows,
            events,
            uncertain_regions=uncertain,
            lineage_status=lineage_status,
            lineage_notes=lineage_notes,
            rejected_claims=claim_set.rejected,
            unscoped_events=claim_set.unscoped_events,
        )
    )


@router.post(
    "/revisions",
    status_code=status.HTTP_201_CREATED,
)
def capture_attribution_revision(
    payload: AttributionRevisionCreate,
    db: DbSession,
    user: CurrentUser,
) -> ApiResponse[AttributionRevisionRead]:
    session = _get_owned_session(
        db, user, payload.session_id, payload.repository_identifier
    )
    try:
        line_hashes = normalize_line_hashes(payload.line_hashes)
    except attribution_service.AttributionError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from None

    claim_set = _collect_claims(db, user, payload, session, line_hashes)
    signature = evidence_signature(claim_set.claims)
    previous_rows, lineage_status, lineage_notes = _resolve_lineage(
        db, user.id, payload
    )

    base_label = _default_revision_label(payload)
    revision_label = base_label
    existing = _find_revision_by_label(
        db, user.id, payload.repository_identifier, payload.relative_path, base_label
    )
    supersedes: CodeFileRevision | None = None
    if existing is not None:
        same_snapshot = (
            existing.file_digest == payload.file_digest
            and list(existing.line_hashes or []) == line_hashes
        )
        if not same_snapshot:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A different revision already exists for this file and revision label",
            )
        if existing.evidence_signature == signature:
            return _existing_revision_response(
                db, existing, claim_set, lineage_status, lineage_notes
            )
        # A superseding revision for this exact snapshot and evidence may
        # already exist (duplicate delivery): return it instead of creating
        # another one.
        reconciled_match = _find_reconciled_revision(
            db,
            user.id,
            payload.repository_identifier,
            payload.relative_path,
            file_digest=payload.file_digest,
            line_hashes=line_hashes,
            signature=signature,
        )
        if reconciled_match is not None:
            return _existing_revision_response(
                db, reconciled_match, claim_set, lineage_status, lineage_notes
            )
        # Evidence for this snapshot materially changed (for example the
        # supporting evidence synced later): record an explicit superseding
        # revision; the earlier revision is never rewritten.
        supersedes = existing
        revision_label = _superseding_label(db, user, payload, base_label)

    result = compute_revision_attribution(
        new_line_hashes=line_hashes,
        claims=claim_set.claims,
        previous=_previous_revisions(db, previous_rows),
        renamed_from=(
            payload.previous_relative_path
            if payload.previous_relative_path and previous_rows
            else None
        ),
    )
    revision, saved_rows, saved_events = _persist_revision(
        db,
        user,
        payload,
        revision_label=revision_label,
        line_hashes=line_hashes,
        signature=signature,
        result=result,
        previous_rows=previous_rows,
        supersedes=supersedes,
    )
    return ApiResponse(
        data=_revision_read(
            revision,
            saved_rows,
            saved_events,
            uncertain_regions=result.uncertain_regions,
            lineage_status=lineage_status,
            lineage_notes=lineage_notes,
            rejected_claims=claim_set.rejected,
            unscoped_events=claim_set.unscoped_events,
            reconciled=supersedes is not None,
        )
    )


@router.get("/files")
def list_attribution_files(
    db: DbSession,
    user: CurrentUser,
    repository_identifier: str | None = Query(default=None, max_length=255),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> ApiResponse[AttributionFileList]:
    query = select(CodeFileRevision).where(CodeFileRevision.owner_id == user.id)
    if repository_identifier:
        query = query.where(
            CodeFileRevision.repository_identifier == repository_identifier
        )
    revisions = list(
        db.scalars(
            query.order_by(
                CodeFileRevision.created_at.desc(), CodeFileRevision.id.desc()
            )
        ).all()
    )
    latest: dict[tuple[str, str], CodeFileRevision] = {}
    for revision in revisions:
        key = (revision.repository_identifier, revision.relative_path)
        latest.setdefault(key, revision)
    ordered = sorted(
        latest.values(),
        key=lambda item: (item.repository_identifier, item.relative_path),
    )
    total = len(ordered)
    page = ordered[offset : offset + limit]
    items = [
        _file_summary(revision, _revision_regions(db, revision.id)) for revision in page
    ]
    return ApiResponse(
        data=AttributionFileList(items=items, total=total, limit=limit, offset=offset)
    )


@router.get("/file")
def get_attribution_file(
    db: DbSession,
    user: CurrentUser,
    repository_identifier: str = Query(min_length=1, max_length=255),
    relative_path: str = Query(min_length=1, max_length=1024),
    revision_label: str | None = Query(default=None, max_length=100),
) -> ApiResponse[AttributionFileDetail]:
    revision = (
        _find_revision_by_label(
            db, user.id, repository_identifier, relative_path, revision_label
        )
        if revision_label
        else _latest_revision(db, user.id, repository_identifier, relative_path)
    )
    if revision is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Attribution file not found"
        )
    rows = _revision_regions(db, revision.id)
    history = list(
        db.scalars(
            select(CodeAttributionEvent)
            .where(
                CodeAttributionEvent.owner_id == user.id,
                CodeAttributionEvent.repository_identifier == repository_identifier,
                CodeAttributionEvent.relative_path == relative_path,
            )
            .order_by(CodeAttributionEvent.occurred_at.desc())
            .limit(200)
        ).all()
    )
    revisions = list(
        db.scalars(
            select(CodeFileRevision)
            .where(
                CodeFileRevision.owner_id == user.id,
                CodeFileRevision.repository_identifier == repository_identifier,
                CodeFileRevision.relative_path == relative_path,
            )
            .order_by(CodeFileRevision.created_at.desc())
            .limit(50)
        ).all()
    )
    return ApiResponse(
        data=AttributionFileDetail(
            file=_file_summary(revision, rows),
            regions=[_region_read(row) for row in rows],
            history=[_event_read(event) for event in history],
            revisions=[
                {
                    "revision_id": str(item.id),
                    "revision_label": item.revision_label,
                    "commit_sha": item.commit_sha,
                    "parent_commit_sha": item.parent_commit_sha,
                    "file_digest": item.file_digest,
                    "line_count": len(item.line_hashes or []),
                    "change_kind": item.change_kind,
                    "created_at": _utc(item.created_at).isoformat(),
                }
                for item in revisions
            ],
        )
    )


def _graph_session_filter(
    db: Session,
    user: User,
    session_id: UUID | None,
    passport_id: str | None,
) -> tuple[set[str], str | None]:
    session_filter: set[str] = set()
    passport_repo: str | None = None
    if session_id is not None:
        session = db.scalar(
            select(DevelopmentSession).where(
                DevelopmentSession.id == session_id,
                DevelopmentSession.owner_id == user.id,
            )
        )
        if session is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Development session not found",
            )
        session_filter.add(str(session.id))
    if passport_id is not None:
        passport = db.scalar(
            select(DevelopmentPassport).where(
                DevelopmentPassport.passport_id == passport_id,
                DevelopmentPassport.owner_id == user.id,
            )
        )
        if passport is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Development passport not found",
            )
        session_filter.update(str(item) for item in (passport.session_ids or []))
        passport_repo = passport.repository_identifier
    return session_filter, passport_repo


@router.get("/graph")
def get_attribution_graph(
    db: DbSession,
    user: CurrentUser,
    repository_identifier: str | None = Query(default=None, max_length=255),
    session_id: UUID | None = Query(default=None),
    passport_id: str | None = Query(default=None, max_length=48),
) -> ApiResponse[AttributionGraph]:
    session_filter, passport_repo = _graph_session_filter(
        db, user, session_id, passport_id
    )
    repository_identifier = repository_identifier or passport_repo

    query = select(CodeFileRevision).where(CodeFileRevision.owner_id == user.id)
    if repository_identifier:
        query = query.where(
            CodeFileRevision.repository_identifier == repository_identifier
        )
    revisions = list(
        db.scalars(
            query.order_by(
                CodeFileRevision.created_at.desc(), CodeFileRevision.id.desc()
            )
        ).all()
    )
    latest: dict[tuple[str, str], CodeFileRevision] = {}
    for revision in revisions:
        if session_filter and str(revision.session_id) not in session_filter:
            # A file only counts when one of its revisions belongs to the
            # requested sessions; otherwise it is unrelated work.
            continue
        key = (revision.repository_identifier, revision.relative_path)
        latest.setdefault(key, revision)

    files: list[AttributionFileSummary] = []
    buckets: dict[str, dict[str, int]] = {
        name: {"lines": 0, "regions": 0}
        for name in attribution_service.CONTRIBUTION_TYPES
    }
    provenance_counts: dict[str, int] = {}
    classifications: dict[str, int] = {}
    totals = {"total_lines": 0, "attributed_lines": 0, "unknown_lines": 0}
    for revision in sorted(
        latest.values(),
        key=lambda item: (item.repository_identifier, item.relative_path),
    ):
        rows = _revision_regions(db, revision.id)
        summary = _file_summary(revision, rows)
        files.append(summary)
        classifications[summary.summary.classification] = (
            classifications.get(summary.summary.classification, 0) + 1
        )
        for name in totals:
            totals[name] += summary.summary.coverage[name]
        for row in rows:
            bucket = buckets.setdefault(
                row.contribution_type, {"lines": 0, "regions": 0}
            )
            bucket["lines"] += row.end_line - row.start_line + 1
            bucket["regions"] += 1
            provenance_counts[row.provenance] = (
                provenance_counts.get(row.provenance, 0) + 1
            )

    change_query = select(CodeAttributionEvent).where(
        CodeAttributionEvent.owner_id == user.id
    )
    if repository_identifier:
        change_query = change_query.where(
            CodeAttributionEvent.repository_identifier == repository_identifier
        )
    changes = list(
        db.scalars(
            change_query.order_by(CodeAttributionEvent.occurred_at.desc()).limit(100)
        ).all()
    )
    tracked_event_types = {
        "preserved",
        "modified",
        "deleted",
        "uncertain",
        "conflict",
        "renamed",
        "created",
    }
    commit_changes = [
        AttributionCommitChange(
            commit_sha=event.to_commit_sha,
            relative_path=event.relative_path,
            event_type=event.event_type,
            detail=event.detail,
            occurred_at=_utc(event.occurred_at),
        )
        for event in changes
        if event.event_type in tracked_event_types
    ]
    return ApiResponse(
        data=AttributionGraph(
            repository_identifier=repository_identifier,
            session_id=session_id,
            total_files=len(files),
            total_lines=totals["total_lines"],
            attributed_lines=totals["attributed_lines"],
            unknown_lines=totals["unknown_lines"],
            buckets=[
                AttributionGraphBucket(
                    contribution_type=name,
                    lines=values["lines"],
                    regions=values["regions"],
                )
                for name, values in buckets.items()
            ],
            file_classifications=classifications,
            files=files[:200],
            commit_changes=commit_changes,
            provenance_counts=provenance_counts,
            noted_limitations=list(NOTED_LIMITATIONS),
        )
    )
