"""Deterministic, evidence-backed human–AI code attribution.

The service never stores or inspects source content: callers supply a file
digest and one SHA-256 digest per normalized line. Attribution is built from
recorded evidence and is then mapped from one revision to the next with a
deterministic line-level diff (``difflib.SequenceMatcher`` over line digests).

Rules enforced here:

* provenance is derived server-side from the evidence that supports a claim;
  a client-supplied provenance is never trusted, so ``user_confirmed`` or
  ``inferred`` evidence can never become ``verified``;
* combining evidence takes the *weakest* provenance (never promotes);
* a file save event proves activity only — it never establishes authorship of
  a whole file or of untouched lines; it attributes only the lines a mapped
  diff shows were added or replaced by that edit;
* line-scoped claims carry validated 1-based positions, so two identical lines
  are never conflated: a claim for one occurrence never covers another;
* lines that no recorded evidence accounts for stay ``unknown`` — a commit
  shows who committed code, not who or what wrote it;
* when a deterministic mapping is no longer reliable (major rewrite,
  conflicting parents, ambiguous duplicates) the affected attribution becomes
  ``uncertain`` (unknown) instead of being guessed.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Any, Iterable, Sequence

# Ordered weakest -> strongest. The ladder is fixed: verified > user_confirmed
# > observed > inferred > unknown.
PROVENANCE_ORDER: tuple[str, ...] = (
    "unknown",
    "inferred",
    "observed",
    "user_confirmed",
    "verified",
)
PROVENANCE_RANK: dict[str, int] = {
    name: index for index, name in enumerate(PROVENANCE_ORDER)
}
CONFIDENCE_BY_PROVENANCE: dict[str, float] = {
    "unknown": 0.0,
    "inferred": 0.4,
    "observed": 0.7,
    "user_confirmed": 0.8,
    "verified": 1.0,
}

CONTRIBUTION_TYPES: tuple[str, ...] = (
    "ai_generated",
    "human_written",
    "human_modified",
    "collaborative",
    "unknown",
)
CONTRIBUTOR_TYPES: tuple[str, ...] = ("human", "ai_agent", "mixed", "unknown")

# A revision whose line similarity to the previous revision falls below this
# ratio is treated as a major rewrite: only exact region-level anchors are
# preserved, everything else is reported as uncertain.
MAJOR_REWRITE_SIMILARITY = 0.4

AGENT_CLAIM_CLASSIFICATIONS = frozenset(
    {"DIRECT_AGENT_EVENT", "USER_CONFIRMED_AGENT_ACTIVITY"}
)

# A save/modify event proves an edit happened. It attributes only the lines the
# mapped diff shows the edit introduced — never untouched lines and never a
# newly created file.
HUMAN_EDIT_EVENT_TYPES = frozenset({"file_modified"})
CONFIRMED_AUTHORSHIP_EVENT = "authorship_confirmed"


class AttributionError(ValueError):
    """Raised when attribution input is structurally invalid."""


@dataclass(frozen=True)
class EvidenceClaim:
    """A single piece of evidence that supports attributing certain lines.

    ``scope`` is ``"positions"`` (validated 0-based line indices) or ``"file"``
    (an explicit confirmation bound to the file's exact content digest).
    """

    kind: str  # "agent" | "human"
    contribution_type: str
    contributor_type: str
    provenance: str
    basis: str
    confidence: float
    scope: str = "positions"
    line_positions: frozenset[int] | None = None
    agent_identity: str | None = None
    model_identifier: str | None = None
    session_id: str | None = None
    evidence_event_id: str | None = None


@dataclass
class AttributionRegion:
    """Attribution for one contiguous 1-based inclusive line range."""

    start_line: int
    end_line: int
    line_hashes: list[str]
    contribution_type: str
    contributor_type: str
    provenance: str
    confidence: float
    basis: str
    agent_identity: str | None = None
    model_identifier: str | None = None
    session_id: str | None = None
    evidence_event_ids: list[str] = field(default_factory=list)
    source_attribution_id: str | None = None

    @property
    def region_hash(self) -> str:
        return region_hash(self.line_hashes)


@dataclass
class HistoryEvent:
    """One attribution change produced while mapping to a new revision."""

    event_type: str
    detail: dict[str, Any]
    region_index: int | None = None


@dataclass
class PreviousRevision:
    revision_id: str | None
    line_hashes: list[str]
    regions: list[AttributionRegion]
    relative_path: str


@dataclass
class AttributionResult:
    regions: list[AttributionRegion]
    events: list[HistoryEvent]
    file_classification: str
    file_provenance: str
    coverage: dict[str, int]
    renamed_from: str | None = None
    uncertain_regions: int = 0


@dataclass
class ClaimSet:
    """Claims derived from recorded evidence for one revision."""

    claims: list[EvidenceClaim] = field(default_factory=list)
    rejected: list[dict[str, Any]] = field(default_factory=list)
    unscoped_events: list[str] = field(default_factory=list)
    human_edit_observed: bool = False


def region_hash(line_hashes: Sequence[str]) -> str:
    return hashlib.sha256("\n".join(line_hashes).encode("utf-8")).hexdigest()


def weakest_provenance(*provenances: str) -> str:
    """Combine evidence provenance without ever promoting it."""
    ranked = [PROVENANCE_RANK.get(p, 0) for p in provenances if p]
    if not ranked:
        return "unknown"
    return PROVENANCE_ORDER[min(ranked)]


def provenance_conflict(provenance: str, sources: Iterable[str]) -> bool:
    """True when ``provenance`` is stronger than any supporting source."""
    rank = PROVENANCE_RANK.get(provenance, -1)
    return any(rank > PROVENANCE_RANK.get(source, 0) for source in sources)


def normalize_line_hash(value: str) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise AttributionError("line hash must be a 64-character sha-256 digest")
    lowered = value.lower()
    if any(c not in "0123456789abcdef" for c in lowered):
        raise AttributionError("line hash must be a sha-256 hex digest")
    return lowered


def normalize_line_hashes(
    values: Sequence[str], *, max_lines: int = 50000
) -> list[str]:
    if not isinstance(values, (list, tuple)):
        raise AttributionError("line_hashes must be a list")
    if len(values) > max_lines:
        raise AttributionError("line_hashes exceeds the maximum line count")
    return [normalize_line_hash(value) for value in values]


# --- Evidence claims -------------------------------------------------------


def _event_paths(event: dict[str, Any]) -> set[str]:
    details = event.get("details") or {}
    paths = {
        str(path).replace("\\", "/")
        for path in (details.get("affected_paths") or [])
        if isinstance(path, str)
    }
    if event.get("relative_path"):
        paths.add(str(event["relative_path"]).replace("\\", "/"))
    return paths


def _validate_line_scopes(
    scopes: Sequence[Any], line_hashes: Sequence[str]
) -> tuple[frozenset[int], list[dict[str, Any]]]:
    """Validate client-supplied positions against the recorded line digests."""
    positions: set[int] = set()
    rejected: list[dict[str, Any]] = []
    for scope in scopes:
        if not isinstance(scope, dict):
            rejected.append({"reason": "malformed_scope"})
            continue
        try:
            start = int(scope.get("start_line"))
            end = int(scope.get("end_line"))
            hashes = [str(h).lower() for h in (scope.get("line_hashes") or [])]
        except (TypeError, ValueError):
            rejected.append({"reason": "malformed_scope"})
            continue
        if start < 1 or end < start:
            rejected.append(
                {"reason": "invalid_range", "start_line": start, "end_line": end}
            )
            continue
        if end > len(line_hashes):
            rejected.append(
                {"reason": "out_of_range", "start_line": start, "end_line": end}
            )
            continue
        if len(hashes) != end - start + 1:
            rejected.append(
                {"reason": "range_hash_count_mismatch", "start_line": start}
            )
            continue
        expected = [str(h).lower() for h in line_hashes[start - 1 : end]]
        if hashes != expected:
            rejected.append(
                {"reason": "line_hash_mismatch", "start_line": start, "end_line": end}
            )
            continue
        positions.update(range(start - 1, end))
    return frozenset(positions), rejected


def _agent_claim(
    event: dict[str, Any],
    details: dict[str, Any],
    *,
    provenance: str,
    scope: str,
    positions: frozenset[int] | None,
    basis_suffix: str,
) -> EvidenceClaim:
    return EvidenceClaim(
        kind="agent",
        contribution_type="ai_generated",
        contributor_type="ai_agent",
        provenance=provenance,
        basis=f"{provenance}_agent_{basis_suffix}",
        confidence=CONFIDENCE_BY_PROVENANCE[provenance],
        scope=scope,
        line_positions=positions,
        agent_identity=details.get("agent_name"),
        model_identifier=details.get("model_id") or None,
        session_id=event.get("session_id"),
        evidence_event_id=event.get("event_id"),
    )


def _path_scopes(details: dict[str, Any], paths: set[str]) -> Sequence[Any] | None:
    scopes_by_path = details.get("line_scopes_by_path") or {}
    if not isinstance(scopes_by_path, dict):
        return None
    for key in paths:
        if isinstance(scopes_by_path.get(key), list):
            return scopes_by_path[key]
    return None


def _agent_claim_from_event(
    event: dict[str, Any],
    details: dict[str, Any],
    *,
    paths: set[str],
    line_hashes: Sequence[str],
    file_digest: str,
    claim_set: ClaimSet,
) -> None:
    classification = details.get("classification")
    if classification not in AGENT_CLAIM_CLASSIFICATIONS:
        return
    provenance = (
        "user_confirmed"
        if classification == "USER_CONFIRMED_AGENT_ACTIVITY"
        else "observed"
    )
    scopes = _path_scopes(details, paths)
    if scopes is not None:
        positions, rejected = _validate_line_scopes(scopes, line_hashes)
        for item in rejected:
            claim_set.rejected.append(
                {
                    "event_id": event.get("event_id"),
                    "path": event.get("relative_path"),
                    **item,
                }
            )
        if positions:
            claim_set.claims.append(
                _agent_claim(
                    event,
                    details,
                    provenance=provenance,
                    scope="positions",
                    positions=positions,
                    basis_suffix="activity",
                )
            )
        return
    # Without line detail the claim applies only when the evidence names the
    # exact content it applies to — never merely because a session was active.
    if details.get("affected_content_sha256") == file_digest:
        claim_set.claims.append(
            _agent_claim(
                event,
                details,
                provenance=provenance,
                scope="file",
                positions=None,
                basis_suffix="file_scope",
            )
        )
    elif event.get("event_id"):
        claim_set.unscoped_events.append(str(event["event_id"]))


def _confirmed_claim_from_event(
    event: dict[str, Any],
    details: dict[str, Any],
    *,
    line_hashes: Sequence[str],
    file_digest: str,
    claim_set: ClaimSet,
) -> None:
    if details.get("content_sha256") != file_digest:
        claim_set.rejected.append(
            {
                "event_id": event.get("event_id"),
                "path": event.get("relative_path"),
                "reason": "content_digest_mismatch",
            }
        )
        return
    positions, rejected = _validate_line_scopes(
        details.get("line_scopes") or [], line_hashes
    )
    for item in rejected:
        claim_set.rejected.append(
            {
                "event_id": event.get("event_id"),
                "path": event.get("relative_path"),
                **item,
            }
        )
    if not positions:
        return
    is_human = details.get("attribution") == "human"
    claim_set.claims.append(
        EvidenceClaim(
            kind="human" if is_human else "agent",
            contribution_type="human_written" if is_human else "ai_generated",
            contributor_type="human" if is_human else "ai_agent",
            provenance="user_confirmed",
            basis=(
                "user_confirmed_human_authorship"
                if is_human
                else "user_confirmed_agent_authorship"
            ),
            confidence=CONFIDENCE_BY_PROVENANCE["user_confirmed"],
            scope="positions",
            line_positions=positions,
            agent_identity=None if is_human else details.get("agent_name"),
            model_identifier=None if is_human else (details.get("model_id") or None),
            session_id=event.get("session_id"),
            evidence_event_id=event.get("event_id"),
        )
    )


def claims_from_evidence(
    events: Iterable[dict[str, Any]],
    *,
    relative_path: str,
    previous_relative_path: str | None,
    file_digest: str,
    line_hashes: Sequence[str],
) -> ClaimSet:
    """Derive attribution claims from stored session evidence events.

    ``events`` are plain dicts with the fields of an ``EvidenceEvent`` row.
    Only evidence that can actually name what was written produces a claim:

    * ``agent_activity`` events with a user-confirmed or direct classification
      produce an agent claim — exact (validated) line positions when the event
      carries line scopes, or file-scoped only when it names this exact content;
    * ``authorship_confirmed`` events produce a developer-confirmed claim for
      the validated line positions they name;
    * ``file_modified`` events do not produce authorship claims at all; a
      matching event only marks that an observed human edit happened, which the
      mapper applies to lines the diff shows the edit introduced;
    * ``file_created`` and ``commit_created`` events establish no authorship.
    """
    paths = {relative_path}
    if previous_relative_path:
        paths.add(previous_relative_path)
    claim_set = ClaimSet()
    for event in events:
        if not (_event_paths(event) & paths):
            continue
        event_type = event.get("event_type")
        details = event.get("details") or {}
        if event_type == "agent_activity":
            _agent_claim_from_event(
                event,
                details,
                paths=paths,
                line_hashes=line_hashes,
                file_digest=file_digest,
                claim_set=claim_set,
            )
        elif event_type == CONFIRMED_AUTHORSHIP_EVENT:
            _confirmed_claim_from_event(
                event,
                details,
                line_hashes=line_hashes,
                file_digest=file_digest,
                claim_set=claim_set,
            )
        elif (
            event_type in HUMAN_EDIT_EVENT_TYPES
            and event.get("content_sha256") == file_digest
        ):
            claim_set.human_edit_observed = True
    return claim_set


def claims_from_generation_record(
    record: dict[str, Any] | None, *, file_digest: str
) -> list[EvidenceClaim]:
    """A server-recorded generation whose content hash equals this file."""
    if not record or record.get("content_hash") != file_digest:
        return []
    model = record.get("requested_model") or record.get("ai_model")
    return [
        EvidenceClaim(
            kind="agent",
            contribution_type="ai_generated",
            contributor_type="ai_agent",
            provenance="verified",
            basis="verified_server_generation_record",
            confidence=CONFIDENCE_BY_PROVENANCE["verified"],
            scope="file",
            line_positions=None,
            agent_identity="openrouter",
            model_identifier=model,
        )
    ]


def evidence_signature(
    claims: Iterable[EvidenceClaim], *, human_edit_observed: bool
) -> str:
    """Deterministic digest of the evidence snapshot behind a revision."""
    parts = [
        "|".join(
            [
                claim.kind,
                claim.scope,
                ",".join(str(i) for i in sorted(claim.line_positions or ())),
                claim.provenance,
                claim.basis,
                claim.agent_identity or "",
                claim.model_identifier or "",
                claim.evidence_event_id or "",
            ]
        )
        for claim in claims
    ]
    parts.sort()
    parts.append(f"human_edit_observed={human_edit_observed}")
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


# --- Per-line dispositions -------------------------------------------------


@dataclass
class _LineDisposition:
    contribution_type: str
    contributor_type: str
    provenance: str
    basis: str
    confidence: float
    agent_identity: str | None = None
    model_identifier: str | None = None
    session_id: str | None = None
    evidence_event_ids: list[str] = field(default_factory=list)
    source_attribution_id: str | None = None
    lineage: str = "new"  # new | preserved | modified


def _unknown_disposition(
    basis: str, *, source: str | None = None, lineage: str = "modified"
) -> _LineDisposition:
    return _LineDisposition(
        contribution_type="unknown",
        contributor_type="unknown",
        provenance="unknown",
        basis=basis,
        confidence=0.0,
        source_attribution_id=source,
        lineage=lineage,
    )


def _merge_claims(claims: Sequence[EvidenceClaim]) -> _LineDisposition:
    """Combine claims that cover the same line.

    Disagreeing claims resolve to ``unknown`` with basis ``conflicting_evidence``;
    agreeing claims keep the weakest provenance and only evidence-backed fields.
    """
    contributions = {claim.contribution_type for claim in claims}
    contributors = {claim.contributor_type for claim in claims}
    identities = {claim.agent_identity for claim in claims if claim.kind == "agent"}
    evidence_ids = sorted(
        {claim.evidence_event_id for claim in claims if claim.evidence_event_id}
    )
    if len(contributions) > 1 or len(contributors) > 1 or len(identities) > 1:
        return _LineDisposition(
            contribution_type="unknown",
            contributor_type="unknown",
            provenance="unknown",
            basis="conflicting_evidence",
            confidence=0.0,
            evidence_event_ids=evidence_ids,
        )
    provenance = weakest_provenance(*(claim.provenance for claim in claims))
    chosen = min(claims, key=lambda c: PROVENANCE_RANK.get(c.provenance, 0))
    identity = chosen.agent_identity if chosen.kind == "agent" else None
    return _LineDisposition(
        contribution_type=chosen.contribution_type,
        contributor_type=chosen.contributor_type,
        provenance=provenance,
        basis=chosen.basis,
        confidence=CONFIDENCE_BY_PROVENANCE[provenance],
        agent_identity=identity,
        model_identifier=chosen.model_identifier if identity else None,
        session_id=next(
            (claim.session_id for claim in claims if claim.session_id), None
        ),
        evidence_event_ids=evidence_ids,
    )


def _claims_at(
    claims: Sequence[EvidenceClaim], index: int
) -> tuple[list[EvidenceClaim], list[EvidenceClaim]]:
    """Position-scoped claims that cover line ``index`` plus file-scoped ones."""
    agent_claims: list[EvidenceClaim] = []
    human_claims: list[EvidenceClaim] = []
    for claim in claims:
        if claim.scope == "file":
            if claim.kind == "agent":
                agent_claims.append(claim)
            continue
        positions = claim.line_positions or frozenset()
        if index not in positions:
            continue
        if claim.kind == "agent":
            agent_claims.append(claim)
        else:
            human_claims.append(claim)
    return agent_claims, human_claims


def _classify_new_line(
    index: int,
    claims: Sequence[EvidenceClaim],
    *,
    human_edit_observed: bool,
) -> _LineDisposition:
    agent_claims, human_claims = _claims_at(claims, index)
    if agent_claims and human_claims:
        return _unknown_disposition("conflicting_evidence", lineage="new")
    if agent_claims:
        disposition = _merge_claims(agent_claims)
        disposition.lineage = "new"
        return disposition
    if human_claims:
        disposition = _merge_claims(human_claims)
        disposition.lineage = "new"
        return disposition
    if human_edit_observed:
        return _LineDisposition(
            contribution_type="human_written",
            contributor_type="human",
            provenance="observed",
            basis="observed_human_edit_inserted_lines",
            confidence=CONFIDENCE_BY_PROVENANCE["observed"],
            lineage="new",
        )
    return _unknown_disposition("no_recorded_evidence_for_lines", lineage="new")


def _agent_with_lineage(
    region: AttributionRegion, claims: Sequence[EvidenceClaim]
) -> _LineDisposition:
    disposition = _merge_claims(claims)
    if region.contribution_type in {"human_written", "human_modified", "collaborative"}:
        disposition.contribution_type = "collaborative"
        disposition.contributor_type = "mixed"
        disposition.basis = "agent_edit_of_human_authored_region"
    else:
        disposition.contribution_type = "ai_generated"
    disposition.provenance = weakest_provenance(
        disposition.provenance, region.provenance
    )
    disposition.confidence = CONFIDENCE_BY_PROVENANCE[disposition.provenance]
    disposition.source_attribution_id = _previous_region_id(region)
    disposition.lineage = "modified"
    return disposition


def _human_with_lineage(
    region: AttributionRegion,
    claims: Sequence[EvidenceClaim] | None,
    *,
    provenance: str,
    basis: str,
    evidence_event_ids: Sequence[str] = (),
    session_id: str | None = None,
) -> _LineDisposition:
    combined = weakest_provenance(provenance, region.provenance)
    if region.contribution_type == "unknown":
        contribution, contributor = "human_written", "human"
    else:
        contribution, contributor = "human_modified", "human"
    return _LineDisposition(
        contribution_type=contribution,
        contributor_type=contributor,
        provenance=combined,
        basis=basis,
        confidence=CONFIDENCE_BY_PROVENANCE[combined],
        session_id=session_id
        or next((c.session_id for c in (claims or []) if c.session_id), None),
        evidence_event_ids=list(evidence_event_ids),
        source_attribution_id=_previous_region_id(region),
        lineage="modified",
    )


def _derived_from_region(
    region: AttributionRegion,
    index: int,
    claims: Sequence[EvidenceClaim],
    *,
    human_edit_observed: bool,
) -> _LineDisposition:
    """Classify a line that replaces a previously attributed region."""
    agent_claims, human_claims = _claims_at(claims, index)
    if agent_claims and human_claims:
        return _unknown_disposition(
            "conflicting_evidence", source=_previous_region_id(region)
        )
    if agent_claims:
        return _agent_with_lineage(region, agent_claims)
    if human_claims:
        merged = _merge_claims(human_claims)
        return _human_with_lineage(
            region,
            human_claims,
            provenance=merged.provenance,
            basis=(
                "user_confirmed_human_authorship"
                if merged.provenance == "user_confirmed"
                else merged.basis
            ),
            evidence_event_ids=merged.evidence_event_ids,
            session_id=merged.session_id,
        )
    if human_edit_observed:
        return _human_with_lineage(
            region,
            None,
            provenance="observed",
            basis="observed_human_modification_of_attributed_region",
        )
    # No recorded edit event accounts for the change: never credit the commit
    # author. The lineage link is kept, the classification stays unknown.
    return _unknown_disposition(
        "unaccounted_modification", source=_previous_region_id(region)
    )


# --- Mapping between revisions ---------------------------------------------


def _find_contiguous(haystack: Sequence[str], needle: Sequence[str]) -> list[int]:
    if not needle or len(needle) > len(haystack):
        return []
    length = len(needle)
    needle_tuple = tuple(needle)
    return [
        index
        for index in range(0, len(haystack) - length + 1)
        if tuple(haystack[index : index + length]) == needle_tuple
    ]


def _ambiguous_hashes(
    regions: Sequence[AttributionRegion],
    previous_counts: dict[str, int],
    mapped_counts: dict[str, int],
) -> set[str]:
    """Line digests whose surviving occurrences cannot be matched reliably.

    A digest is ambiguous when its duplicate occurrences carry different
    attributions *and* the diff did not align every occurrence (a copy was
    added, removed or replaced), so the surviving line could belong to either
    history. When all occurrences align in order, the positional match is
    reliable and the attribution is preserved.
    """
    seen: dict[str, set[tuple]] = {}
    for region in regions:
        key = (
            region.contribution_type,
            region.contributor_type,
            region.provenance,
            region.agent_identity,
            region.model_identifier,
        )
        for line in region.line_hashes:
            seen.setdefault(line, set()).add(key)
    return {
        line
        for line, keys in seen.items()
        if len(keys) > 1 and previous_counts.get(line, 0) != mapped_counts.get(line, 0)
    }


def _region_index(regions: Sequence[AttributionRegion]) -> dict[int, AttributionRegion]:
    index: dict[int, AttributionRegion] = {}
    for region in regions:
        for line in range(region.start_line - 1, region.end_line):
            index[line] = region
    return index


def _previous_region_id(region: AttributionRegion) -> str | None:
    return getattr(region, "id", None) or region.source_attribution_id


def _preserved_disposition(region: AttributionRegion) -> _LineDisposition:
    return _LineDisposition(
        contribution_type=region.contribution_type,
        contributor_type=region.contributor_type,
        provenance=region.provenance,
        basis=region.basis,
        confidence=region.confidence,
        agent_identity=region.agent_identity,
        model_identifier=region.model_identifier,
        session_id=region.session_id,
        evidence_event_ids=list(region.evidence_event_ids),
        source_attribution_id=_previous_region_id(region),
        lineage="preserved",
    )


def _reconcile(
    left: _LineDisposition, right: _LineDisposition
) -> _LineDisposition | None:
    """Merge two attributions for the same line from different parents."""
    if (
        left.contribution_type != right.contribution_type
        or left.contributor_type != right.contributor_type
        or left.agent_identity != right.agent_identity
    ):
        return None
    provenance = weakest_provenance(left.provenance, right.provenance)
    return _LineDisposition(
        contribution_type=left.contribution_type,
        contributor_type=left.contributor_type,
        provenance=provenance,
        basis="preserved_across_merge",
        confidence=CONFIDENCE_BY_PROVENANCE[provenance],
        agent_identity=left.agent_identity,
        model_identifier=left.model_identifier if left.agent_identity else None,
        session_id=left.session_id or right.session_id,
        evidence_event_ids=sorted(
            set(left.evidence_event_ids) | set(right.evidence_event_ids)
        ),
        source_attribution_id=left.source_attribution_id or right.source_attribution_id,
        lineage="preserved",
    )


def _covered_regions(
    prev_index: dict[int, AttributionRegion], start: int, end: int
) -> list[AttributionRegion]:
    seen: list[AttributionRegion] = []
    for line in range(start, end):
        region = prev_index.get(line)
        if region is not None and all(region is not item for item in seen):
            seen.append(region)
    return seen


def _dominant_region(regions: Sequence[AttributionRegion]) -> AttributionRegion | None:
    if not regions:
        return None
    return max(
        regions,
        key=lambda r: (
            r.contribution_type != "unknown",
            PROVENANCE_RANK.get(r.provenance, 0),
            -(r.end_line - r.start_line),
        ),
    )


@dataclass
class _MappingState:
    count: int
    dispositions: list[_LineDisposition | None]
    lineage: list[str]
    replaced_from: list[list[AttributionRegion] | None]
    events: list[HistoryEvent]
    conflicts: set[int]
    uncertain_regions: int

    @classmethod
    def empty(cls, count: int) -> "_MappingState":
        return cls(
            count=count,
            dispositions=[None] * count,
            lineage=["new"] * count,
            replaced_from=[None] * count,
            events=[],
            conflicts=set(),
            uncertain_regions=0,
        )

    def assign(
        self, index: int, disposition: _LineDisposition, *, lineage: str
    ) -> None:
        existing = self.dispositions[index]
        if existing is None:
            self.dispositions[index] = disposition
            self.lineage[index] = lineage
            return
        merged = _reconcile(existing, disposition)
        if merged is None:
            self.conflicts.add(index)
            self.dispositions[index] = _unknown_disposition(
                "conflicting_parent_attributions"
            )
            self.lineage[index] = "modified"
            return
        self.dispositions[index] = merged
        self.lineage[index] = "preserved"


def _map_major_rewrite(
    state: _MappingState,
    parent: PreviousRevision,
    new_hashes: Sequence[str],
) -> None:
    """Major rewrite: trust only exact whole-region anchors, else uncertain."""
    for region in parent.regions:
        positions = _find_contiguous(new_hashes, region.line_hashes)
        if len(positions) == 1:
            start = positions[0]
            for offset in range(len(region.line_hashes)):
                state.assign(
                    start + offset, _preserved_disposition(region), lineage="preserved"
                )
            continue
        state.uncertain_regions += 1
        state.events.append(
            HistoryEvent(
                event_type="uncertain",
                detail={
                    "reason": (
                        "ambiguous_duplicate_region"
                        if positions
                        else "major_rewrite_no_reliable_mapping"
                    ),
                    "previous_path": parent.relative_path,
                    "start_line": region.start_line,
                    "end_line": region.end_line,
                    "contribution_type": region.contribution_type,
                    "provenance": region.provenance,
                },
            )
        )


def _map_equal_block(
    state: _MappingState,
    parent: PreviousRevision,
    prev_index: dict[int, AttributionRegion],
    ambiguous: set[str],
    i1: int,
    j1: int,
    length: int,
) -> None:
    for offset in range(length):
        prev_line = i1 + offset
        new_line = j1 + offset
        region = prev_index.get(prev_line)
        if region is None:
            continue
        if parent.line_hashes[prev_line] in ambiguous:
            # Duplicate content with conflicting history: keep the line unknown
            # instead of inheriting a guessed origin.
            state.dispositions[new_line] = _unknown_disposition(
                "ambiguous_duplicate_line",
                source=_previous_region_id(region),
                lineage="modified",
            )
            state.lineage[new_line] = "modified"
            state.conflicts.discard(new_line)
            continue
        state.assign(new_line, _preserved_disposition(region), lineage="preserved")


def _record_replace_events(
    state: _MappingState,
    parent: PreviousRevision,
    covered: Sequence[AttributionRegion],
    *,
    new_start_line: int,
    new_end_line: int,
) -> None:
    for region in covered:
        state.events.append(
            HistoryEvent(
                event_type="modified",
                detail={
                    "previous_path": parent.relative_path,
                    "from_start_line": region.start_line,
                    "from_end_line": region.end_line,
                    "to_start_line": new_start_line,
                    "to_end_line": new_end_line,
                    "previous_contribution_type": region.contribution_type,
                    "previous_provenance": region.provenance,
                },
            )
        )


def _record_delete_events(
    state: _MappingState,
    parent: PreviousRevision,
    covered: Sequence[AttributionRegion],
    *,
    deleted_start_line: int,
    deleted_end_line: int,
) -> None:
    for region in covered:
        state.events.append(
            HistoryEvent(
                event_type="deleted",
                detail={
                    "previous_path": parent.relative_path,
                    "start_line": deleted_start_line,
                    "end_line": deleted_end_line,
                    "region_start_line": region.start_line,
                    "region_end_line": region.end_line,
                    "contribution_type": region.contribution_type,
                    "provenance": region.provenance,
                },
            )
        )


def _map_parent(
    state: _MappingState, parent: PreviousRevision, new_hashes: Sequence[str]
) -> None:
    prev_index = _region_index(parent.regions)
    matcher = SequenceMatcher(None, parent.line_hashes, new_hashes, autojunk=False)
    if matcher.ratio() < MAJOR_REWRITE_SIMILARITY:
        _map_major_rewrite(state, parent, new_hashes)
        return
    opcodes = matcher.get_opcodes()
    previous_counts: dict[str, int] = {}
    for line in parent.line_hashes:
        previous_counts[line] = previous_counts.get(line, 0) + 1
    mapped_counts: dict[str, int] = {}
    for tag, i1, i2, _j1, _j2 in opcodes:
        if tag != "equal":
            continue
        for index in range(i1, i2):
            line = parent.line_hashes[index]
            mapped_counts[line] = mapped_counts.get(line, 0) + 1
    ambiguous = _ambiguous_hashes(parent.regions, previous_counts, mapped_counts)
    for tag, i1, i2, j1, j2 in opcodes:
        if tag == "equal":
            _map_equal_block(state, parent, prev_index, ambiguous, i1, j1, j2 - j1)
        elif tag == "replace":
            covered = _covered_regions(prev_index, i1, i2)
            for new_line in range(j1, j2):
                state.replaced_from[new_line] = covered
            _record_replace_events(
                state,
                parent,
                covered,
                new_start_line=j1 + 1,
                new_end_line=j2,
            )
        elif tag == "delete":
            _record_delete_events(
                state,
                parent,
                _covered_regions(prev_index, i1, i2),
                deleted_start_line=i1 + 1,
                deleted_end_line=i2,
            )


def _classify_unmapped(
    state: _MappingState,
    claims: Sequence[EvidenceClaim],
    *,
    human_edit_observed: bool,
) -> None:
    for index in range(state.count):
        if state.dispositions[index] is not None or index in state.conflicts:
            continue
        origin = state.replaced_from[index]
        region = _dominant_region(origin or [])
        if region is not None:
            disposition = _derived_from_region(
                region, index, claims, human_edit_observed=human_edit_observed
            )
            disposition.source_attribution_id = _previous_region_id(region)
            state.dispositions[index] = disposition
            state.lineage[index] = disposition.lineage
            continue
        state.dispositions[index] = _classify_new_line(
            index, claims, human_edit_observed=human_edit_observed
        )
        state.lineage[index] = "new"


def _group_regions(
    state: _MappingState, new_hashes: Sequence[str]
) -> list[AttributionRegion]:
    regions: list[AttributionRegion] = []
    current: AttributionRegion | None = None
    current_key: tuple[Any, ...] | None = None
    for index in range(state.count):
        disposition = state.dispositions[index] or _unknown_disposition(
            "no_recorded_evidence_for_lines", lineage="new"
        )
        key = (
            disposition.contribution_type,
            disposition.contributor_type,
            disposition.provenance,
            disposition.basis,
            disposition.agent_identity,
            disposition.model_identifier,
            disposition.source_attribution_id,
            disposition.confidence,
        )
        if current is not None and key == current_key:
            current.end_line = index + 1
            current.line_hashes.append(new_hashes[index])
            for event_id in disposition.evidence_event_ids:
                if event_id not in current.evidence_event_ids:
                    current.evidence_event_ids.append(event_id)
            continue
        current = AttributionRegion(
            start_line=index + 1,
            end_line=index + 1,
            line_hashes=[new_hashes[index]],
            contribution_type=disposition.contribution_type,
            contributor_type=disposition.contributor_type,
            provenance=disposition.provenance,
            confidence=disposition.confidence,
            basis=disposition.basis,
            agent_identity=disposition.agent_identity,
            model_identifier=disposition.model_identifier,
            session_id=disposition.session_id,
            evidence_event_ids=list(disposition.evidence_event_ids),
            source_attribution_id=disposition.source_attribution_id,
        )
        current_key = key
        regions.append(current)
    return regions


def _history_events(
    state: _MappingState, regions: Sequence[AttributionRegion], renamed_from: str | None
) -> list[HistoryEvent]:
    events = list(state.events)
    for index, region in enumerate(regions):
        kind = state.lineage[region.start_line - 1]
        detail: dict[str, Any] = {
            "start_line": region.start_line,
            "end_line": region.end_line,
            "contribution_type": region.contribution_type,
            "provenance": region.provenance,
        }
        if renamed_from:
            detail["renamed_from"] = renamed_from
        if kind == "preserved":
            events.append(HistoryEvent("preserved", detail, region_index=index))
        elif kind == "modified":
            events.append(HistoryEvent("modified", detail, region_index=index))
        elif renamed_from:
            events.append(HistoryEvent("renamed", detail, region_index=index))
        else:
            events.append(HistoryEvent("created", detail, region_index=index))
    for conflict_line in sorted(state.conflicts):
        events.append(
            HistoryEvent(
                event_type="conflict",
                detail={
                    "line": conflict_line + 1,
                    "reason": "parent_revisions_disagree",
                },
            )
        )
    return events


def compute_revision_attribution(
    *,
    new_line_hashes: Sequence[str],
    claims: Sequence[EvidenceClaim],
    human_edit_observed: bool = False,
    previous: Sequence[PreviousRevision] = (),
    renamed_from: str | None = None,
) -> AttributionResult:
    """Compute attribution for a revision from previous revisions and evidence."""
    new_hashes = list(new_line_hashes)
    state = _MappingState.empty(len(new_hashes))
    for parent in previous:
        if parent is not None:
            _map_parent(state, parent, new_hashes)
    _classify_unmapped(state, claims, human_edit_observed=human_edit_observed)
    regions = _group_regions(state, new_hashes)
    events = _history_events(state, regions, renamed_from)
    classification, file_provenance, coverage = summarize_regions(regions)
    return AttributionResult(
        regions=regions,
        events=events,
        file_classification=classification,
        file_provenance=file_provenance,
        coverage=coverage,
        renamed_from=renamed_from,
        uncertain_regions=state.uncertain_regions,
    )


def summarize_regions(
    regions: Sequence[AttributionRegion],
) -> tuple[str, str, dict[str, int]]:
    """File-level classification, evidence status and line coverage."""
    counts: dict[str, int] = {
        "ai_generated": 0,
        "human_written": 0,
        "human_modified": 0,
        "collaborative": 0,
        "unknown": 0,
    }
    total = 0
    for region in regions:
        lines = region.end_line - region.start_line + 1
        total += lines
        counts[region.contribution_type] = (
            counts.get(region.contribution_type, 0) + lines
        )
    human_lines = counts["human_written"] + counts["human_modified"]
    ai_lines = counts["ai_generated"]
    if counts["collaborative"] or (human_lines and ai_lines):
        classification = "collaborative"
    elif ai_lines:
        classification = "ai_generated"
    elif human_lines:
        classification = "human_written"
    else:
        classification = "unknown"
    attributed = [r for r in regions if r.contribution_type != "unknown"]
    file_provenance = (
        weakest_provenance(*(r.provenance for r in attributed))
        if attributed
        else "unknown"
    )
    coverage = {
        "total_lines": total,
        "attributed_lines": total - counts["unknown"],
        "unknown_lines": counts["unknown"],
    }
    return classification, file_provenance, coverage
