"""Deterministic, evidence-backed human–AI code attribution.

The service never stores or inspects source content: callers supply a file
digest and one SHA-256 digest per normalized line. Attribution is built from
recorded evidence (session file events, developer-confirmed agent activity,
server-verified generation records) and is then mapped from one revision to
the next with a deterministic line-level diff (``difflib.SequenceMatcher`` over
line digests).

Rules enforced here:

* provenance is derived server-side from the evidence that supports a claim;
  a client-supplied provenance is never trusted, so ``user_confirmed`` or
  ``inferred`` evidence can never become ``verified``;
* combining evidence takes the *weakest* provenance (never promotes);
* lines that no recorded edit event accounts for stay ``unknown`` — a commit
  shows who committed code, not who or what wrote it;
* when a deterministic mapping is no longer reliable (major rewrite, conflicting
  parents, ambiguous duplicates) the affected attribution becomes ``uncertain``
  (unknown) instead of being guessed.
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

_HUMAN_EDIT_EVENT_TYPES = frozenset({"file_created", "file_modified"})


class AttributionError(ValueError):
    """Raised when attribution input is structurally invalid."""


@dataclass(frozen=True)
class EvidenceClaim:
    """A single piece of evidence that supports attributing certain lines."""

    kind: str  # "agent" | "human"
    contribution_type: str
    contributor_type: str
    provenance: str
    basis: str
    confidence: float
    agent_identity: str | None = None
    model_identifier: str | None = None
    session_id: str | None = None
    evidence_event_id: str | None = None
    # None means the claim is scoped to the whole file revision; a set of line
    # digests means the claim is exact for those lines.
    line_hashes: frozenset[str] | None = None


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


def claims_from_evidence(
    events: Iterable[dict[str, Any]],
    *,
    relative_path: str,
    previous_relative_path: str | None,
    file_digest: str,
) -> list[EvidenceClaim]:
    """Derive attribution claims from stored session evidence events.

    ``events`` are plain dicts with the fields of an ``EvidenceEvent`` row.
    Only evidence that can actually name what was written produces a claim:

    * ``agent_activity`` events with a user-confirmed or direct classification
      produce an agent claim — exact when the event carries line hashes,
      otherwise whole-file scoped;
    * ``file_created`` / ``file_modified`` editor events whose content digest
      equals this revision's digest produce an observed human claim for the
      lines introduced by this revision;
    * ``commit_created`` events never produce a claim: a commit records who
      committed code, not who or what wrote it.
    """
    paths = {relative_path}
    if previous_relative_path:
        paths.add(previous_relative_path)
    claims: list[EvidenceClaim] = []
    for event in events:
        event_type = event.get("event_type")
        details = event.get("details") or {}
        event_paths = {
            str(p).replace("\\", "/")
            for p in (details.get("affected_paths") or [])
            if isinstance(p, str)
        }
        if event.get("relative_path"):
            event_paths.add(str(event["relative_path"]).replace("\\", "/"))
        if not (event_paths & paths):
            continue
        if event_type == "agent_activity":
            classification = details.get("classification")
            if classification not in AGENT_CLAIM_CLASSIFICATIONS:
                continue
            provenance = (
                "observed"
                if classification == "DIRECT_AGENT_EVENT"
                else "user_confirmed"
            )
            line_hashes: frozenset[str] | None = None
            per_path = details.get("line_hashes_by_path") or {}
            raw_hashes: Sequence[str] | None = None
            if isinstance(per_path, dict):
                for key in paths:
                    if isinstance(per_path.get(key), list):
                        raw_hashes = per_path[key]
                        break
            if raw_hashes is None and isinstance(details.get("line_hashes"), list):
                raw_hashes = details["line_hashes"]
            if raw_hashes is not None:
                line_hashes = frozenset(
                    normalize_line_hash(value)
                    for value in raw_hashes
                    if isinstance(value, str)
                )
            else:
                # No line detail: the claim covers the file only when the
                # evidence proves it refers to this exact content.
                content_hash = event.get("content_sha256") or details.get(
                    "affected_content_sha256"
                )
                if content_hash != file_digest:
                    continue
            claims.append(
                EvidenceClaim(
                    kind="agent",
                    contribution_type="ai_generated",
                    contributor_type="ai_agent",
                    provenance=provenance,
                    basis=(
                        "user_confirmed_agent_activity"
                        if provenance == "user_confirmed"
                        else "direct_agent_event"
                    ),
                    confidence=CONFIDENCE_BY_PROVENANCE[provenance],
                    agent_identity=details.get("agent_name"),
                    model_identifier=details.get("model_id") or None,
                    session_id=event.get("session_id"),
                    evidence_event_id=event.get("event_id"),
                    line_hashes=line_hashes,
                )
            )
        elif event_type in _HUMAN_EDIT_EVENT_TYPES:
            content_hash = event.get("content_sha256")
            if not content_hash or content_hash != file_digest:
                continue
            claims.append(
                EvidenceClaim(
                    kind="human",
                    contribution_type="human_written",
                    contributor_type="human",
                    provenance="observed",
                    basis="observed_editor_file_activity",
                    confidence=CONFIDENCE_BY_PROVENANCE["observed"],
                    session_id=event.get("session_id"),
                    evidence_event_id=event.get("event_id"),
                    line_hashes=None,
                )
            )
    return claims


def claims_from_generation_record(
    record: dict[str, Any] | None, *, file_digest: str
) -> list[EvidenceClaim]:
    """A server-recorded generation whose content hash equals this file."""
    if not record:
        return []
    if record.get("content_hash") != file_digest:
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
            agent_identity="openrouter",
            model_identifier=model,
            session_id=None,
            evidence_event_id=None,
            line_hashes=None,
        )
    ]


def _merge_claims(
    claims: Sequence[EvidenceClaim],
) -> tuple[str, str, str, str, float, str | None, str | None, list[str]]:
    """Combine claims that cover the same line.

    Returns ``(contribution_type, contributor_type, provenance, basis,
    confidence, agent_identity, model_identifier, evidence_event_ids)``.
    Disagreeing claims resolve to ``unknown`` with basis ``conflicting_evidence``.
    """
    identities = {c.agent_identity for c in claims if c.kind == "agent"}
    contribution = {c.contribution_type for c in claims}
    contributor = {c.contributor_type for c in claims}
    if len(contribution) > 1 or len(contributor) > 1 or len(identities) > 1:
        return (
            "unknown",
            "unknown",
            "unknown",
            "conflicting_evidence",
            0.0,
            None,
            None,
            sorted({c.evidence_event_id for c in claims if c.evidence_event_id}),
        )
    provenance = weakest_provenance(*(c.provenance for c in claims))
    # Keep only fields the evidence actually establishes.
    chosen = min(claims, key=lambda c: PROVENANCE_RANK.get(c.provenance, 0))
    identity = chosen.agent_identity if chosen.kind == "agent" else None
    model = chosen.model_identifier if chosen.kind == "agent" else None
    if identity is None:
        model = None
    return (
        chosen.contribution_type,
        chosen.contributor_type,
        provenance,
        chosen.basis,
        CONFIDENCE_BY_PROVENANCE[provenance],
        identity,
        model,
        sorted({c.evidence_event_id for c in claims if c.evidence_event_id}),
    )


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
    basis: str, *, source: str | None = None, lineage: str = "new"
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


def _classify_new_line(
    line_hash: str, claims: Sequence[EvidenceClaim]
) -> _LineDisposition:
    exact_agent = [
        c
        for c in claims
        if c.kind == "agent"
        and c.line_hashes is not None
        and line_hash in c.line_hashes
    ]
    if exact_agent:
        return _disposition_from_claims(exact_agent)
    whole_agent = [c for c in claims if c.kind == "agent" and c.line_hashes is None]
    whole_human = [c for c in claims if c.kind == "human"]
    if whole_agent and whole_human:
        # The developer explicitly confirmed the agent wrote these lines; a
        # generic editor save event only says the developer touched the file.
        return _disposition_from_claims(whole_agent)
    if whole_agent:
        return _disposition_from_claims(whole_agent)
    if whole_human:
        return _disposition_from_claims(whole_human)
    return _unknown_disposition("no_recorded_evidence_for_lines")


def _disposition_from_claims(claims: Sequence[EvidenceClaim]) -> _LineDisposition:
    (
        contribution,
        contributor,
        provenance,
        basis,
        confidence,
        identity,
        model,
        evidence_ids,
    ) = _merge_claims(claims)
    return _LineDisposition(
        contribution_type=contribution,
        contributor_type=contributor,
        provenance=provenance,
        basis=basis,
        confidence=confidence,
        agent_identity=identity,
        model_identifier=model,
        session_id=next((c.session_id for c in claims if c.session_id), None),
        evidence_event_ids=evidence_ids,
    )


def _derived_from_region(
    region: AttributionRegion,
    claims: Sequence[EvidenceClaim],
    line_hash: str,
) -> _LineDisposition:
    """Classify a line that replaces a previously attributed region."""
    exact_agent = [
        c
        for c in claims
        if c.kind == "agent"
        and c.line_hashes is not None
        and line_hash in c.line_hashes
    ]
    if exact_agent:
        return _lineage_from_claims(region, exact_agent)
    whole_agent = [c for c in claims if c.kind == "agent" and c.line_hashes is None]
    whole_human = [c for c in claims if c.kind == "human"]
    if whole_agent:
        # A developer-confirmed agent claim covers these lines; a generic
        # editor save event says only that the developer touched the file.
        return _lineage_from_claims(region, whole_agent)
    if whole_human:
        if region.contribution_type == "unknown":
            disp = _disposition_from_claims(whole_human)
            disp.lineage = "modified"
            return disp
        return _human_modification(region, whole_human)
    # No recorded edit event accounts for the change: never credit the commit
    # author. The lineage link is kept, the classification stays unknown.
    return _unknown_disposition(
        "unaccounted_modification",
        source=_previous_region_id(region),
        lineage="modified",
    )


def _lineage_from_claims(
    region: AttributionRegion, claims: Sequence[EvidenceClaim]
) -> _LineDisposition:
    disp = _disposition_from_claims(claims)
    # Agent writing into human-authored/modified code is a collaborative result;
    # agent rewriting its own code stays AI-generated.
    if region.contribution_type in {"human_written", "human_modified", "collaborative"}:
        disp.contribution_type = "collaborative"
        disp.contributor_type = "mixed"
        disp.basis = "agent_edit_of_human_authored_region"
    else:
        disp.contribution_type = "ai_generated"
    disp.provenance = weakest_provenance(disp.provenance, region.provenance)
    disp.confidence = CONFIDENCE_BY_PROVENANCE[disp.provenance]
    disp.source_attribution_id = _previous_region_id(region)
    disp.lineage = "modified"
    return disp


def _human_modification(
    region: AttributionRegion, claims: Sequence[EvidenceClaim]
) -> _LineDisposition:
    human_claim = min(claims, key=lambda c: PROVENANCE_RANK.get(c.provenance, 0))
    provenance = weakest_provenance(human_claim.provenance, region.provenance)
    if region.contribution_type == "unknown":
        contribution = "human_written"
        contributor = "human"
        basis = "human_edit_without_prior_attribution"
    else:
        contribution = "human_modified"
        contributor = "human"
        basis = "human_modification_of_attributed_region"
    return _LineDisposition(
        contribution_type=contribution,
        contributor_type=contributor,
        provenance=provenance,
        basis=basis,
        confidence=CONFIDENCE_BY_PROVENANCE[provenance],
        session_id=human_claim.session_id,
        evidence_event_ids=[e for e in [human_claim.evidence_event_id] if e],
        source_attribution_id=_previous_region_id(region),
        lineage="modified",
    )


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


def _ambiguous_hashes(regions: Sequence[AttributionRegion]) -> set[str]:
    """Line digests whose duplicate occurrences carry different attributions.

    When the same line content appears twice in a file but one copy is AI code
    and the other is human code, a diff cannot tell which copy survived an edit.
    Such lines are never mapped onto either history.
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
    return {line for line, keys in seen.items() if len(keys) > 1}


def _region_index(regions: Sequence[AttributionRegion]) -> dict[int, AttributionRegion]:
    index: dict[int, AttributionRegion] = {}
    for region in regions:
        for line in range(region.start_line - 1, region.end_line):
            index[line] = region
    return index


def _previous_region_id(region: AttributionRegion) -> str | None:
    return getattr(region, "id", None) or region.source_attribution_id


def compute_revision_attribution(
    *,
    new_line_hashes: Sequence[str],
    claims: Sequence[EvidenceClaim],
    previous: Sequence[PreviousRevision] = (),
    renamed_from: str | None = None,
) -> AttributionResult:
    """Compute attribution for a revision from previous revisions and evidence."""
    new_hashes = list(new_line_hashes)
    count = len(new_hashes)
    dispositions: list[_LineDisposition | None] = [None] * count
    lineage: list[str] = ["new"] * count
    replaced_from: list[AttributionRegion | None] = [None] * count
    events: list[HistoryEvent] = []
    uncertain_regions = 0

    # 1. Map previous attribution onto the new line sequence.
    previous_parents = [p for p in previous if p is not None]
    conflicts: set[int] = set()
    for parent in previous_parents:
        prev_index = _region_index(parent.regions)
        ambiguous = _ambiguous_hashes(parent.regions)
        matcher = SequenceMatcher(None, parent.line_hashes, new_hashes, autojunk=False)
        similarity = matcher.ratio()
        if similarity < MAJOR_REWRITE_SIMILARITY:
            # Major rewrite: trust only exact whole-region anchors.
            for region in parent.regions:
                positions = _find_contiguous(new_hashes, region.line_hashes)
                if len(positions) == 1:
                    start = positions[0]
                    for offset in range(len(region.line_hashes)):
                        target = start + offset
                        disp = _preserved_disposition(region)
                        existing = dispositions[target]
                        if existing is not None:
                            merged = _reconcile(existing, disp)
                            if merged is None:
                                conflicts.add(target)
                                dispositions[target] = _unknown_disposition(
                                    "conflicting_parent_attributions"
                                )
                                lineage[target] = "modified"
                                continue
                            dispositions[target] = merged
                        else:
                            dispositions[target] = disp
                            lineage[target] = "preserved"
                else:
                    uncertain_regions += 1
                    events.append(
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
            continue

        for tag, i1, i2, j1, j2 in matcher.get_opcodes():
            if tag == "equal":
                for offset in range(j2 - j1):
                    prev_line = i1 + offset
                    new_line = j1 + offset
                    region = prev_index.get(prev_line)
                    if region is None:
                        continue
                    if parent.line_hashes[prev_line] in ambiguous:
                        # Duplicate content with conflicting history: keep the
                        # line unknown instead of inheriting a guessed origin.
                        dispositions[new_line] = _unknown_disposition(
                            "ambiguous_duplicate_line",
                            source=_previous_region_id(region),
                            lineage="modified",
                        )
                        lineage[new_line] = "modified"
                        conflicts.discard(new_line)
                        continue
                    disp = _preserved_disposition(region)
                    existing = dispositions[new_line]
                    if existing is not None:
                        merged = _reconcile(existing, disp)
                        if merged is None:
                            conflicts.add(new_line)
                            dispositions[new_line] = _unknown_disposition(
                                "conflicting_parent_attributions"
                            )
                            lineage[new_line] = "modified"
                            continue
                        dispositions[new_line] = merged
                    else:
                        dispositions[new_line] = disp
                        lineage[new_line] = "preserved"
            elif tag == "replace":
                covered = _covered_regions(parent, prev_index, i1, i2)
                for new_line in range(j1, j2):
                    replaced_from[new_line] = covered
                for region in covered:
                    events.append(
                        HistoryEvent(
                            event_type="modified",
                            detail={
                                "previous_path": parent.relative_path,
                                "from_start_line": region.start_line,
                                "from_end_line": region.end_line,
                                "to_start_line": j1 + 1,
                                "to_end_line": j2,
                                "previous_contribution_type": region.contribution_type,
                                "previous_provenance": region.provenance,
                            },
                        )
                    )
            elif tag == "insert":
                for new_line in range(j1, j2):
                    replaced_from[new_line] = None
            elif tag == "delete":
                covered = _covered_regions(parent, prev_index, i1, i2)
                for region in covered:
                    events.append(
                        HistoryEvent(
                            event_type="deleted",
                            detail={
                                "previous_path": parent.relative_path,
                                "start_line": i1 + 1,
                                "end_line": i2,
                                "region_start_line": region.start_line,
                                "region_end_line": region.end_line,
                                "contribution_type": region.contribution_type,
                                "provenance": region.provenance,
                            },
                        )
                    )

    # 2. Classify the lines that were not preserved from a previous revision.
    for index in range(count):
        if dispositions[index] is not None:
            continue
        if index in conflicts:
            continue
        line_hash = new_hashes[index]
        origin = replaced_from[index]
        if isinstance(origin, list):
            origin_region = _dominant_region(origin)
            if origin_region is not None:
                disp = _derived_from_region(origin_region, claims, line_hash)
                disp.source_attribution_id = _previous_region_id(origin_region)
                dispositions[index] = disp
                lineage[index] = disp.lineage
                continue
        disp = _classify_new_line(line_hash, claims)
        dispositions[index] = disp
        lineage[index] = "modified" if isinstance(origin, list) and origin else "new"

    # 3. Group consecutive lines with the same attribution into regions.
    regions: list[AttributionRegion] = []
    current: AttributionRegion | None = None
    current_key: tuple[Any, ...] | None = None
    for index in range(count):
        disp = dispositions[index] or _unknown_disposition(
            "no_recorded_evidence_for_lines"
        )
        key = (
            disp.contribution_type,
            disp.contributor_type,
            disp.provenance,
            disp.basis,
            disp.agent_identity,
            disp.model_identifier,
            disp.source_attribution_id,
            disp.confidence,
        )
        if current is not None and key == current_key:
            current.end_line = index + 1
            current.line_hashes.append(new_hashes[index])
            for event_id in disp.evidence_event_ids:
                if event_id not in current.evidence_event_ids:
                    current.evidence_event_ids.append(event_id)
            continue
        current = AttributionRegion(
            start_line=index + 1,
            end_line=index + 1,
            line_hashes=[new_hashes[index]],
            contribution_type=disp.contribution_type,
            contributor_type=disp.contributor_type,
            provenance=disp.provenance,
            confidence=disp.confidence,
            basis=disp.basis,
            agent_identity=disp.agent_identity,
            model_identifier=disp.model_identifier,
            session_id=disp.session_id,
            evidence_event_ids=list(disp.evidence_event_ids),
            source_attribution_id=disp.source_attribution_id,
        )
        current_key = key
        regions.append(current)

    # 4. Region-level history for the new revision.
    for index, region in enumerate(regions):
        kind = lineage[region.start_line - 1]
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

    for conflict_line in sorted(conflicts):
        events.append(
            HistoryEvent(
                event_type="conflict",
                detail={
                    "line": conflict_line + 1,
                    "reason": "parent_revisions_disagree",
                },
            )
        )

    classification, file_provenance, coverage = summarize_regions(regions)
    return AttributionResult(
        regions=regions,
        events=events,
        file_classification=classification,
        file_provenance=file_provenance,
        coverage=coverage,
        renamed_from=renamed_from,
        uncertain_regions=uncertain_regions,
    )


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
    parent: PreviousRevision,
    prev_index: dict[int, AttributionRegion],
    start: int,
    end: int,
) -> list[AttributionRegion]:
    seen: list[AttributionRegion] = []
    for line in range(start, end):
        region = prev_index.get(line)
        if region is not None and all(region is not r for r in seen):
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


def summarize_regions(
    regions: Sequence[AttributionRegion],
) -> tuple[str, str, dict[str, int]]:
    """File-level classification, evidence status and line coverage."""
    counts = {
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
