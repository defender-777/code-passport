"""Deterministic bug-to-origin investigation over recorded evidence.

The engine resolves an investigation input (commit SHA, file path, bug
description or regression range) into the evidence already recorded by the
Code Passport development-session pipeline and correlates it. Every finding
carries a certainty and an evidence basis:

* file activity is confirmed from recorded events, but is never treated as
  proof of code introduction or bug origin;
* a commit-to-session link is confirmed only through direct recorded evidence
  (commit_created event, session boundary commit, event commit reference);
* a session linked through file activity alone is a probable origin candidate;
* code introduction is never claimed because recorded evidence has no diffs;
* agent activity classifications, model provenance and unknown-model handling
  stay separate categories;
* test execution evidence never claims bug coverage;
* reviewer decisions, development passports, owner attestation and
  verification are read through their existing records;
* missing evidence is reported explicitly as an evidence gap.

The engine never fabricates a root cause, a model identifier, agent activity
or timestamp-based correlations.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.models import (
    ApprovalAuditLog,
    Attestation,
    CodeArtifact,
    DevelopmentPassport,
    DevelopmentSession,
    EvidenceEvent,
    EvidenceEventType,
    User,
)
from app.schemas import (
    AIContribution,
    AIContributionEntry,
    AffectedFile,
    ArtifactReviewRecord,
    AttestationRecord,
    CodeChangeRegion,
    CommitChangedPath,
    CommitStats,
    CorrelationBasisItem,
    DevelopmentOrigin,
    DevelopmentPassportRef,
    DevelopmentSessionRead,
    EvidenceGap,
    EvidenceRef,
    Finding,
    GraphEdge,
    GraphNode,
    InvestigationConclusion,
    InvestigationCreate,
    InvestigationGraph,
    InvestigationInputEcho,
    InvestigationOverview,
    InvestigationResult,
    ModelEvidence,
    RelevantCommit,
    ReviewAndVerification,
    ReviewDecisionRecord,
    SessionEvidenceRef,
    SessionOrigin,
    TestEvidence,
    TestExecution,
)

from app.services.evidence_chain import ensure_utc
from app.services.evidence_correlation import analyze_session

_PATH_EXTENSIONS = {
    "py",
    "pyi",
    "ts",
    "tsx",
    "js",
    "jsx",
    "mjs",
    "cjs",
    "java",
    "kt",
    "go",
    "rs",
    "c",
    "h",
    "cc",
    "cpp",
    "hpp",
    "cs",
    "rb",
    "php",
    "swift",
    "scala",
    "sql",
    "sh",
    "yml",
    "yaml",
    "json",
    "toml",
    "md",
}
_PATH_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./-")
_WORD_RE = re.compile(r"\w+")
_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_STOPWORDS = {
    "the",
    "and",
    "for",
    "with",
    "that",
    "this",
    "from",
    "into",
    "when",
    "then",
    "have",
    "has",
    "was",
    "were",
    "are",
    "not",
    "but",
    "you",
    "your",
    "our",
    "bug",
    "error",
    "fix",
    "issue",
    "problem",
    "after",
    "before",
    "while",
    "does",
    "did",
    "can",
    "cannot",
    "should",
    "would",
    "could",
    "there",
    "here",
    "line",
    "file",
    "code",
    "test",
    "tests",
    "fail",
    "fails",
    "failed",
    "failing",
    "exception",
    "traceback",
    "stack",
    "trace",
    "runtime",
    "http",
    "https",
    "www",
    "com",
    "org",
}
_MAX_KEYWORDS = 20
_MAX_ANCESTOR_DEPTH = 20
_MAX_RELEVANT_COMMITS = 40
_MAX_KEYWORD_EVENTS = 60
_MAX_KEYWORD_PATHS = 30
_MAX_EVENT_REFS = 50

_INVESTIGATION_NOTES = (
    "Result is built only from evidence recorded for this account; no external "
    "repository access, code inspection or inference over timestamps is used."
)
_COMMIT_LINK_BASES = {
    "commit_created_event",
    "session_boundary_commit",
    "event_commit_reference",
}


# ---------------------------------------------------------------------------
# Evidence universe
# ---------------------------------------------------------------------------


@dataclass
class _Universe:
    sessions: list[DevelopmentSession]
    sessions_by_id: dict[str, DevelopmentSession]
    events: list[EvidenceEvent]
    events_by_id: dict[str, EvidenceEvent]
    events_by_session: dict[str, list[EvidenceEvent]]
    commit_events: dict[str, list[EvidenceEvent]]
    events_by_commit: dict[str, list[EvidenceEvent]]
    changed_paths_by_commit: dict[str, list[CommitChangedPath]]
    parent_map: dict[str, list[str]]
    known_shas: set[str]
    rename_map: dict[str, str]
    recorded_commit_shas: set[str]
    event_referenced_shas: set[str]
    parent_only_shas: set[str]
    boundary_only_shas: set[str]


@dataclass
class _CommitMeta:
    stats: CommitStats | None = None
    is_merge: bool = False
    changed_paths_truncated: bool = False
    git_branch: str | None = None
    occurred_at: datetime | None = None
    repository_identifiers: list[str] = field(default_factory=list)


def _event_sort_key(event: EvidenceEvent) -> tuple:
    return (
        ensure_utc(event.occurred_at),
        event.sequence if event.sequence is not None else 10**9,
        event.event_id,
    )


def _commit_changed_paths(event: EvidenceEvent) -> list[CommitChangedPath]:
    details = event.details or {}
    paths: list[CommitChangedPath] = []
    for raw in details.get("changed_paths", []) or []:
        if not isinstance(raw, dict):
            continue
        try:
            paths.append(CommitChangedPath.model_validate(raw))
        except Exception:
            continue
    return paths


def _commit_stats(event: EvidenceEvent) -> CommitStats | None:
    details = event.details or {}
    stats = details.get("stats")
    if not isinstance(stats, dict):
        return None
    try:
        return CommitStats.model_validate(stats)
    except Exception:
        return None


def _parent_shas(event: EvidenceEvent) -> list[str]:
    parents: list[str] = []
    if event.parent_sha:
        parents.append(event.parent_sha)
    details = event.details or {}
    for raw in details.get("parent_shas", []) or []:
        if isinstance(raw, str) and raw not in parents:
            parents.append(raw)
    return parents


def _load_sessions(
    db: DbSession, user: User, repository_identifier: str | None
) -> list[DevelopmentSession]:
    statement = select(DevelopmentSession).where(DevelopmentSession.owner_id == user.id)
    if repository_identifier is not None:
        statement = statement.where(
            DevelopmentSession.repository_identifier == repository_identifier
        )
    return sorted(
        db.scalars(statement).all(),
        key=lambda item: (ensure_utc(item.started_at), str(item.id)),
    )


def _load_events(
    db: DbSession, user: User, sessions: list[DevelopmentSession]
) -> list[EvidenceEvent]:
    if not sessions:
        return []
    return sorted(
        db.scalars(
            select(EvidenceEvent).where(
                EvidenceEvent.session_id.in_([session.id for session in sessions]),
                EvidenceEvent.owner_id == user.id,
            )
        ).all(),
        key=_event_sort_key,
    )


def _index_commit_paths(universe: _Universe, sha: str, event: EvidenceEvent) -> None:
    existing_paths = universe.changed_paths_by_commit.setdefault(sha, [])
    seen = {
        (item.path, item.change_type, item.previous_path) for item in existing_paths
    }
    for item in _commit_changed_paths(event):
        key = (item.path, item.change_type, item.previous_path)
        if key in seen:
            continue
        existing_paths.append(item)
        seen.add(key)
        if item.change_type == "renamed" and item.previous_path:
            universe.rename_map.setdefault(item.previous_path, item.path)


def _index_commit_event(universe: _Universe, event: EvidenceEvent) -> None:
    sha = (event.commit_sha or "").lower()
    if not sha:
        return
    parents = [parent.lower() for parent in _parent_shas(event)]
    if parents:
        existing = universe.parent_map.setdefault(sha, [])
        for parent in parents:
            if parent not in existing:
                existing.append(parent)
    _index_commit_paths(universe, sha, event)


def _index_event(universe: _Universe, event: EvidenceEvent) -> None:
    universe.events_by_session.setdefault(str(event.session_id), []).append(event)
    universe.events_by_id[event.event_id] = event
    if event.commit_sha:
        sha = event.commit_sha.lower()
        universe.known_shas.add(sha)
        universe.events_by_commit.setdefault(sha, []).append(event)
        if event.event_type == EvidenceEventType.COMMIT_CREATED.value:
            universe.recorded_commit_shas.add(sha)
        else:
            universe.event_referenced_shas.add(sha)
    if event.parent_sha:
        universe.known_shas.add(event.parent_sha.lower())
    if event.event_type == EvidenceEventType.COMMIT_CREATED.value:
        if event.commit_sha:
            universe.commit_events.setdefault(event.commit_sha.lower(), []).append(
                event
            )
            _index_commit_event(universe, event)
    elif (
        event.event_type == EvidenceEventType.FILE_RENAMED.value
        and event.previous_relative_path
        and event.relative_path
    ):
        universe.rename_map.setdefault(
            event.previous_relative_path, event.relative_path
        )


def _finalize_universe(universe: _Universe) -> None:
    boundary_shas: set[str] = set()
    for session in universe.sessions:
        for sha in (session.start_commit_sha, session.end_commit_sha):
            if sha:
                boundary_shas.add(sha.lower())
    universe.known_shas.update(boundary_shas)
    for sha, parents in universe.parent_map.items():
        universe.known_shas.update(parents)
        for parent in parents:
            if (
                parent not in universe.recorded_commit_shas
                and parent not in universe.event_referenced_shas
            ):
                universe.parent_only_shas.add(parent)
        universe.parent_map[sha] = sorted(dict.fromkeys(parents))
    universe.boundary_only_shas = (
        boundary_shas
        - universe.recorded_commit_shas
        - universe.event_referenced_shas
        - universe.parent_only_shas
    )


def _build_universe(
    db: DbSession, user: User, repository_identifier: str | None
) -> _Universe:
    sessions = _load_sessions(db, user, repository_identifier)
    events = _load_events(db, user, sessions)
    universe = _Universe(
        sessions=sessions,
        sessions_by_id={str(session.id): session for session in sessions},
        events=events,
        events_by_id={},
        events_by_session={str(session.id): [] for session in sessions},
        commit_events={},
        events_by_commit={},
        changed_paths_by_commit={},
        parent_map={},
        known_shas=set(),
        rename_map={},
        recorded_commit_shas=set(),
        event_referenced_shas=set(),
        parent_only_shas=set(),
        boundary_only_shas=set(),
    )
    for event in events:
        _index_event(universe, event)
    _finalize_universe(universe)
    return universe


# ---------------------------------------------------------------------------
# SHA resolution and commit evidence classification
# ---------------------------------------------------------------------------


def _resolve_sha(raw: str | None, known_shas: set[str]) -> tuple[str | None, list[str]]:
    if not raw:
        return None, []
    normalized = raw.strip().lower()
    if normalized in known_shas:
        return normalized, []
    if len(normalized) >= 7:
        matches = sorted(sha for sha in known_shas if sha.startswith(normalized))
        if len(matches) == 1:
            return matches[0], []
        if len(matches) > 1:
            return None, matches
    return None, []


def _commit_evidence_status(universe: _Universe, sha: str) -> str:
    if sha in universe.recorded_commit_shas:
        return "independently_recorded"
    if sha in universe.event_referenced_shas:
        return "event_referenced"
    if sha in universe.parent_only_shas:
        return "parent_reference"
    if sha in universe.boundary_only_shas:
        return "session_boundary_reference"
    return "unknown"


def _parent_reference_info(
    universe: _Universe, sha: str
) -> tuple[list[str], list[str]]:
    child_shas = sorted(
        child for child, parents in universe.parent_map.items() if sha in parents
    )
    event_ids = sorted(
        {
            event.event_id
            for child in child_shas
            for event in universe.commit_events.get(child, [])
        }
    )
    return child_shas, event_ids


@dataclass
class _Reachability:
    nodes: set[str] = field(default_factory=set)
    truncated: bool = False
    incomplete_nodes: set[str] = field(default_factory=set)


@dataclass
class _RegressionRangeResult:
    commits: list[str] | None
    error: str | None = None
    incomplete_reasons: list[str] = field(default_factory=list)


def _reachable_nodes(universe: _Universe, start: str) -> _Reachability:
    """Complete reachability over every recorded parent link.

    Walks all parents of every visited commit (merge parents included). Nodes
    whose own parent history is not recorded (parent references without a
    commit_created record) or that hit the traversal depth limit are reported
    as incomplete rather than silently treated as complete ancestry.
    """
    result = _Reachability()
    queue: deque[tuple[str, int]] = deque([(start, 0)])
    while queue:
        sha, depth = queue.popleft()
        if sha in result.nodes:
            continue
        result.nodes.add(sha)
        if sha not in universe.recorded_commit_shas:
            result.incomplete_nodes.add(sha)
        parents = universe.parent_map.get(sha, [])
        if parents and depth >= _MAX_ANCESTOR_DEPTH:
            result.truncated = True
            result.incomplete_nodes.add(sha)
            continue
        for parent in parents:
            if parent not in result.nodes:
                queue.append((parent, depth + 1))
    return result


def _ancestors(universe: _Universe, sha: str) -> dict[str, int]:
    visited: dict[str, int] = {}
    queue: deque[tuple[str, int]] = deque([(sha, 0)])
    while queue:
        current, depth = queue.popleft()
        if depth >= _MAX_ANCESTOR_DEPTH:
            continue
        for parent in universe.parent_map.get(current, []):
            if parent not in visited:
                visited[parent] = depth + 1
                queue.append((parent, depth + 1))
    return visited


def _incomplete_reasons(
    head_reach: _Reachability,
    base: str,
    base_reach: _Reachability | None = None,
) -> list[str]:
    reasons: list[str] = []
    if head_reach.truncated or (base_reach and base_reach.truncated):
        reasons.append(
            f"Ancestry traversal reached the depth limit of "
            f"{_MAX_ANCESTOR_DEPTH} commits; the regression range may be incomplete."
        )
    incomplete = set(head_reach.incomplete_nodes)
    if base_reach is not None:
        incomplete |= base_reach.incomplete_nodes
    if incomplete:
        removed = sorted(incomplete)[:10]
        suffix = "..." if len(incomplete) > 10 else ""
        detail = ", ".join(removed)
        reason = (
            f"Recorded ancestry is incomplete: commit(s) {detail}{suffix} appear "
            "only as parent references without recorded parent history."
        )
        if base in incomplete and len(incomplete) == 1:
            reason = (
                f"Recorded ancestry is incomplete: base_commit {_short(base)} has "
                "no independent commit_created record, so its earlier history is "
                "not recorded."
            )
        reasons.append(reason)
    return reasons


def _regression_range(
    universe: _Universe, base: str, head: str
) -> _RegressionRangeResult:
    """Return all recorded commits reachable from head but not from base.

    Uses complete reachability over recorded parent links (including every
    parent of merge commits), never a single ancestry path. Missing ancestry
    is reported through ``incomplete_reasons`` instead of being treated as a
    complete range.
    """
    if base == head:
        return _RegressionRangeResult(commits=[])
    head_reach = _reachable_nodes(universe, head)
    if base not in head_reach.nodes:
        reasons = _incomplete_reasons(head_reach, base)
        return _RegressionRangeResult(
            commits=None,
            error=(
                "No recorded ancestry connection makes base_commit an ancestor of "
                "head_commit; the regression range could not be established from "
                "evidence."
            ),
            incomplete_reasons=reasons,
        )
    base_reach = _reachable_nodes(universe, base)
    commits = sorted(head_reach.nodes - base_reach.nodes)
    return _RegressionRangeResult(
        commits=commits,
        incomplete_reasons=_incomplete_reasons(head_reach, base, base_reach),
    )


# ---------------------------------------------------------------------------
# Path and keyword matching
# ---------------------------------------------------------------------------


def _path_aliases(universe: _Universe, path: str) -> set[str]:
    aliases = {path}
    reverse: dict[str, set[str]] = {}
    for previous_path, current_path in universe.rename_map.items():
        reverse.setdefault(current_path, set()).add(previous_path)
    frontier = deque([path])
    while frontier:
        current = frontier.popleft()
        forward = universe.rename_map.get(current)
        if forward and forward not in aliases:
            aliases.add(forward)
            frontier.append(forward)
        for previous_path in reverse.get(current, set()):
            if previous_path not in aliases:
                aliases.add(previous_path)
                frontier.append(previous_path)
    return aliases


def _split_path_tokens(text: str) -> list[tuple[str, bool]]:
    """Split text into path-character runs and everything else in one pass."""
    segments: list[tuple[str, bool]] = []
    buffer: list[str] = []
    for char in text:
        if char in _PATH_CHARS:
            buffer.append(char)
            continue
        if buffer:
            segments.append(("".join(buffer), True))
            buffer.clear()
        segments.append((char, False))
    if buffer:
        segments.append(("".join(buffer), True))
    return segments


def _is_path_token(token: str) -> bool:
    candidate = token.rstrip(".")
    name, dot, extension = candidate.rpartition(".")
    return bool(dot and name and extension.lower() in _PATH_EXTENSIONS)


def _extract_path_hints(text: str) -> list[str]:
    hints: list[str] = []
    for token, is_path_run in _split_path_tokens(text or ""):
        if not is_path_run or not _is_path_token(token):
            continue
        candidate = token.rstrip(".")
        while candidate.startswith("/"):
            candidate = candidate[1:]
        if candidate.startswith("./"):
            candidate = candidate[2:]
        if candidate and candidate not in hints:
            hints.append(candidate)
    return hints


def _strip_path_tokens(text: str) -> str:
    return "".join(
        token
        for token, is_path_run in _split_path_tokens(text)
        if not (is_path_run and _is_path_token(token))
    )


def _extract_keywords(texts: list[str], exclude: set[str]) -> list[str]:
    keywords: list[str] = []
    for text in texts:
        if not text:
            continue
        cleaned = _strip_path_tokens(text)
        for raw in _WORD_RE.findall(cleaned):
            for token in _CAMEL_RE.sub(" ", raw).split():
                lowered = token.lower()
                if (
                    len(lowered) < 3
                    or lowered in _STOPWORDS
                    or lowered.isdigit()
                    or lowered in exclude
                    or lowered in keywords
                ):
                    continue
                keywords.append(lowered)
    return keywords[:_MAX_KEYWORDS]


def _identifier_tokens(value: str) -> set[str]:
    tokens: set[str] = set()
    for raw in re.split(r"[^A-Za-z0-9]+", value):
        for token in _CAMEL_RE.sub(" ", raw).split():
            lowered = token.lower()
            if len(lowered) >= 3 and lowered not in _STOPWORDS:
                tokens.add(lowered)
    return tokens


def _path_tokens(path: str) -> set[str]:
    return _identifier_tokens(path)


def _suffix_path_match(candidate: str, known_paths: set[str]) -> str | None:
    if candidate in known_paths:
        return candidate
    matches = sorted(
        path
        for path in known_paths
        if path.endswith("/" + candidate) or candidate.endswith("/" + path)
    )
    if len(matches) == 1:
        return matches[0]
    return None


def _recorded_paths(universe: _Universe) -> set[str]:
    known: set[str] = set()
    for event in universe.events:
        if event.relative_path and event.relative_path != ".":
            known.add(event.relative_path)
        if event.previous_relative_path:
            known.add(event.previous_relative_path)
    for items in universe.changed_paths_by_commit.values():
        for item in items:
            known.add(item.path)
            if item.previous_path:
                known.add(item.previous_path)
    return known


_BASIS_PRIORITY = {
    "explicit_file_path": 0,
    "path_reported_in_input": 1,
    "explicit_file_path_filename_hint": 2,
    "path_filename_hint": 3,
    "keyword_token_match": 4,
}


def _explicit_path_matches(
    explicit: str | None, universe: _Universe, known_paths: set[str]
) -> dict[str, list[str]]:
    if not explicit:
        return {}
    matched: dict[str, list[str]] = {}
    for alias in sorted(_path_aliases(universe, explicit)):
        if alias in known_paths:
            matched.setdefault(alias, []).append("explicit_file_path")
    if matched:
        return matched
    basename = explicit.rsplit("/", 1)[-1]
    for path in sorted(known_paths):
        if path.rsplit("/", 1)[-1] == basename:
            matched.setdefault(path, []).append("explicit_file_path_filename_hint")
    return matched


def _hint_path_matches(hints: list[str], known_paths: set[str]) -> dict[str, list[str]]:
    matched: dict[str, list[str]] = {}
    for candidate in hints:
        resolved = _suffix_path_match(candidate, known_paths)
        if resolved:
            matched.setdefault(resolved, []).append("path_reported_in_input")
            continue
        basename = candidate.rsplit("/", 1)[-1]
        for path in sorted(known_paths):
            if path.rsplit("/", 1)[-1] == basename:
                matched.setdefault(path, []).append("path_filename_hint")
    return matched


def _keyword_path_matches(
    keywords: list[str], known_paths: set[str]
) -> dict[str, list[str]]:
    scored: list[tuple[int, str]] = []
    for path in sorted(known_paths):
        tokens = _path_tokens(path)
        overlap = sorted(set(keywords) & tokens) if tokens else []
        if overlap:
            scored.append((len(overlap), path))
    scored.sort(key=lambda item: (-item[0], item[1]))
    return {path: ["keyword_token_match"] for _, path in scored[:_MAX_KEYWORD_PATHS]}


def _merge_path_matches(
    *sources: dict[str, list[str]],
) -> list[tuple[str, list[str]]]:
    merged: dict[str, list[str]] = {}
    for source in sources:
        for path, bases in source.items():
            existing = merged.setdefault(path, [])
            for basis in bases:
                if basis not in existing:
                    existing.append(basis)
    ordered = sorted(
        (
            (
                path,
                sorted(bases, key=lambda basis: _BASIS_PRIORITY.get(basis, 9)),
            )
            for path, bases in merged.items()
        ),
        key=lambda item: (
            min(_BASIS_PRIORITY.get(basis, 9) for basis in item[1]),
            item[0],
        ),
    )
    return ordered


def _match_bug_paths(
    universe: _Universe,
    keywords: list[str],
    hints: list[str],
    explicit: str | None,
) -> tuple[list[tuple[str, list[str]]], bool]:
    known = _recorded_paths(universe)
    explicit_matches = _explicit_path_matches(explicit, universe, known)
    hint_matches = _hint_path_matches(
        [hint for hint in hints if hint != explicit], known
    )
    keyword_matches = _keyword_path_matches(keywords, known)
    merged = _merge_path_matches(explicit_matches, hint_matches, keyword_matches)
    return merged, bool(explicit_matches)


def _changed_path_item_tokens(item: dict[str, Any]) -> set[str]:
    tokens: set[str] = set()
    for key in ("path", "previous_path"):
        value = item.get(key)
        if isinstance(value, str):
            tokens |= _path_tokens(value)
    return tokens


def _detail_path_tokens(details: dict[str, Any]) -> set[str]:
    tokens: set[str] = set()
    for path in details.get("affected_paths", []) or []:
        if isinstance(path, str):
            tokens |= _path_tokens(path)
    for item in details.get("changed_paths", []) or []:
        if isinstance(item, dict):
            tokens |= _changed_path_item_tokens(item)
    return tokens


def _event_tokens(event: EvidenceEvent) -> set[str]:
    tokens: set[str] = set()
    for path in (event.relative_path, event.previous_relative_path):
        if path and path != ".":
            tokens |= _path_tokens(path)
    details = event.details or {}
    tokens |= _detail_path_tokens(details)
    for key in ("command_label", "notes"):
        value = details.get(key)
        if isinstance(value, str):
            tokens |= _identifier_tokens(value)
    return tokens


def _event_matched_paths(event: EvidenceEvent, target_paths: set[str]) -> set[str]:
    matched: set[str] = set()
    for path in (event.relative_path, event.previous_relative_path):
        if path in target_paths:
            matched.add(path)
    details = event.details or {}
    for item in details.get("changed_paths", []) or []:
        if not isinstance(item, dict):
            continue
        for key in ("path", "previous_path"):
            value = item.get(key)
            if value in target_paths:
                matched.add(value)
    return matched


def _event_path_hit(event: EvidenceEvent, target_paths: set[str]) -> bool:
    return bool(_event_matched_paths(event, target_paths))


def _keyword_matching_events(
    universe: _Universe, keywords: list[str], target_paths: set[str]
) -> dict[str, list[str]]:
    if not keywords and not target_paths:
        return {}
    matches: dict[str, list[str]] = {}
    keyword_set = set(keywords)
    for event in universe.events:
        overlap = sorted(keyword_set & _event_tokens(event))
        path_hit = _event_path_hit(event, target_paths)
        tokens = ["path_match", *overlap] if path_hit and overlap else overlap
        if path_hit and not overlap:
            tokens = ["path_match"]
        if tokens:
            matches[event.event_id] = tokens
    if len(matches) > _MAX_KEYWORD_EVENTS:
        ordered_ids = sorted(
            matches, key=lambda event_id: (-len(matches[event_id]), event_id)
        )[:_MAX_KEYWORD_EVENTS]
        matches = {event_id: matches[event_id] for event_id in ordered_ids}
    return matches


def _event_summary(event: EvidenceEvent) -> str:
    etype = event.event_type
    details = event.details or {}
    if etype == EvidenceEventType.COMMIT_CREATED.value:
        changed = details.get("changed_paths") or []
        stats = details.get("stats") or {}
        return (
            f"Commit {(event.commit_sha or '')[:10]} on "
            f"{event.git_branch or 'unknown branch'}: {len(changed)} path(s), "
            f"+{stats.get('insertions', 0)}/-{stats.get('deletions', 0)}"
        )
    if etype == EvidenceEventType.AGENT_ACTIVITY.value:
        return (
            f"Agent activity '{details.get('agent_name', 'unknown')}' "
            f"({details.get('event_kind', 'unknown')}, "
            f"{details.get('classification', 'unknown')})"
        )
    if etype == EvidenceEventType.TEST_RUN.value:
        label = details.get("command_label") or "unknown command"
        outcome = (
            "passed (exit 0)"
            if details.get("success") is True and details.get("exit_status") == 0
            else f"exited with status {details.get('exit_status')}"
        )
        return f"Test run '{label}': {outcome}"
    if etype == EvidenceEventType.BUILD_RUN.value:
        label = details.get("command_label") or "unknown command"
        return f"Build run '{label}'"
    if etype == EvidenceEventType.FILE_RENAMED.value:
        return f"Renamed {event.previous_relative_path} -> {event.relative_path}"
    return f"{etype} {event.relative_path}"


def _parse_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _short(sha: str) -> str:
    return sha[:10]


# ---------------------------------------------------------------------------
# Commit records and session links
# ---------------------------------------------------------------------------


def _commit_meta(commit_events: list[EvidenceEvent]) -> _CommitMeta:
    meta = _CommitMeta()
    for event in commit_events:
        details = event.details or {}
        if meta.stats is None:
            meta.stats = _commit_stats(event)
        meta.is_merge = meta.is_merge or bool(details.get("is_merge", False))
        meta.changed_paths_truncated = meta.changed_paths_truncated or bool(
            details.get("changed_paths_truncated", False)
        )
        if meta.git_branch is None and event.git_branch:
            meta.git_branch = event.git_branch
        if meta.occurred_at is None:
            meta.occurred_at = ensure_utc(event.occurred_at)
        repository = event.repository_identifier
        if repository and repository not in meta.repository_identifiers:
            meta.repository_identifiers.append(repository)
    return meta


def _commit_session_ids(universe: _Universe, sha: str) -> list[str]:
    session_ids: list[str] = []
    for event in universe.events_by_commit.get(sha, []):
        key = str(event.session_id)
        if key not in session_ids:
            session_ids.append(key)
    for session in universe.sessions:
        boundaries = {
            (session.start_commit_sha or "").lower(),
            (session.end_commit_sha or "").lower(),
        }
        if sha in boundaries:
            key = str(session.id)
            if key not in session_ids:
                session_ids.append(key)
    return sorted(session_ids)


def _merge_event_ids(base: list[str], extra: list[str]) -> list[str]:
    ids = list(base)
    for event_id in extra:
        if event_id not in ids:
            ids.append(event_id)
    return ids


def _commit_occurrence(
    universe: _Universe, sha: str, meta: _CommitMeta
) -> tuple[datetime | None, str | None, list[str]]:
    occurred_at = meta.occurred_at
    git_branch = meta.git_branch
    repositories = list(meta.repository_identifiers)
    referenced = universe.events_by_commit.get(sha, [])
    if occurred_at is None and referenced:
        occurred_at = ensure_utc(referenced[0].occurred_at)
        git_branch = git_branch or referenced[0].git_branch
        repository = referenced[0].repository_identifier
        if repository and repository not in repositories:
            repositories.append(repository)
    return occurred_at, git_branch, repositories


def _commit_record(
    universe: _Universe,
    sha: str,
    *,
    relation: str,
    certainty: str,
    basis: str,
    extra_event_ids: list[str] | None = None,
) -> RelevantCommit:
    commit_events = universe.commit_events.get(sha, [])
    meta = _commit_meta(commit_events)
    status = _commit_evidence_status(universe, sha)
    child_shas, parent_event_ids = _parent_reference_info(universe, sha)
    event_ids = _merge_event_ids(
        [event.event_id for event in commit_events], extra_event_ids or []
    )
    if status == "parent_reference":
        event_ids = _merge_event_ids(event_ids, parent_event_ids)
    occurred_at, git_branch, repositories = _commit_occurrence(universe, sha, meta)
    return RelevantCommit(
        commit_sha=sha,
        short_sha=_short(sha),
        relation=relation,  # type: ignore[arg-type]
        certainty=certainty,  # type: ignore[arg-type]
        evidence_status=status,  # type: ignore[arg-type]
        basis=basis,
        repository_identifiers=sorted(repositories),
        git_branch=git_branch,
        parent_shas=universe.parent_map.get(sha, []),
        occurred_at=occurred_at,
        changed_paths=list(universe.changed_paths_by_commit.get(sha, [])),
        changed_paths_truncated=meta.changed_paths_truncated,
        stats=meta.stats,
        is_merge=meta.is_merge,
        evidence_event_ids=sorted(dict.fromkeys(event_ids)),
        parent_reference_child_shas=child_shas if status == "parent_reference" else [],
        parent_reference_event_ids=(
            parent_event_ids if status == "parent_reference" else []
        ),
        session_ids=_commit_session_ids(universe, sha),
    )


@dataclass
class _Match:
    commits: dict[str, dict[str, Any]] = field(default_factory=dict)
    affected: dict[str, AffectedFile] = field(default_factory=dict)


@dataclass
class _Resolution:
    echo: InvestigationInputEcho
    matches: _Match = field(default_factory=_Match)
    relevant: dict[str, RelevantCommit] = field(default_factory=dict)
    session_links: dict[str, list[CorrelationBasisItem]] = field(default_factory=dict)
    session_commits: dict[str, set[str]] = field(default_factory=dict)
    gaps: list[EvidenceGap] = field(default_factory=list)
    keywords: list[str] = field(default_factory=list)
    ordered_relevant: list[RelevantCommit] = field(default_factory=list)
    regression_range_complete: bool | None = None
    regression_incomplete_reasons: list[str] = field(default_factory=list)

    def add_link(
        self,
        session_id: str,
        *,
        basis: str,
        description: str,
        certainty: str,
        establishes: str,
        commit_sha: str | None = None,
        event_ids: list[str] | None = None,
    ) -> None:
        item = CorrelationBasisItem(
            basis=basis,
            description=description,
            certainty=certainty,  # type: ignore[arg-type]
            establishes=establishes,  # type: ignore[arg-type]
            commit_sha=commit_sha,
            evidence_event_ids=event_ids or [],
        )
        self.session_links.setdefault(session_id, []).append(item)
        if commit_sha:
            self.session_commits.setdefault(session_id, set()).add(commit_sha)

    def add_commit(self, record: RelevantCommit) -> None:
        existing = self.relevant.get(record.commit_sha)
        if existing is None:
            self.relevant[record.commit_sha] = record
            return
        rank = {"confirmed": 0, "probable": 1, "unknown": 2}
        if rank[record.certainty] < rank[existing.certainty]:
            self.relevant[record.commit_sha] = record
        merged = self.relevant[record.commit_sha]
        for event_id in record.evidence_event_ids:
            if event_id not in merged.evidence_event_ids:
                merged.evidence_event_ids.append(event_id)
        for session_id in record.session_ids:
            if session_id not in merged.session_ids:
                merged.session_ids.append(session_id)

    def add_affected(
        self,
        path: str,
        basis: str,
        *,
        commit_sha: str | None = None,
        event_id: str | None = None,
        change_type: str | None = None,
    ) -> None:
        item = self.matches.affected.get(path)
        if item is None:
            item = AffectedFile(path=path)
            self.matches.affected[path] = item
        if basis not in item.matched_by:
            item.matched_by.append(basis)
        if change_type and change_type not in item.change_types:
            item.change_types.append(change_type)
        if commit_sha and commit_sha not in item.commit_shas:
            item.commit_shas.append(commit_sha)
        if event_id and event_id not in item.evidence_event_ids:
            item.evidence_event_ids.append(event_id)


def _session_at_boundary(session: DevelopmentSession, sha: str) -> bool:
    return sha in {
        (session.start_commit_sha or "").lower(),
        (session.end_commit_sha or "").lower(),
    }


def _compute_commit_links(res: _Resolution, universe: _Universe, sha: str) -> None:
    for event in universe.commit_events.get(sha, []):
        res.add_link(
            str(event.session_id),
            basis="commit_created_event",
            description=f"Session recorded commit_created evidence for {_short(sha)}",
            certainty="confirmed",
            establishes="commit_link",
            commit_sha=sha,
            event_ids=[event.event_id],
        )
    for session in universe.sessions:
        if _session_at_boundary(session, sha):
            res.add_link(
                str(session.id),
                basis="session_boundary_commit",
                description=f"Session start/end commit matches {_short(sha)}",
                certainty="confirmed",
                establishes="commit_link",
                commit_sha=sha,
            )
    for event in universe.events_by_commit.get(sha, []):
        if event.event_type == EvidenceEventType.COMMIT_CREATED.value:
            continue
        res.add_link(
            str(event.session_id),
            basis="event_commit_reference",
            description=(
                f"Evidence event {event.event_id} in the session references "
                f"commit {_short(sha)}"
            ),
            certainty="confirmed",
            establishes="commit_link",
            commit_sha=sha,
            event_ids=[event.event_id],
        )


def _add_changed_path_affected(
    res: _Resolution, universe: _Universe, sha: str, basis: str
) -> None:
    for item in universe.changed_paths_by_commit.get(sha, []):
        res.add_affected(
            item.path,
            basis,
            commit_sha=sha,
            change_type=item.change_type,
        )


def _add_unresolved_commit(
    res: _Resolution, raw_sha: str, candidates: list[str]
) -> None:
    if candidates:
        res.gaps.append(
            EvidenceGap(
                code="ambiguous_commit_sha",
                message=(
                    f"Commit reference {raw_sha} matches multiple recorded commits: "
                    + ", ".join(candidate[:12] for candidate in candidates)
                ),
                related=[EvidenceRef(kind="git_commit", id=raw_sha)],
            )
        )
    else:
        res.gaps.append(
            EvidenceGap(
                code="commit_not_found_in_evidence",
                message=(
                    f"Commit {raw_sha} was not found in recorded evidence for this "
                    "account"
                ),
                related=[EvidenceRef(kind="git_commit", id=raw_sha)],
            )
        )
    res.add_commit(_unknown_commit_record(raw_sha))


def _unknown_commit_record(raw_sha: str) -> RelevantCommit:
    return RelevantCommit(
        commit_sha=raw_sha,
        short_sha=_short(raw_sha),
        relation="requested",
        certainty="unknown",
        evidence_status="unknown",
        basis="commit_not_found_in_recorded_evidence",
    )


def _requested_commit_record(
    universe: _Universe, sha: str, status: str
) -> RelevantCommit:
    if status == "independently_recorded":
        return _commit_record(
            universe,
            sha,
            relation="requested",
            certainty="confirmed",
            basis="commit_found_in_recorded_evidence",
        )
    if status == "event_referenced":
        return _commit_record(
            universe,
            sha,
            relation="requested",
            certainty="probable",
            basis="commit_referenced_by_event_evidence",
        )
    if status == "parent_reference":
        return _commit_record(
            universe,
            sha,
            relation="requested",
            certainty="probable",
            basis="parent_commit_reference_only",
        )
    return _commit_record(
        universe,
        sha,
        relation="requested",
        certainty="probable",
        basis="session_boundary_commit_reference_only",
    )


_STATUS_GAP_CODES = {
    "event_referenced": (
        "event_referenced_commit_only",
        "is referenced by evidence events but has no independent commit_created "
        "record; it is not treated as a fully recorded commit",
    ),
    "parent_reference": (
        "parent_only_commit_reference",
        "appears only as a parent reference in another commit's recorded "
        "evidence and has no independent commit_created record; it is a parent "
        "reference, not a confirmed originating commit",
    ),
    "session_boundary_reference": (
        "parent_only_commit_reference",
        "is only referenced as a session start/end commit and has no "
        "independent commit_created record; it is a boundary reference, not a "
        "confirmed originating commit",
    ),
}


def _add_status_gap(
    res: _Resolution, sha: str, status: str, label: str = "Commit"
) -> None:
    gap = _STATUS_GAP_CODES.get(status)
    if gap is None:
        return
    code, message = gap
    res.gaps.append(
        EvidenceGap(
            code=code,
            message=f"{label} {_short(sha)} {message}",
            related=[EvidenceRef(kind="git_commit", id=sha)],
        )
    )


def _handle_explicit_commit(
    res: _Resolution,
    universe: _Universe,
    raw_sha: str,
    resolved: str | None,
    candidates: list[str],
) -> None:
    if resolved is None:
        _add_unresolved_commit(res, raw_sha, candidates)
        return
    status = _commit_evidence_status(universe, resolved)
    res.echo.commit_resolution_kind = status
    res.add_commit(_requested_commit_record(universe, resolved, status))
    _add_status_gap(res, resolved, status)
    _compute_commit_links(res, universe, resolved)
    _add_changed_path_affected(res, universe, resolved, "commit_changed_paths")


# ---------------------------------------------------------------------------
# Input handlers
# ---------------------------------------------------------------------------


def _link_file_activity(
    res: _Resolution, event: EvidenceEvent, aliases: set[str]
) -> None:
    res.add_link(
        str(event.session_id),
        basis="file_activity_path_match",
        description=f"Session recorded {event.event_type} for {event.relative_path}",
        certainty="confirmed",
        establishes="file_activity",
        event_ids=[event.event_id],
    )
    _ = aliases


def _add_commit_file_unverified_gap(
    res: _Resolution, sha: str, event_ids: list[str], paths: list[str]
) -> None:
    path_text = ", ".join(paths[:5]) if paths else "the investigated path"
    related = [EvidenceRef(kind="git_commit", id=sha)]
    related.extend(
        EvidenceRef(kind="evidence_event", id=event_id) for event_id in event_ids[:5]
    )
    res.gaps.append(
        EvidenceGap(
            code="commit_file_relationship_unverified",
            message=(
                f"File activity references commit {_short(sha)} for {path_text}, but "
                "the commit's recorded changed paths do not establish that file; "
                "the commit reference is a probable correlation only and not a "
                "confirmed changed-file attribution"
            ),
            related=related,
        )
    )


def _add_file_commit(
    res: _Resolution,
    universe: _Universe,
    sha: str,
    aliases: set[str],
) -> None:
    direct_changed = [
        event.event_id
        for event in universe.commit_events.get(sha, [])
        if any(
            item.path in aliases or item.previous_path in aliases
            for item in _commit_changed_paths(event)
        )
    ]
    if direct_changed:
        record = _commit_record(
            universe,
            sha,
            relation="changed_file",
            certainty="confirmed",
            basis="commit_changed_path_path_match",
            extra_event_ids=direct_changed,
        )
    else:
        status = _commit_evidence_status(universe, sha)
        referenced_by = [
            event.event_id
            for event in universe.events
            if (event.commit_sha or "").lower() == sha
            and (
                event.relative_path in aliases
                or event.previous_relative_path in aliases
            )
        ]
        record = _commit_record(
            universe,
            sha,
            relation="file_activity_reference",
            certainty="probable",
            basis="file_activity_commit_reference",
            extra_event_ids=referenced_by,
        )
        if status == "independently_recorded":
            _add_commit_file_unverified_gap(res, sha, referenced_by, sorted(aliases))
        else:
            _add_status_gap(res, sha, status)
    res.add_commit(record)
    _compute_commit_links(res, universe, sha)


def _handle_file_commit_event(
    res: _Resolution,
    event: EvidenceEvent,
    aliases: set[str],
    linked_commits: set[str],
) -> None:
    hits = [
        item
        for item in _commit_changed_paths(event)
        if item.path in aliases or item.previous_path in aliases
    ]
    if not (hits and event.commit_sha):
        return
    sha = event.commit_sha.lower()
    linked_commits.add(sha)
    for item in hits:
        res.add_affected(
            item.path,
            "commit_changed_path_path_match",
            commit_sha=sha,
            event_id=event.event_id,
            change_type=item.change_type,
        )


def _handle_file_activity_event(
    res: _Resolution,
    event: EvidenceEvent,
    aliases: set[str],
    linked_commits: set[str],
) -> None:
    matched_aliases = sorted(
        {event.relative_path, event.previous_relative_path} & aliases
    )
    if not matched_aliases:
        return
    for alias in matched_aliases:
        res.add_affected(alias, "file_activity_path_match", event_id=event.event_id)
    _link_file_activity(res, event, aliases)
    if event.commit_sha:
        sha = event.commit_sha.lower()
        linked_commits.add(sha)
        res.session_commits.setdefault(str(event.session_id), set()).add(sha)


def _handle_file_input(res: _Resolution, universe: _Universe, file_path: str) -> None:
    aliases = _path_aliases(universe, file_path)
    for alias in sorted(aliases):
        res.add_affected(alias, "input_file_path")
    linked_commits: set[str] = set()
    for event in universe.events:
        if event.event_type == EvidenceEventType.COMMIT_CREATED.value:
            _handle_file_commit_event(res, event, aliases, linked_commits)
        else:
            _handle_file_activity_event(res, event, aliases, linked_commits)
    for sha in sorted(linked_commits):
        _add_file_commit(res, universe, sha, aliases)
    if not linked_commits:
        res.gaps.append(
            EvidenceGap(
                code="missing_commit_evidence_for_file",
                message=(
                    f"No recorded commit changed {file_path}; only file activity "
                    "evidence, if any, could be correlated"
                ),
                related=[EvidenceRef(kind="file", id=file_path)],
            )
        )


def _event_strong_match(event: EvidenceEvent, strong_paths: set[str]) -> bool:
    return _event_path_hit(event, strong_paths) or (
        event.relative_path in strong_paths
        or event.previous_relative_path in strong_paths
    )


def _bug_event_link_basis(
    event: EvidenceEvent, strong_paths: set[str], path_hit: bool
) -> tuple[str, str, str]:
    if path_hit and _event_strong_match(event, strong_paths):
        return "path_activity_match", "confirmed", "file_activity"
    if path_hit:
        return "keyword_matched_file_activity", "probable", "file_activity"
    return "keyword_matched_activity", "probable", "keyword_activity"


def _link_bug_event_commit(
    res: _Resolution,
    universe: _Universe,
    event: EvidenceEvent,
    *,
    strong: bool,
) -> None:
    """Correlate a commit reference carried by a file/activity event.

    A file activity event referencing a commit proves file activity and a
    commit reference only. A confirmed changed-file commit requires recorded
    commit_created changed-path evidence (handled by the changed-path path
    before this function). Anything else stays a probable correlation.
    """
    sha = (event.commit_sha or "").lower()
    if not sha:
        return
    res.session_commits.setdefault(str(event.session_id), set()).add(sha)
    if sha in res.relevant:
        return
    status = _commit_evidence_status(universe, sha)
    if strong:
        relation = "file_activity_reference"
        basis = "file_activity_commit_reference"
        if status == "independently_recorded":
            _add_commit_file_unverified_gap(
                res, sha, [event.event_id], [event.relative_path]
            )
        elif status in _STATUS_GAP_CODES:
            _add_status_gap(res, sha, status)
    else:
        relation = "keyword_match"
        basis = "keyword_matched_commit"
    res.add_commit(
        _commit_record(
            universe,
            sha,
            relation=relation,
            certainty="probable",
            basis=basis,
            extra_event_ids=[event.event_id],
        )
    )


def _link_bug_events(
    res: _Resolution,
    universe: _Universe,
    strong_paths: set[str],
    all_paths: set[str],
) -> None:
    event_matches = _keyword_matching_events(universe, res.keywords, all_paths)
    for event_id, tokens in sorted(event_matches.items()):
        event = universe.events_by_id.get(event_id)
        if event is None:
            continue
        path_hit = "path_match" in tokens
        basis, certainty, establishes = _bug_event_link_basis(
            event, strong_paths, path_hit
        )
        if path_hit:
            for matched_path in sorted(_event_matched_paths(event, all_paths)):
                res.add_affected(
                    matched_path,
                    "path_activity_match",
                    event_id=event.event_id,
                )
        res.add_link(
            str(event.session_id),
            basis=basis,
            description=(
                f"Session contains event {event.event_id} matched to the bug report"
            ),
            certainty=certainty,
            establishes=establishes,
            event_ids=[event.event_id],
        )
        _link_bug_event_commit(res, universe, event, strong=certainty == "confirmed")


def _link_bug_path_commits(
    res: _Resolution,
    universe: _Universe,
    all_paths: set[str],
    strong_paths: set[str],
) -> None:
    for sha, paths in sorted(universe.changed_paths_by_commit.items()):
        hits = [
            item
            for item in paths
            if item.path in all_paths or item.previous_path in all_paths
        ]
        if not hits:
            continue
        direct = any(
            item.path in strong_paths or item.previous_path in strong_paths
            for item in hits
        )
        res.add_commit(
            _commit_record(
                universe,
                sha,
                relation="changed_file" if direct else "keyword_match",
                certainty="confirmed" if direct else "probable",
                basis=(
                    "explicit_file_path_changed_path_match"
                    if direct
                    else "keyword_matched_commit_changed_path"
                ),
            )
        )
        if direct:
            _compute_commit_links(res, universe, sha)


def _handle_bug_input(
    res: _Resolution, universe: _Universe, payload: InvestigationCreate
) -> None:
    explicit = payload.file_path
    hints = _extract_path_hints(
        "\n".join(
            [
                payload.bug_description or "",
                payload.error_message or "",
                payload.stack_trace or "",
            ]
        )
    )
    matched_paths, explicit_found = _match_bug_paths(
        universe, res.keywords, hints, explicit
    )
    if explicit and not explicit_found:
        res.gaps.append(
            EvidenceGap(
                code="explicit_file_path_not_found",
                message=(
                    f"The explicit file path {explicit} did not match any recorded "
                    "file path or commit changed path; it is not treated as evidence"
                ),
                related=[EvidenceRef(kind="file", id=explicit)],
            )
        )
    strong_paths: set[str] = set()
    all_paths: set[str] = set()
    for path, bases in matched_paths:
        all_paths.add(path)
        for basis in bases:
            res.add_affected(path, basis)
        if {"explicit_file_path", "path_reported_in_input"} & set(bases):
            strong_paths.add(path)
    _link_bug_path_commits(res, universe, all_paths, strong_paths)
    _link_bug_events(res, universe, strong_paths, all_paths)
    if not matched_paths and not all_paths and not res.relevant:
        res.gaps.append(
            EvidenceGap(
                code="no_matching_evidence",
                message=(
                    "The bug description did not deterministically match any "
                    "recorded file path, commit change or activity metadata"
                ),
            )
        )


def _report_regression_endpoint(
    res: _Resolution,
    raw: str | None,
    resolved: str | None,
    status: str,
    label: str,
) -> None:
    if resolved is None:
        res.gaps.append(
            EvidenceGap(
                code="commit_not_found_in_evidence",
                message=(
                    f"{label} {raw} was not found in recorded evidence for this account"
                ),
                related=[EvidenceRef(kind="git_commit", id=raw or "")],
            )
        )
    elif status != "independently_recorded":
        _add_status_gap(res, resolved, status, label.capitalize())


def _handle_regression_input(
    res: _Resolution,
    universe: _Universe,
    payload: InvestigationCreate,
    base: str | None,
    head: str | None,
) -> None:
    base_status = _commit_evidence_status(universe, base) if base else "unknown"
    head_status = _commit_evidence_status(universe, head) if head else "unknown"
    res.echo.base_resolution_kind = base_status if base else None
    res.echo.head_resolution_kind = head_status if head else None
    _report_regression_endpoint(
        res, payload.base_commit, base, base_status, "base_commit"
    )
    _report_regression_endpoint(
        res, payload.head_commit, head, head_status, "head_commit"
    )
    if base is None or head is None:
        res.regression_range_complete = False
        res.regression_incomplete_reasons = [
            "base_commit or head_commit is not present in recorded evidence"
        ]
        _regression_unavailable(res, universe, head, head_status)
        return
    if head_status != "independently_recorded":
        reason = (
            f"Head commit {_short(head)} has no independent commit_created record; "
            "the regression range cannot be established from a parent-only reference"
        )
        res.regression_range_complete = False
        res.regression_incomplete_reasons = [reason]
        res.gaps.append(
            EvidenceGap(
                code="insufficient_ancestry_evidence",
                message=reason,
                related=[EvidenceRef(kind="git_commit", id=head)],
            )
        )
        res.add_commit(_requested_commit_record(universe, head, head_status))
        return
    range_result = _regression_range(universe, base, head)
    if range_result.commits is None:
        message = range_result.error or (
            "The regression range could not be established from evidence"
        )
        res.regression_range_complete = False
        res.regression_incomplete_reasons = [
            message,
            *range_result.incomplete_reasons,
        ]
        res.gaps.append(
            EvidenceGap(
                code="insufficient_ancestry_evidence",
                message=message,
                related=[
                    EvidenceRef(kind="git_commit", id=base),
                    EvidenceRef(kind="git_commit", id=head),
                ],
            )
        )
        for reason in range_result.incomplete_reasons:
            res.gaps.append(
                EvidenceGap(
                    code="incomplete_ancestry_evidence",
                    message=reason,
                    related=[
                        EvidenceRef(kind="git_commit", id=base),
                        EvidenceRef(kind="git_commit", id=head),
                    ],
                )
            )
        res.add_commit(_requested_commit_record(universe, head, head_status))
        return
    for sha in range_result.commits:
        _add_regression_commit(res, universe, sha)
    res.regression_incomplete_reasons = list(range_result.incomplete_reasons)
    res.regression_range_complete = not range_result.incomplete_reasons
    if range_result.incomplete_reasons:
        res.gaps.append(
            EvidenceGap(
                code="incomplete_ancestry_evidence",
                message=" ".join(range_result.incomplete_reasons),
                related=[
                    EvidenceRef(kind="git_commit", id=base),
                    EvidenceRef(kind="git_commit", id=head),
                ],
            )
        )
    if not range_result.commits:
        res.gaps.append(
            EvidenceGap(
                code="empty_regression_range",
                message=("No recorded commits lie between base_commit and head_commit"),
            )
        )


def _regression_unavailable(
    res: _Resolution, universe: _Universe, head: str | None, head_status: str
) -> None:
    res.gaps.append(
        EvidenceGap(
            code="insufficient_ancestry_evidence",
            message=(
                "The regression range could not be established because base_commit "
                "or head_commit is not present in recorded evidence"
            ),
        )
    )
    if head is not None:
        res.add_commit(_requested_commit_record(universe, head, head_status))


def _add_regression_commit(res: _Resolution, universe: _Universe, sha: str) -> None:
    status = _commit_evidence_status(universe, sha)
    if status == "independently_recorded":
        res.add_commit(
            _commit_record(
                universe,
                sha,
                relation="regression_range",
                certainty="confirmed",
                basis="recorded_parent_chain",
            )
        )
    else:
        res.add_commit(
            _commit_record(
                universe,
                sha,
                relation="regression_range",
                certainty="probable",
                basis="parent_commit_reference_in_recorded_chain",
            )
        )
        _add_status_gap(res, sha, status)
    _compute_commit_links(res, universe, sha)
    _add_changed_path_affected(
        res, universe, sha, "regression_range_commit_changed_paths"
    )


def _add_descendant_session_links(
    res: _Resolution, universe: _Universe, requested_sha: str
) -> None:
    for commit_sha, events in sorted(universe.commit_events.items()):
        if commit_sha == requested_sha or commit_sha in res.relevant:
            continue
        if requested_sha not in _ancestors(universe, commit_sha):
            continue
        for event in events:
            res.add_link(
                str(event.session_id),
                basis="descendant_commit_evidence",
                description=(
                    f"Session recorded commit {_short(commit_sha)}, which descends "
                    f"from {_short(requested_sha)}"
                ),
                certainty="probable",
                establishes="ancestry",
                commit_sha=commit_sha,
                event_ids=[event.event_id],
            )


def _add_shared_file_commits(
    res: _Resolution, universe: _Universe, requested_sha: str
) -> None:
    requested_paths = {
        path.path for path in universe.changed_paths_by_commit.get(requested_sha, [])
    }
    if not requested_paths:
        return
    shared: list[tuple[str, list[str]]] = []
    for sha, paths in universe.changed_paths_by_commit.items():
        if sha == requested_sha or sha in res.relevant:
            continue
        hits = sorted(
            item.path
            for item in paths
            if item.path in requested_paths or item.previous_path in requested_paths
        )
        if hits:
            shared.append((sha, hits))
    for sha, hits in sorted(shared)[:10]:
        res.add_commit(
            _commit_record(
                universe,
                sha,
                relation="shared_file",
                certainty="probable",
                basis="shared_changed_path",
            )
        )
        for hit in hits:
            res.add_affected(hit, "shared_file_commit", commit_sha=sha)


def _add_ancestry_and_shared(
    res: _Resolution, universe: _Universe, requested_sha: str
) -> None:
    ancestors = _ancestors(universe, requested_sha)
    for sha in sorted(ancestors, key=lambda item: (ancestors[item], item)):
        if sha in res.relevant or len(res.relevant) >= _MAX_RELEVANT_COMMITS:
            continue
        res.add_commit(
            _commit_record(
                universe,
                sha,
                relation="ancestor",
                certainty="probable",
                basis="recorded_parent_chain",
            )
        )
    _add_descendant_session_links(res, universe, requested_sha)
    _add_shared_file_commits(res, universe, requested_sha)


_RELATION_ORDER = {
    "requested": 0,
    "regression_range": 1,
    "changed_file": 1,
    "base_commit": 2,
    "ancestor": 3,
    "file_activity_reference": 4,
    "shared_file": 5,
    "keyword_match": 6,
}


def _finalize_relevant(res: _Resolution) -> None:
    ordered = sorted(
        res.relevant.values(),
        key=lambda item: (
            _RELATION_ORDER.get(item.relation, 9),
            item.occurred_at or datetime.max.replace(tzinfo=timezone.utc),
            item.commit_sha,
        ),
    )[:_MAX_RELEVANT_COMMITS]
    res.matches.commits = {
        item.commit_sha: {"relation": item.relation} for item in ordered
    }
    res.ordered_relevant = ordered


def _requested_commit_sha(
    raw_kind: str, resolved_commit: str | None, res: _Resolution
) -> str | None:
    if not resolved_commit:
        return None
    if raw_kind == "commit":
        return resolved_commit
    if raw_kind == "bug_description" and resolved_commit in res.relevant:
        return resolved_commit
    return None


def _build_input_echo(
    payload: InvestigationCreate,
    universe: _Universe,
    resolved_commit: str | None,
    resolved_base: str | None,
    resolved_head: str | None,
    hints: list[str],
    keywords: list[str],
) -> InvestigationInputEcho:
    return InvestigationInputEcho(
        investigation_type=payload.investigation_type,
        commit_sha=payload.commit_sha,
        resolved_commit_sha=resolved_commit,
        commit_resolution_kind=(
            _commit_evidence_status(universe, resolved_commit)
            if resolved_commit
            else None
        ),
        base_commit=payload.base_commit,
        resolved_base_commit=resolved_base,
        base_resolution_kind=(
            _commit_evidence_status(universe, resolved_base) if resolved_base else None
        ),
        head_commit=payload.head_commit,
        resolved_head_commit=resolved_head,
        head_resolution_kind=(
            _commit_evidence_status(universe, resolved_head) if resolved_head else None
        ),
        file_path=payload.file_path,
        bug_description=payload.bug_description,
        error_message=payload.error_message,
        stack_trace=payload.stack_trace,
        repository_identifier=payload.repository_identifier,
        extracted_path_hints=hints
        if payload.investigation_type == "bug_description"
        else [],
        extracted_keywords=keywords,
    )


def _resolve_input(
    universe: _Universe, payload: InvestigationCreate
) -> tuple[_Resolution, list[RelevantCommit]]:
    resolved_commit, commit_candidates = _resolve_sha(
        payload.commit_sha, universe.known_shas
    )
    resolved_base, _ = _resolve_sha(payload.base_commit, universe.known_shas)
    resolved_head, _ = _resolve_sha(payload.head_commit, universe.known_shas)
    raw_kind = payload.investigation_type
    texts = [
        payload.bug_description or "",
        payload.error_message or "",
        payload.stack_trace or "",
    ]
    hints: list[str] = []
    for candidate in _extract_path_hints("\n".join(texts)):
        if candidate not in hints:
            hints.append(candidate)
    keywords = _extract_keywords(texts, set()) if raw_kind == "bug_description" else []
    echo = _build_input_echo(
        payload,
        universe,
        resolved_commit,
        resolved_base,
        resolved_head,
        hints,
        keywords,
    )
    res = _Resolution(echo=echo, keywords=keywords)
    if raw_kind in {"commit", "bug_description"} and payload.commit_sha is not None:
        _handle_explicit_commit(
            res, universe, payload.commit_sha, resolved_commit, commit_candidates
        )
    if raw_kind == "file" and payload.file_path:
        _handle_file_input(res, universe, payload.file_path)
    if raw_kind == "bug_description":
        _handle_bug_input(res, universe, payload)
    if raw_kind == "regression":
        _handle_regression_input(res, universe, payload, resolved_base, resolved_head)
    requested_sha = _requested_commit_sha(raw_kind, resolved_commit, res)
    if requested_sha:
        _add_ancestry_and_shared(res, universe, requested_sha)
    _finalize_relevant(res)
    return res, res.ordered_relevant


# ---------------------------------------------------------------------------
# Code changes
# ---------------------------------------------------------------------------


def _regions_for_commit(
    commit: RelevantCommit, seen: set[tuple[str, str, str]], res: _Resolution
) -> list[CodeChangeRegion]:
    if commit.relation not in {
        "requested",
        "regression_range",
        "changed_file",
        "keyword_match",
    }:
        return []
    certainty = (
        "confirmed"
        if commit.relation in {"requested", "regression_range", "changed_file"}
        and commit.certainty == "confirmed"
        else "probable"
    )
    basis = (
        "recorded_commit_changed_paths"
        if certainty == "confirmed"
        else "probable_commit_changed_path_match"
    )
    regions: list[CodeChangeRegion] = []
    for path in commit.changed_paths:
        key = (commit.commit_sha, path.path, path.change_type)
        if key in seen:
            continue
        seen.add(key)
        description = (
            f"Commit {_short(commit.commit_sha)} recorded change_type "
            f"'{path.change_type}' for {path.path}"
        )
        if path.previous_path:
            description += f" (renamed from {path.previous_path})"
        regions.append(
            CodeChangeRegion(
                commit_sha=commit.commit_sha,
                path=path.path,
                previous_path=path.previous_path,
                change_type=path.change_type,
                description=description,
                certainty=certainty,  # type: ignore[arg-type]
                basis=basis,
                diff_available=False,
                evidence_event_ids=list(commit.evidence_event_ids),
            )
        )
        res.add_affected(
            path.path,
            "commit_changed_paths"
            if certainty == "confirmed"
            else "probable_commit_changed_path",
            commit_sha=commit.commit_sha,
        )
    return regions


def _code_changes(
    relevant: list[RelevantCommit], res: _Resolution
) -> tuple[list[CodeChangeRegion], list[str]]:
    limitations = [
        "Code-region investigation is incomplete: recorded commit evidence stores "
        "changed file paths, change types and diff statistics only, and the "
        "backend has no repository checkout, so source diffs and line-level code "
        "regions cannot be derived. Reported code changes are a path-only "
        "fallback at file granularity.",
        "A changed file is attributed to the commit that recorded the change; "
        "earlier commits touching the same files are potentially related "
        "changes, not an established origin.",
    ]
    regions: list[CodeChangeRegion] = []
    seen: set[tuple[str, str, str]] = set()
    for commit in relevant:
        regions.extend(_regions_for_commit(commit, seen, res))
    if any(commit.certainty == "unknown" for commit in relevant):
        limitations.append(
            "The requested commit was not found in recorded evidence; no code "
            "changes can be reported for it."
        )
    return regions, limitations


# ---------------------------------------------------------------------------
# Development origin
# ---------------------------------------------------------------------------


def _dedupe_basis(items: list[CorrelationBasisItem]) -> list[CorrelationBasisItem]:
    out: list[CorrelationBasisItem] = []
    seen: set[tuple] = set()
    for item in items:
        key = (
            item.basis,
            item.commit_sha,
            tuple(item.evidence_event_ids),
            item.certainty,
            item.establishes,
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def _origin_certainty(items: list[CorrelationBasisItem]) -> str:
    """Origin certainty: confirmed only by a direct recorded commit link.

    File activity alone confirms file activity; it never confirms an
    originating session.
    """
    if any(
        item.establishes == "commit_link" and item.certainty == "confirmed"
        for item in items
    ):
        return "confirmed"
    return "probable"


def _event_is_origin_relevant(
    event: EvidenceEvent,
    basis_items: list[CorrelationBasisItem],
    relevant_shas: set[str],
    affected_paths: set[str],
) -> bool:
    if (event.commit_sha or "").lower() in relevant_shas:
        return True
    if (
        event.relative_path in affected_paths
        or event.previous_relative_path in affected_paths
    ):
        return True
    if any(event.event_id in item.evidence_event_ids for item in basis_items):
        return True
    return event.event_type in {
        EvidenceEventType.SESSION_STARTED.value,
        EvidenceEventType.SESSION_STOPPED.value,
        EvidenceEventType.COMMIT_CREATED.value,
        EvidenceEventType.AGENT_ACTIVITY.value,
        EvidenceEventType.TEST_RUN.value,
    }


def _session_evidence_refs(
    events: list[EvidenceEvent],
    basis_items: list[CorrelationBasisItem],
    relevant_shas: set[str],
    affected_paths: set[str],
) -> list[SessionEvidenceRef]:
    refs = [
        SessionEvidenceRef(
            event_id=event.event_id,
            event_type=event.event_type,
            occurred_at=ensure_utc(event.occurred_at),
            summary=_event_summary(event),
            relative_path=event.relative_path,
            commit_sha=event.commit_sha,
        )
        for event in events
        if _event_is_origin_relevant(event, basis_items, relevant_shas, affected_paths)
    ]
    return refs[:_MAX_EVENT_REFS]


def _session_origin(
    session: DevelopmentSession,
    all_events: list[EvidenceEvent],
    basis_items: list[CorrelationBasisItem],
    related_commits: list[str],
    relevant_shas: set[str],
    affected_paths: set[str],
) -> SessionOrigin:
    analysis = analyze_session(session, all_events)
    basis_commits = {
        item.commit_sha
        for item in basis_items
        if item.commit_sha and item.commit_sha in relevant_shas
    }
    related = sorted(set(related_commits) | basis_commits)
    session_payload = DevelopmentSessionRead.model_validate(session).model_copy(
        update={"event_count": len(all_events)}
    )
    return SessionOrigin(
        session=session_payload,
        certainty=_origin_certainty(basis_items),  # type: ignore[arg-type]
        file_activity_confirmed=any(
            item.establishes == "file_activity" and item.certainty == "confirmed"
            for item in basis_items
        ),
        code_introduction_established=False,
        correlation_basis=basis_items,
        related_commits=related,
        evidence=_session_evidence_refs(
            all_events, basis_items, relevant_shas, affected_paths
        ),
        total_events=len(all_events),
        integrity_status=analysis.integrity.status if analysis.integrity else "empty",
        integrity_issues=(
            list(analysis.integrity.issues) if analysis.integrity else []
        ),
    )


def _build_origin(
    universe: _Universe,
    session_links: dict[str, list[CorrelationBasisItem]],
    session_commits: dict[str, set[str]],
    relevant_shas: set[str],
    affected_paths: set[str],
) -> DevelopmentOrigin:
    origins: list[SessionOrigin] = []
    for session_id in sorted(
        session_links,
        key=lambda key: (
            ensure_utc(universe.sessions_by_id[key].started_at)
            if key in universe.sessions_by_id
            else datetime.max.replace(tzinfo=timezone.utc),
            key,
        ),
    ):
        session = universe.sessions_by_id.get(session_id)
        if session is None:
            continue
        basis_items = _dedupe_basis(session_links[session_id])
        if not basis_items:
            continue
        all_events = universe.events_by_session.get(session_id, [])
        commits = {sha for sha in session_commits.get(session_id, set()) if sha}
        origins.append(
            _session_origin(
                session,
                all_events,
                basis_items,
                sorted(commits),
                relevant_shas,
                affected_paths,
            )
        )
    if not origins:
        status = "not_linked"
    elif any(item.certainty == "confirmed" for item in origins):
        status = "linked_confirmed"
    else:
        status = "linked_probable"
    limitations = [
        "Sessions are linked only through recorded evidence fields "
        "(commit_created evidence, session start/end commits, event commit "
        "references, file activity path matches or keyword-matched activity); "
        "timestamp proximity is never used.",
        "Confirmed file activity only proves that a session recorded activity on "
        "the file; it does not prove that the session introduced the code or the "
        "bug. Only a direct recorded commit-to-session relationship is confirmed.",
        "Code introduction is never established: recorded evidence stores changed "
        "paths and commit references without source diffs.",
    ]
    return DevelopmentOrigin(
        linkage_status=status,  # type: ignore[arg-type]
        sessions=origins,
        limitations=limitations,
    )


# ---------------------------------------------------------------------------
# AI agent and model evidence
# ---------------------------------------------------------------------------


def _collect_agent_events(
    universe: _Universe, sessions: list[DevelopmentSession]
) -> list[tuple[DevelopmentSession, EvidenceEvent]]:
    pairs: list[tuple[DevelopmentSession, EvidenceEvent]] = []
    for session in sessions:
        for event in universe.events_by_session.get(str(session.id), []):
            if event.event_type == EvidenceEventType.AGENT_ACTIVITY.value:
                pairs.append((session, event))
    return sorted(pairs, key=lambda pair: (_event_sort_key(pair[1]), str(pair[0].id)))


def _agent_link_basis(
    event: EvidenceEvent, overlap: list[str], relevant_shas: set[str]
) -> tuple[str, str]:
    commit_sha = (event.commit_sha or "").lower() or None
    if commit_sha and commit_sha in relevant_shas:
        return "agent_event_commit_reference", "confirmed"
    if overlap:
        return "affected_paths_overlap", "probable"
    return "activity_in_linked_session", "probable"


def _agent_model_id(details: dict[str, Any]) -> str | None:
    raw_model = details.get("model_id")
    if isinstance(raw_model, str) and raw_model.strip():
        return raw_model.strip()
    return None


def _agent_entry_for(
    session: DevelopmentSession,
    event: EvidenceEvent,
    affected_paths: set[str],
    relevant_shas: set[str],
) -> AIContributionEntry:
    details = event.details or {}
    classification = str(details.get("classification") or "UNKNOWN")
    affected = [
        path
        for path in details.get("affected_paths", []) or []
        if isinstance(path, str)
    ]
    overlap = sorted(set(affected) & affected_paths)
    link_basis, link_certainty = _agent_link_basis(event, overlap, relevant_shas)
    model_id = _agent_model_id(details)
    return AIContributionEntry(
        evidence_event_id=event.event_id,
        session_id=session.id,
        agent_name=str(details.get("agent_name") or "unknown"),
        agent_version=details.get("agent_version"),
        agent_session_id=details.get("agent_session_id"),
        event_kind=str(details.get("event_kind") or "unknown"),
        classification=classification,
        classification_basis=str(event.evidence_source or "unknown"),
        directly_observed=classification == "DIRECT_AGENT_EVENT",
        user_confirmed=classification == "USER_CONFIRMED_AGENT_ACTIVITY",
        model_id=model_id,
        model_identification_provenance=(
            "reported_in_agent_event" if model_id else "unknown"
        ),
        affected_paths=affected,
        overlapping_changed_paths=overlap,
        occurred_at=ensure_utc(event.occurred_at),
        link_basis=link_basis,
        link_certainty=link_certainty,  # type: ignore[arg-type]
    )


def _model_evidence(entries: list[AIContributionEntry]) -> list[ModelEvidence]:
    evidence: dict[str, ModelEvidence] = {}
    for entry in entries:
        if not entry.model_id:
            continue
        model = evidence.setdefault(
            entry.model_id,
            ModelEvidence(
                model_id=entry.model_id,
                identification_provenance="reported_in_agent_event",
            ),
        )
        if entry.agent_name not in model.agent_names:
            model.agent_names.append(entry.agent_name)
        if entry.evidence_event_id not in model.evidence_event_ids:
            model.evidence_event_ids.append(entry.evidence_event_id)
    return list(evidence.values())


def _ai_gaps(
    entries: list[AIContributionEntry], without_model: int
) -> list[EvidenceGap]:
    gaps: list[EvidenceGap] = []
    if entries and without_model:
        gaps.append(
            EvidenceGap(
                code="unknown_model",
                message=(
                    f"{without_model} agent activity record(s) do not report a model "
                    "identifier; the model remains unknown and is not inferred"
                ),
            )
        )
    if entries and not any(entry.directly_observed for entry in entries):
        gaps.append(
            EvidenceGap(
                code="unverified_attribution",
                message=(
                    "No directly observed agent event was recorded; agent attribution "
                    "rests on user-confirmed or unobserved activity classifications"
                ),
            )
        )
    if not entries:
        gaps.append(
            EvidenceGap(
                code="unavailable_agent_activity",
                message=(
                    "No agent activity evidence was recorded for the related "
                    "sessions; absence of evidence does not establish that no AI "
                    "agent was involved"
                ),
            )
        )
    return gaps


_AI_LIMITATIONS = [
    "Agent activity evidence is not automatically intercepted from Copilot, "
    "Cursor or other AI tools; it exists only where an authorized adapter or "
    "user-confirmed record supplied it.",
    "A user-confirmed agent contribution is not proof of an observed tool "
    "execution; classifications are reported verbatim and kept separate.",
    "A model identifier is reported only when the agent activity record contains "
    "one; missing identifiers remain unknown.",
    "Agent activity is evidence of process, not proof of authorship; human/AI "
    "attribution remains inconclusive.",
]


def _agent_entries(
    universe: _Universe,
    sessions: list[DevelopmentSession],
    affected_paths: set[str],
    relevant_shas: set[str],
) -> tuple[AIContribution, list[EvidenceGap]]:
    entries = [
        _agent_entry_for(session, event, affected_paths, relevant_shas)
        for session, event in _collect_agent_events(universe, sessions)
    ]
    without_model = sum(1 for entry in entries if entry.model_id is None)
    contribution = AIContribution(
        entries=entries,
        agent_identities=sorted({entry.agent_name for entry in entries}),
        model_evidence=_model_evidence(entries),
        entries_without_model=without_model,
        attribution_note=(
            "Observed development activity is supporting evidence only. Directly "
            "observed agent events, user-confirmed agent activity, editor file "
            "activity, git evidence and unobserved agent activity stay separate "
            "categories; no authorship claim is made."
        ),
        limitations=list(_AI_LIMITATIONS),
    )
    return contribution, _ai_gaps(entries, without_model)


# ---------------------------------------------------------------------------
# Test evidence
# ---------------------------------------------------------------------------


def _test_execution_for(
    event: EvidenceEvent,
    session_keys: set[str],
    relevant_shas: set[str],
    relevant_times: list[datetime],
) -> TestExecution | None:
    if event.event_type != EvidenceEventType.TEST_RUN.value:
        return None
    event_session = str(event.session_id)
    commit_sha = (event.commit_sha or "").lower() or None
    in_linked_session = event_session in session_keys
    same_commit = bool(commit_sha and commit_sha in relevant_shas)
    if not in_linked_session and not same_commit:
        return None
    details = event.details or {}
    occurred_at = ensure_utc(event.occurred_at)
    subsequent = (
        any(occurred_at > moment for moment in relevant_times)
        if relevant_times
        else None
    )
    return TestExecution(
        evidence_event_id=event.event_id,
        session_id=event.session_id,
        command_label=details.get("command_label"),
        task_id=details.get("task_id"),
        started_at=_parse_datetime(details.get("started_at")),
        completed_at=_parse_datetime(details.get("completed_at")),
        occurred_at=occurred_at,
        exit_status=details.get("exit_status"),
        success=details.get("success") is True,
        commit_sha=commit_sha,
        git_branch=event.git_branch,
        source=details.get("source"),
        association="same_commit" if same_commit else "linked_session",
        association_certainty="confirmed" if same_commit else "probable",
        subsequent_to_target_commit=subsequent,
    )


TEST_EVIDENCE_NOTES = [
    "Test evidence records that a test command ran and its exit status; the "
    "evidence architecture has no mapping from tests to source lines, so a "
    "passing test is not treated as bug coverage.",
    "Related test executions are evidence of test activity in linked sessions "
    "or referencing the relevant commit; coverage remains unknown.",
]


def _test_evidence(
    universe: _Universe,
    sessions: list[DevelopmentSession],
    relevant_shas: set[str],
    relevant_commit_times: list[datetime],
) -> tuple[TestEvidence, list[EvidenceGap]]:
    session_keys = {str(session.id) for session in sessions}
    executions = [
        execution
        for event in universe.events
        if (
            execution := _test_execution_for(
                event, session_keys, relevant_shas, relevant_commit_times
            )
        )
        is not None
    ]
    executions.sort(key=lambda item: (item.occurred_at, item.evidence_event_id))
    evidence = TestEvidence(
        executions=executions,
        missing_test_evidence=not executions,
        notes=list(TEST_EVIDENCE_NOTES),
    )
    gaps: list[EvidenceGap] = []
    if not executions:
        gaps.append(
            EvidenceGap(
                code="missing_test_evidence",
                message=(
                    "No test execution evidence was recorded for the related "
                    "sessions or commits; whether the bug was covered by tests "
                    "is unknown"
                ),
            )
        )
    return evidence, gaps


# ---------------------------------------------------------------------------
# Review and verification evidence
# ---------------------------------------------------------------------------


def _add_artifact_basis(
    basis_map: dict[str, list[str]], artifact_id: Any, basis: str
) -> None:
    key = str(artifact_id)
    existing = basis_map.setdefault(key, [])
    if basis not in existing:
        existing.append(basis)


def _related_passports(
    db: DbSession, user: User, session_keys: set[str]
) -> list[DevelopmentPassportRef]:
    passports = db.scalars(
        select(DevelopmentPassport).where(DevelopmentPassport.owner_id == user.id)
    ).all()
    refs: list[DevelopmentPassportRef] = []
    for passport in sorted(passports, key=lambda item: str(item.id)):
        if not (session_keys & set(passport.session_ids or [])):
            continue
        refs.append(
            DevelopmentPassportRef(
                development_passport_id=passport.id,
                passport_id=passport.passport_id,
                title=passport.title,
                submitted_at=(
                    ensure_utc(passport.submitted_at) if passport.submitted_at else None
                ),
                artifact_id=passport.artifact_id,
                session_ids=list(passport.session_ids or []),
            )
        )
    return refs


def _artifact_basis_map(
    db: DbSession,
    user: User,
    related_events: list[EvidenceEvent],
    passport_refs: list[DevelopmentPassportRef],
) -> dict[str, list[str]]:
    basis_map: dict[str, list[str]] = {}
    for event in related_events:
        if event.artifact_id is not None:
            _add_artifact_basis(
                basis_map, event.artifact_id, "evidence_event_artifact_id"
            )
    content_hashes = {
        event.content_sha256 for event in related_events if event.content_sha256
    }
    if content_hashes:
        artifacts = db.scalars(
            select(CodeArtifact).where(
                CodeArtifact.owner_id == user.id,
                CodeArtifact.content_hash.in_(content_hashes),
            )
        ).all()
        for artifact in artifacts:
            _add_artifact_basis(basis_map, artifact.id, "content_hash_match")
    for ref in passport_refs:
        if ref.artifact_id is not None:
            _add_artifact_basis(
                basis_map, ref.artifact_id, "development_passport_artifact"
            )
    return basis_map


def _review_decisions(db: DbSession, artifact_id: Any) -> list[ReviewDecisionRecord]:
    rows = db.scalars(
        select(ApprovalAuditLog)
        .where(ApprovalAuditLog.artifact_id == artifact_id)
        .order_by(ApprovalAuditLog.created_at.asc(), ApprovalAuditLog.id)
    ).all()
    records: list[ReviewDecisionRecord] = []
    for row in rows:
        reviewer = db.get(User, row.reviewer_id)
        records.append(
            ReviewDecisionRecord(
                audit_id=row.id,
                decision=row.decision,
                reviewer_id=row.reviewer_id,
                reviewer_username=reviewer.username if reviewer else None,
                reason=row.reason,
                created_at=ensure_utc(row.created_at),
            )
        )
    return records


def _attestation_rows(db: DbSession, artifact_id: Any) -> list[Attestation]:
    return list(
        db.scalars(
            select(Attestation)
            .where(Attestation.artifact_id == artifact_id)
            .order_by(Attestation.created_at.asc(), Attestation.id)
        ).all()
    )


def _attestation_records(rows: list[Attestation]) -> list[AttestationRecord]:
    return [
        AttestationRecord(
            attestation_id=row.id,
            created_at=ensure_utc(row.created_at),
            rekor_status=row.rekor_status,
            rekor_verified=bool(row.rekor_verified),
            rekor_uuid=row.rekor_uuid,
        )
        for row in rows
    ]


def _artifact_statuses(
    artifact: CodeArtifact,
    decisions: list[ReviewDecisionRecord],
    attestation_rows: list[Attestation],
) -> tuple[str, str, str]:
    if decisions:
        reviewer_status = decisions[-1].decision
    else:
        reviewer_status = (
            artifact.approval_status
            if artifact.approval_status
            in {"pending", "not_required", "approved", "rejected"}
            else "none"
        )
    if not attestation_rows:
        return reviewer_status, "not_attested", "not_attested"
    all_verified = all(row.rekor_verified for row in attestation_rows)
    status = (
        "rekor_inclusion_verified"
        if all_verified
        else attestation_rows[0].rekor_status or "attestation_recorded"
    )
    return reviewer_status, "attested", status


def _artifact_linked_sessions(
    artifact_id: Any,
    passport_refs: list[DevelopmentPassportRef],
    universe: _Universe,
) -> list[str]:
    linked: set[str] = set()
    for ref in passport_refs:
        if ref.artifact_id == artifact_id:
            linked.update(ref.session_ids)
    for event in universe.events:
        if event.artifact_id == artifact_id:
            linked.add(str(event.session_id))
    return sorted(linked)


def _artifact_review_record(
    db: DbSession,
    user: User,
    artifact_key: str,
    link_basis: list[str],
    passport_refs: list[DevelopmentPassportRef],
    universe: _Universe,
) -> ArtifactReviewRecord | None:
    artifact = db.get(CodeArtifact, uuid.UUID(artifact_key))
    if artifact is None or artifact.owner_id != user.id:
        return None
    decisions = _review_decisions(db, artifact.id)
    attestation_rows = _attestation_rows(db, artifact.id)
    reviewer_status, owner_status, verification_status = _artifact_statuses(
        artifact, decisions, attestation_rows
    )
    return ArtifactReviewRecord(
        artifact_id=artifact.id,
        passport_id=artifact.passport_id,
        language=artifact.language,
        content_hash=artifact.content_hash,
        authorship_type=artifact.authorship_type,
        approval_status=artifact.approval_status,
        link_basis=link_basis,
        linked_session_ids=_artifact_linked_sessions(
            artifact.id, passport_refs, universe
        ),
        review_decisions=decisions,
        reviewer_approval_status=reviewer_status,  # type: ignore[arg-type]
        owner_attestation_status=owner_status,  # type: ignore[arg-type]
        attestations=_attestation_records(attestation_rows),
        artifact_verification_status=verification_status,
    )


def _review_evidence(
    db: DbSession,
    user: User,
    universe: _Universe,
    sessions: list[DevelopmentSession],
) -> tuple[ReviewAndVerification, list[EvidenceGap]]:
    session_keys = {str(session.id) for session in sessions}
    related_events = [
        event for event in universe.events if str(event.session_id) in session_keys
    ]
    passport_refs = _related_passports(db, user, session_keys)
    basis_map = _artifact_basis_map(db, user, related_events, passport_refs)
    records = [
        record
        for artifact_key, link_basis in basis_map.items()
        if (
            record := _artifact_review_record(
                db, user, artifact_key, link_basis, passport_refs, universe
            )
        )
        is not None
    ]
    gaps: list[EvidenceGap] = []
    limitations: list[str] = []
    if not records and not passport_refs:
        gaps.append(
            EvidenceGap(
                code="missing_review_evidence",
                message=(
                    "No review artifact or development passport is linked to the "
                    "related sessions"
                ),
            )
        )
        limitations.append(
            "No reviewer decision or owner attestation exists for the related "
            "evidence because no artifact is linked to it."
        )
    else:
        limitations.append(
            "Investigation results are scoped to evidence owned by the requesting "
            "account; reviewer decisions and owner attestations stay separate and "
            "are read from the existing review workflow records only."
        )
    if any(record.owner_attestation_status == "not_attested" for record in records):
        gaps.append(
            EvidenceGap(
                code="missing_owner_attestation",
                message=(
                    "A linked artifact has no owner attestation recorded; artifact "
                    "verification status remains not attested"
                ),
            )
        )
    return (
        ReviewAndVerification(
            artifacts=records,
            development_passports=passport_refs,
            limitations=limitations,
        ),
        gaps,
    )


# ---------------------------------------------------------------------------
# Investigation graph
# ---------------------------------------------------------------------------

_CONFIRMED_FILE_BASES = {
    "commit_changed_paths",
    "commit_changed_path_path_match",
    "regression_range_commit_changed_paths",
    "input_file_path",
    "path_reported_in_input",
    "explicit_file_path",
}


def _file_node_certainty(affected: AffectedFile) -> str:
    if any(basis in _CONFIRMED_FILE_BASES for basis in affected.matched_by):
        return "confirmed"
    return "probable"


class _GraphBuilder:
    def __init__(
        self,
        investigation_id: str,
        investigation_type: str,
        repository_identifier: str | None,
    ) -> None:
        self.nodes: dict[str, GraphNode] = {}
        self.edges: list[GraphEdge] = []
        self._edge_keys: set[tuple[str, str, str]] = set()
        self.investigation_node = f"investigation:{investigation_id}"
        self.add_node(
            GraphNode(
                node_id=self.investigation_node,
                kind="investigation",
                label=f"Investigation ({investigation_type})",
                attributes={
                    "investigation_type": investigation_type,
                    "repository_identifier": repository_identifier,
                },
                navigation={"investigation_id": investigation_id},
            )
        )

    def add_node(self, node: GraphNode) -> None:
        if node.node_id not in self.nodes:
            self.nodes[node.node_id] = node

    def add_edge(
        self,
        source: str,
        target: str,
        relationship: str,
        certainty: str,
        basis: str,
        event_ids: list[str] | None = None,
        establishes: str | None = None,
    ) -> None:
        key = (source, target, relationship)
        if key in self._edge_keys:
            return
        self._edge_keys.add(key)
        self.edges.append(
            GraphEdge(
                source=source,
                target=target,
                relationship=relationship,
                certainty=certainty,  # type: ignore[arg-type]
                basis=basis,
                establishes=establishes,
                evidence_event_ids=event_ids or [],
            )
        )

    def add_relevant_commits(self, relevant: list[RelevantCommit]) -> None:
        for commit in relevant:
            node_id = f"commit:{commit.commit_sha}"
            certainty = (
                commit.certainty
                if commit.certainty in {"confirmed", "probable"}
                else "unknown"
            )
            self.add_node(
                GraphNode(
                    node_id=node_id,
                    kind="git_commit",
                    label=commit.short_sha,
                    certainty=certainty,  # type: ignore[arg-type]
                    attributes={
                        "relation": commit.relation,
                        "evidence_status": commit.evidence_status,
                        "basis": commit.basis,
                        "git_branch": commit.git_branch,
                        "occurred_at": (
                            commit.occurred_at.isoformat()
                            if commit.occurred_at
                            else None
                        ),
                        "changed_paths_count": len(commit.changed_paths),
                    },
                    navigation={
                        "commit_sha": commit.commit_sha,
                        "evidence_event_ids": commit.evidence_event_ids,
                        "parent_reference_child_shas": commit.parent_reference_child_shas,
                        "session_ids": commit.session_ids,
                    },
                )
            )
            self.add_edge(
                self.investigation_node,
                node_id,
                "investigates_commit",
                commit.certainty,
                commit.basis,
                commit.evidence_event_ids,
            )

    def add_affected_files(self, affected: dict[str, AffectedFile]) -> None:
        for path, item in sorted(affected.items()):
            node_id = f"file:{path}"
            certainty = _file_node_certainty(item)
            self.add_node(
                GraphNode(
                    node_id=node_id,
                    kind="changed_file",
                    label=path,
                    certainty=certainty,  # type: ignore[arg-type]
                    attributes={
                        "change_types": item.change_types,
                        "matched_by": item.matched_by,
                    },
                    navigation={
                        "path": path,
                        "evidence_event_ids": item.evidence_event_ids,
                        "commit_shas": item.commit_shas,
                    },
                )
            )
            self.add_edge(
                self.investigation_node,
                node_id,
                "investigates_file",
                certainty,
                ",".join(item.matched_by) or "input",
                item.evidence_event_ids,
            )

    def add_code_changes(self, code_changes: list[CodeChangeRegion]) -> None:
        for region in code_changes:
            commit_node = f"commit:{region.commit_sha}"
            file_node = f"file:{region.path}"
            if commit_node in self.nodes and file_node in self.nodes:
                self.add_edge(
                    commit_node,
                    file_node,
                    "changes_file",
                    region.certainty,
                    region.basis,
                    region.evidence_event_ids,
                )

    def _add_session_events(
        self, session_node: str, session_id: str, refs: list[SessionEvidenceRef]
    ) -> None:
        for ref in refs:
            event_node = f"event:{ref.event_id}"
            self.add_node(
                GraphNode(
                    node_id=event_node,
                    kind="evidence_event",
                    label=f"{ref.event_type} {ref.event_id}",
                    certainty="confirmed",
                    attributes={
                        "event_type": ref.event_type,
                        "occurred_at": ref.occurred_at.isoformat(),
                        "commit_sha": ref.commit_sha,
                        "relative_path": ref.relative_path,
                    },
                    navigation={
                        "event_id": ref.event_id,
                        "session_id": session_id,
                        "api_path": f"/api/development-sessions/{session_id}/evidence",
                    },
                )
            )
            self.add_edge(
                session_node,
                event_node,
                "contains_event",
                "confirmed",
                "evidence_event_session_id",
                [ref.event_id],
            )
            if ref.commit_sha and f"commit:{ref.commit_sha}" in self.nodes:
                self.add_edge(
                    event_node,
                    f"commit:{ref.commit_sha}",
                    "records_commit",
                    "confirmed",
                    "evidence_commit_reference",
                    [ref.event_id],
                )

    def add_sessions(self, origin: DevelopmentOrigin) -> None:
        for item in origin.sessions:
            session_id = str(item.session.id)
            session_node = f"session:{session_id}"
            self.add_node(
                GraphNode(
                    node_id=session_node,
                    kind="development_session",
                    label=(
                        f"Session {session_id[:8]} "
                        f"({item.session.repository_identifier})"
                    ),
                    certainty=item.certainty,
                    attributes={
                        "repository_identifier": item.session.repository_identifier,
                        "git_branch": item.session.git_branch,
                        "status": item.session.status,
                        "started_at": ensure_utc(item.session.started_at).isoformat(),
                        "ended_at": (
                            ensure_utc(item.session.ended_at).isoformat()
                            if item.session.ended_at
                            else None
                        ),
                        "integrity_status": item.integrity_status,
                        "file_activity_confirmed": item.file_activity_confirmed,
                        "code_introduction_established": False,
                    },
                    navigation={
                        "session_id": session_id,
                        "api_path": f"/api/development-sessions/{session_id}",
                        "evidence_api_path": (
                            f"/api/development-sessions/{session_id}/evidence"
                        ),
                    },
                )
            )
            for basis in item.correlation_basis:
                commit_node = f"commit:{basis.commit_sha}" if basis.commit_sha else ""
                if commit_node in self.nodes:
                    self.add_edge(
                        commit_node,
                        session_node,
                        "linked_to_session",
                        basis.certainty,
                        basis.basis,
                        basis.evidence_event_ids,
                        establishes=basis.establishes,
                    )
            self._add_session_events(session_node, session_id, item.evidence)

    def _add_model_node(self, model_id: str) -> str:
        model_node = f"model:{model_id}"
        self.add_node(
            GraphNode(
                node_id=model_node,
                kind="model_metadata",
                label=model_id,
                certainty="confirmed",
                attributes={"identification_provenance": "reported_in_agent_event"},
                navigation={"model_id": model_id},
            )
        )
        return model_node

    def _add_agent_entry(self, entry: AIContributionEntry, universe: _Universe) -> None:
        agent_node = f"agent:{entry.agent_name}"
        self.add_node(
            GraphNode(
                node_id=agent_node,
                kind="agent_identity",
                label=entry.agent_name,
                certainty="confirmed" if entry.directly_observed else "probable",
                attributes={
                    "classifications": [entry.classification],
                    "user_confirmed": entry.user_confirmed,
                    "directly_observed": entry.directly_observed,
                },
                navigation={"agent_name": entry.agent_name},
            )
        )
        event_node = f"event:{entry.evidence_event_id}"
        self.add_node(
            GraphNode(
                node_id=event_node,
                kind="evidence_event",
                label=f"agent_activity {entry.evidence_event_id}",
                certainty="confirmed",
                attributes={
                    "event_type": "agent_activity",
                    "agent_name": entry.agent_name,
                    "classification": entry.classification,
                    "event_kind": entry.event_kind,
                    "model_id": entry.model_id,
                    "occurred_at": entry.occurred_at.isoformat(),
                },
                navigation={
                    "event_id": entry.evidence_event_id,
                    "session_id": str(entry.session_id),
                    "api_path": (
                        f"/api/development-sessions/{entry.session_id}/evidence"
                    ),
                },
            )
        )
        session_node = f"session:{entry.session_id}"
        if session_node in self.nodes:
            self.add_edge(
                session_node,
                agent_node,
                "contains_agent_activity",
                entry.link_certainty,
                entry.link_basis,
                [entry.evidence_event_id],
            )
            self.add_edge(
                session_node,
                event_node,
                "contains_event",
                "confirmed",
                "evidence_event_session_id",
                [entry.evidence_event_id],
            )
        self.add_edge(
            event_node,
            agent_node,
            "records_agent_identity",
            "confirmed",
            "agent_activity_details",
            [entry.evidence_event_id],
        )
        self._link_agent_commit_edge(entry, event_node, universe)
        if entry.model_id:
            model_node = self._add_model_node(entry.model_id)
            self.add_edge(
                agent_node,
                model_node,
                "reports_model",
                "confirmed",
                "agent_event_model_id",
                [entry.evidence_event_id],
            )

    def _link_agent_commit_edge(
        self, entry: AIContributionEntry, event_node: str, universe: _Universe
    ) -> None:
        event = universe.events_by_id.get(entry.evidence_event_id)
        sha = (event.commit_sha or "").lower() if event else ""
        if sha and f"commit:{sha}" in self.nodes:
            self.add_edge(
                f"commit:{sha}",
                event_node,
                "referenced_by_agent_activity",
                "confirmed",
                "agent_event_commit_reference",
                [entry.evidence_event_id],
            )

    def add_agents(self, ai: AIContribution, universe: _Universe) -> None:
        for entry in ai.entries:
            self._add_agent_entry(entry, universe)
        for model in ai.model_evidence:
            model_node = self._add_model_node(model.model_id)
            for event_id in model.evidence_event_ids:
                self.add_edge(
                    f"event:{event_id}",
                    model_node,
                    "reports_model",
                    "confirmed",
                    "agent_event_model_id",
                    [event_id],
                )

    def add_tests(self, tests: TestEvidence) -> None:
        for execution in tests.executions:
            test_node = f"test:{execution.evidence_event_id}"
            self.add_node(
                GraphNode(
                    node_id=test_node,
                    kind="test_execution",
                    label=(
                        "Test: "
                        f"{execution.command_label or execution.evidence_event_id}"
                    ),
                    certainty=execution.association_certainty,
                    attributes={
                        "command_label": execution.command_label,
                        "exit_status": execution.exit_status,
                        "success": execution.success,
                        "commit_sha": execution.commit_sha,
                        "occurred_at": execution.occurred_at.isoformat(),
                        "association": execution.association,
                        "coverage_certainty": "unknown",
                    },
                    navigation={
                        "event_id": execution.evidence_event_id,
                        "session_id": str(execution.session_id),
                        "api_path": (
                            f"/api/development-sessions/{execution.session_id}/evidence"
                        ),
                    },
                )
            )
            session_node = f"session:{execution.session_id}"
            if session_node in self.nodes:
                self.add_edge(
                    session_node,
                    test_node,
                    "contains_test_execution",
                    "confirmed",
                    "test_run_event_session",
                    [execution.evidence_event_id],
                )
            commit_node = (
                f"commit:{execution.commit_sha}" if execution.commit_sha else ""
            )
            if commit_node in self.nodes:
                self.add_edge(
                    commit_node,
                    test_node,
                    "test_references_commit",
                    execution.association_certainty,
                    "test_run_commit_reference",
                    [execution.evidence_event_id],
                )

    def _add_decision_edge(
        self,
        artifact_node: str,
        artifact: ArtifactReviewRecord,
        decision: ReviewDecisionRecord,
    ) -> None:
        decision_node = f"review:{decision.audit_id}"
        self.add_node(
            GraphNode(
                node_id=decision_node,
                kind="reviewer_decision",
                label=(
                    f"Review {decision.decision} by "
                    f"{decision.reviewer_username or decision.reviewer_id}"
                ),
                certainty="confirmed",
                attributes={
                    "decision": decision.decision,
                    "reviewer_username": decision.reviewer_username,
                    "reason": decision.reason,
                    "created_at": decision.created_at.isoformat(),
                },
                navigation={
                    "audit_id": str(decision.audit_id),
                    "artifact_id": str(artifact.artifact_id),
                },
            )
        )
        self.add_edge(
            artifact_node,
            decision_node,
            "reviewed_by",
            "confirmed",
            "approval_audit_log",
        )

    def _add_attestation_edge(
        self,
        artifact_node: str,
        artifact: ArtifactReviewRecord,
        attestation: AttestationRecord,
    ) -> None:
        attestation_node = f"attestation:{attestation.attestation_id}"
        self.add_node(
            GraphNode(
                node_id=attestation_node,
                kind="owner_attestation",
                label=f"Owner attestation ({attestation.rekor_status})",
                certainty="confirmed",
                attributes={
                    "rekor_status": attestation.rekor_status,
                    "rekor_verified": attestation.rekor_verified,
                    "created_at": attestation.created_at.isoformat(),
                },
                navigation={
                    "attestation_id": str(attestation.attestation_id),
                    "artifact_id": str(artifact.artifact_id),
                },
            )
        )
        self.add_edge(
            artifact_node,
            attestation_node,
            "attested_by_owner",
            "confirmed",
            "attestation_record",
        )

    def _artifact_session_basis(
        self,
        artifact: ArtifactReviewRecord,
        session_id: str,
        review: ReviewAndVerification,
    ) -> str:
        for ref in review.development_passports:
            if (
                ref.artifact_id == artifact.artifact_id
                and session_id in ref.session_ids
            ):
                return "development_passport_session_ids"
        return "evidence_event_artifact_id"

    def add_review(
        self,
        review: ReviewAndVerification,
        origin: DevelopmentOrigin,
        universe: _Universe,
    ) -> None:
        session_ids = {str(item.session.id) for item in origin.sessions}
        for artifact in review.artifacts:
            artifact_node = f"artifact:{artifact.artifact_id}"
            self.add_node(
                GraphNode(
                    node_id=artifact_node,
                    kind="code_artifact",
                    label=f"Artifact {artifact.passport_id}",
                    certainty="confirmed",
                    attributes={
                        "approval_status": artifact.approval_status,
                        "authorship_type": artifact.authorship_type,
                        "content_hash": artifact.content_hash,
                    },
                    navigation={
                        "artifact_id": str(artifact.artifact_id),
                        "passport_id": artifact.passport_id,
                    },
                )
            )
            for session_id in artifact.linked_session_ids:
                if session_id not in session_ids:
                    continue
                basis = self._artifact_session_basis(artifact, session_id, review)
                event_ids = [
                    event.event_id
                    for event in universe.events
                    if event.artifact_id == artifact.artifact_id
                    and str(event.session_id) == session_id
                ]
                self.add_edge(
                    f"session:{session_id}",
                    artifact_node,
                    "linked_artifact",
                    "confirmed",
                    basis,
                    event_ids,
                )
            for decision in artifact.review_decisions:
                self._add_decision_edge(artifact_node, artifact, decision)
            for attestation in artifact.attestations:
                self._add_attestation_edge(artifact_node, artifact, attestation)
        for passport in review.development_passports:
            self._add_passport_edge(passport, session_ids)

    def _add_passport_edge(
        self, passport: DevelopmentPassportRef, session_ids: set[str]
    ) -> None:
        passport_node = f"passport:{passport.development_passport_id}"
        self.add_node(
            GraphNode(
                node_id=passport_node,
                kind="development_passport",
                label=f"Development passport {passport.passport_id}",
                certainty="confirmed",
                attributes={
                    "title": passport.title,
                    "submitted_at": (
                        passport.submitted_at.isoformat()
                        if passport.submitted_at
                        else None
                    ),
                },
                navigation={
                    "development_passport_id": str(passport.development_passport_id),
                    "passport_id": passport.passport_id,
                    "artifact_id": (
                        str(passport.artifact_id) if passport.artifact_id else None
                    ),
                },
            )
        )
        for session_id in passport.session_ids:
            if session_id in session_ids:
                self.add_edge(
                    f"session:{session_id}",
                    passport_node,
                    "covered_by_passport",
                    "confirmed",
                    "development_passport_session_ids",
                )
        artifact_node = (
            f"artifact:{passport.artifact_id}" if passport.artifact_id else ""
        )
        if artifact_node in self.nodes:
            self.add_edge(
                passport_node,
                artifact_node,
                "submitted_as_artifact",
                "confirmed",
                "development_passport_artifact_id",
            )

    def build(self) -> InvestigationGraph:
        return InvestigationGraph(
            nodes=list(self.nodes.values()),
            edges=self.edges,
            reused_evidence_identifiers=[
                "evidence_event.event_id",
                "development_session.id",
                "git commit SHA (commit_sha / parent_sha)",
                "code_artifact.id / passport_id",
                "approval_audit_log.id",
                "attestation.id",
                "development_passport.id / passport_id",
            ],
            notes=[
                "The graph reuses the existing evidence identifiers (event IDs, "
                "session IDs, commit SHAs, artifact and passport IDs) so it joins "
                "the existing evidence structures directly; no separate graph "
                "engine or stored graph is created.",
                "Artifact-to-session edges are created only from recorded "
                "development passport session lists or evidence events linked "
                "through artifact_id; unrelated sessions are never connected.",
                "Every node carries navigation metadata pointing at the underlying "
                "evidence record; edge certainty and basis state how the "
                "relationship was established.",
            ],
        )


def _build_graph(
    investigation_id: str,
    payload: InvestigationCreate,
    res: _Resolution,
    relevant: list[RelevantCommit],
    origin: DevelopmentOrigin,
    code_changes: list[CodeChangeRegion],
    ai: AIContribution,
    tests: TestEvidence,
    review: ReviewAndVerification,
    universe: _Universe,
) -> InvestigationGraph:
    builder = _GraphBuilder(
        investigation_id, payload.investigation_type, payload.repository_identifier
    )
    builder.add_relevant_commits(relevant)
    builder.add_affected_files(res.matches.affected)
    builder.add_code_changes(code_changes)
    builder.add_sessions(origin)
    builder.add_agents(ai, universe)
    builder.add_tests(tests)
    builder.add_review(review, origin, universe)
    return builder.build()


# ---------------------------------------------------------------------------
# Conclusion
# ---------------------------------------------------------------------------


def _finding_from_commit(commit: RelevantCommit) -> Finding | None:
    if commit.certainty == "confirmed" and commit.evidence_event_ids:
        changed = ", ".join(item.path for item in commit.changed_paths[:8])
        statement = f"Commit {commit.short_sha} is recorded in evidence"
        if changed:
            statement += f" and changed: {changed}"
        refs = [
            EvidenceRef(
                kind="evidence_event",
                id=event_id,
                detail=f"commit evidence for {commit.short_sha}",
            )
            for event_id in commit.evidence_event_ids
        ][:10]
        return Finding(
            statement=statement,
            certainty="confirmed",
            basis=commit.basis,
            evidence_refs=refs,
        )
    if commit.certainty == "confirmed":
        return Finding(
            statement=f"Commit {commit.short_sha} is referenced by recorded evidence",
            certainty="confirmed",
            basis=commit.basis,
            evidence_refs=[EvidenceRef(kind="git_commit", id=commit.commit_sha)],
        )
    if commit.certainty == "probable":
        return Finding(
            statement=(
                f"Commit {commit.short_sha} is potentially related ({commit.relation})"
            ),
            certainty="probable",
            basis=commit.basis,
            evidence_refs=[EvidenceRef(kind="git_commit", id=commit.commit_sha)],
        )
    return None


def _commit_findings(
    relevant: list[RelevantCommit], confirmed: list[Finding], probable: list[Finding]
) -> None:
    for commit in relevant:
        finding = _finding_from_commit(commit)
        if finding is None:
            continue
        if finding.certainty == "confirmed":
            confirmed.append(finding)
        else:
            probable.append(finding)


def _session_findings(
    origin: DevelopmentOrigin, confirmed: list[Finding], probable: list[Finding]
) -> None:
    for item in origin.sessions:
        sid = str(item.session.id)[:8]
        basis_names = ", ".join(basis.basis for basis in item.correlation_basis)
        if item.certainty == "confirmed":
            confirmed.append(
                Finding(
                    statement=(
                        f"Development session {sid} is linked to relevant commit "
                        f"evidence through recorded commit evidence ({basis_names}); "
                        "this does not establish that the session introduced a bug"
                    ),
                    certainty="confirmed",
                    basis=basis_names,
                    evidence_refs=[
                        EvidenceRef(
                            kind="development_session",
                            id=str(item.session.id),
                            detail=item.session.repository_identifier,
                        ),
                        *[
                            EvidenceRef(kind="evidence_event", id=event_id)
                            for basis in item.correlation_basis
                            for event_id in basis.evidence_event_ids
                        ],
                    ][:10],
                )
            )
        else:
            probable.append(
                Finding(
                    statement=(
                        f"Development session {sid} is a probable origin candidate "
                        f"only: linked through {basis_names}; file activity or "
                        "ancestry does not establish that the session introduced "
                        "the problematic code"
                    ),
                    certainty="probable",
                    basis=basis_names,
                    evidence_refs=[
                        EvidenceRef(
                            kind="development_session",
                            id=str(item.session.id),
                        )
                    ],
                )
            )
        for basis in item.correlation_basis:
            if basis.establishes == "file_activity" and basis.certainty == "confirmed":
                confirmed.append(
                    Finding(
                        statement=(
                            f"Development session {sid} recorded confirmed file "
                            f"activity ({basis.description}); file activity does "
                            "not establish code introduction"
                        ),
                        certainty="confirmed",
                        basis=basis.basis,
                        evidence_refs=[
                            EvidenceRef(kind="evidence_event", id=event_id)
                            for event_id in basis.evidence_event_ids
                        ][:10],
                    )
                )


def _agent_findings(
    ai: AIContribution, confirmed: list[Finding], probable: list[Finding]
) -> None:
    for entry in ai.entries:
        if entry.directly_observed:
            category = "directly observed agent activity"
        elif entry.user_confirmed:
            category = "user-confirmed agent activity"
        else:
            category = f"agent activity classified {entry.classification}"
        statement = (
            f"Agent '{entry.agent_name}' recorded {category} "
            f"({entry.event_kind}) in session {str(entry.session_id)[:8]}"
        )
        if entry.model_id:
            statement += f"; reported model {entry.model_id}"
        finding = Finding(
            statement=statement,
            certainty=entry.link_certainty,
            basis=entry.link_basis,
            evidence_refs=[
                EvidenceRef(
                    kind="evidence_event",
                    id=entry.evidence_event_id,
                    detail="agent_activity",
                )
            ],
        )
        (confirmed if entry.link_certainty == "confirmed" else probable).append(finding)


def _test_findings(
    tests: TestEvidence, confirmed: list[Finding], probable: list[Finding]
) -> None:
    for execution in tests.executions:
        label = execution.command_label or execution.evidence_event_id
        ref = EvidenceRef(
            kind="evidence_event", id=execution.evidence_event_id, detail="test_run"
        )
        if execution.association == "same_commit":
            confirmed.append(
                Finding(
                    statement=(
                        f"Test run '{label}' referenced the relevant commit with "
                        f"exit status {execution.exit_status}"
                    ),
                    certainty="confirmed",
                    basis="test_run_commit_reference",
                    evidence_refs=[ref],
                )
            )
        else:
            probable.append(
                Finding(
                    statement=(
                        f"Test run '{label}' was recorded in a linked development "
                        "session; test coverage of the bug remains unknown"
                    ),
                    certainty="probable",
                    basis="test_run_in_linked_session",
                    evidence_refs=[ref],
                )
            )


def _review_findings(review: ReviewAndVerification, confirmed: list[Finding]) -> None:
    for artifact in review.artifacts:
        for decision in artifact.review_decisions:
            confirmed.append(
                Finding(
                    statement=(
                        f"Artifact {artifact.passport_id} has reviewer decision "
                        f"'{decision.decision}' by "
                        f"{decision.reviewer_username or 'an independent reviewer'}"
                    ),
                    certainty="confirmed",
                    basis="approval_audit_log",
                    evidence_refs=[
                        EvidenceRef(kind="review_decision", id=str(decision.audit_id)),
                        EvidenceRef(kind="artifact", id=str(artifact.artifact_id)),
                    ],
                )
            )
        if artifact.owner_attestation_status == "attested":
            confirmed.append(
                Finding(
                    statement=(
                        f"Artifact {artifact.passport_id} has an owner attestation "
                        "recorded (verification: "
                        f"{artifact.artifact_verification_status})"
                    ),
                    certainty="confirmed",
                    basis="attestation_record",
                    evidence_refs=[
                        EvidenceRef(
                            kind="attestation", id=str(attestation.attestation_id)
                        )
                        for attestation in artifact.attestations
                    ][:10],
                )
            )


def _conclusion_questions(
    payload: InvestigationCreate,
    relevant: list[RelevantCommit],
    origin: DevelopmentOrigin,
    gaps: list[EvidenceGap],
    keywords: list[str],
    explicit_path: str | None,
) -> list[str]:
    questions = [gap.message for gap in gaps]
    if payload.investigation_type == "bug_description":
        if keywords:
            questions.append(
                "Keyword matching identified candidate files and commits from the "
                f"bug description ({', '.join(keywords[:8])}); these are probable "
                "correlations, not an established root cause."
            )
        if explicit_path:
            questions.append(
                "The explicit file path matches recorded evidence, but that does "
                "not establish that the file or its session introduced the bug."
            )
        questions.append(
            "The reported bug cause was not established; the evidence identifies "
            "potential origin records only."
        )
    if any(item.relation == "shared_file" for item in relevant):
        questions.append(
            "Earlier commits touching the same files are listed as potentially "
            "related; their causal relationship to the bug is unknown."
        )
    if payload.investigation_type == "regression":
        questions.append(
            "The regression range is derived from recorded parent links; whether "
            "a commit in the range introduced the defect cannot be confirmed "
            "without diff content."
        )
    if not origin.sessions:
        questions.append(
            "Which development session, if any, produced the relevant change could "
            "not be established from recorded evidence; timestamps alone were not "
            "used for correlation."
        )
    return list(dict.fromkeys(questions))


def _build_conclusion(
    payload: InvestigationCreate,
    relevant: list[RelevantCommit],
    origin: DevelopmentOrigin,
    ai: AIContribution,
    tests: TestEvidence,
    review: ReviewAndVerification,
    gaps: list[EvidenceGap],
    keywords: list[str],
    explicit_path: str | None,
) -> InvestigationConclusion:
    confirmed: list[Finding] = []
    probable: list[Finding] = []
    _commit_findings(relevant, confirmed, probable)
    _session_findings(origin, confirmed, probable)
    _agent_findings(ai, confirmed, probable)
    _test_findings(tests, confirmed, probable)
    _review_findings(review, confirmed)
    questions = _conclusion_questions(
        payload, relevant, origin, gaps, keywords, explicit_path
    )
    return InvestigationConclusion(
        confirmed_findings=confirmed,
        probable_correlations=probable,
        unresolved_questions=questions,
    )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def _overview_summary(
    payload: InvestigationCreate, echo: InvestigationInputEcho
) -> str:
    kind = payload.investigation_type
    if kind == "commit":
        resolved = echo.resolved_commit_sha
        if resolved:
            return f"Commit investigation for {resolved}"
        return f"Commit investigation for {payload.commit_sha} (not found in evidence)"
    if kind == "file":
        return f"File investigation for {payload.file_path}"
    if kind == "regression":
        return (
            f"Regression investigation between "
            f"{echo.resolved_base_commit or payload.base_commit} and "
            f"{echo.resolved_head_commit or payload.head_commit}"
        )
    prefix = (payload.bug_description or "").strip().splitlines()[0][:160]
    return f"Bug description investigation: {prefix}"


def _investigation_id(payload: InvestigationCreate) -> str:
    canonical = json.dumps(
        payload.model_dump(mode="json"), sort_keys=True, separators=(",", ":")
    )
    return "INV-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]


def _origin_gaps(origin: DevelopmentOrigin) -> list[EvidenceGap]:
    if not origin.sessions:
        return [
            EvidenceGap(
                code="missing_session_linkage",
                message=(
                    "No development session is linked to the relevant changes "
                    "through recorded commit or file-activity evidence"
                ),
            )
        ]
    gaps = [
        EvidenceGap(
            code="code_introduction_unavailable",
            message=(
                "Line-level code-introduction evidence is unavailable: recorded "
                "evidence stores changed file paths and commit references without "
                "diffs, so no session is confirmed as the session that introduced "
                "the bug or specific code"
            ),
        )
    ]
    if not any(item.certainty == "confirmed" for item in origin.sessions):
        gaps.append(
            EvidenceGap(
                code="probable_origin_only",
                message=(
                    "Related sessions are probable origin candidates linked through "
                    "file activity or ancestry; no direct recorded commit-to-session "
                    "relationship confirms an originating session"
                ),
            )
        )
    return gaps


def _dedupe_gaps(gaps: list[EvidenceGap]) -> list[EvidenceGap]:
    seen: set[tuple[str, str]] = set()
    out: list[EvidenceGap] = []
    for gap in gaps:
        key = (gap.code, gap.message)
        if key in seen:
            continue
        seen.add(key)
        out.append(gap)
    return out


def run_investigation(
    db: DbSession, user: User, payload: InvestigationCreate
) -> InvestigationResult:
    """Resolve and correlate an investigation request for one account.

    Evidence access is scoped to the authenticated account's own sessions and
    artifacts, so an investigation can never reveal another account's evidence
    and cannot bypass the existing RBAC model.
    """
    universe = _build_universe(db, user, payload.repository_identifier)
    res, relevant = _resolve_input(universe, payload)
    gaps = list(res.gaps)
    relevant_shas = {commit.commit_sha for commit in relevant}
    code_changes, code_limitations = _code_changes(relevant, res)
    affected_paths = set(res.matches.affected)

    origin = _build_origin(
        universe, res.session_links, res.session_commits, relevant_shas, affected_paths
    )
    gaps.extend(_origin_gaps(origin))
    if not code_changes and any(
        commit.relation in {"requested", "regression_range"}
        and commit.certainty != "unknown"
        for commit in relevant
    ):
        gaps.append(
            EvidenceGap(
                code="no_recorded_code_changes",
                message=(
                    "No recorded commit changed-path evidence is available for the "
                    "resolved commit(s)"
                ),
            )
        )

    ai, ai_gaps = _agent_entries(
        universe,
        [item.session for item in origin.sessions],
        affected_paths,
        relevant_shas,
    )
    gaps.extend(ai_gaps)
    tests, test_gaps = _test_evidence(
        universe,
        [item.session for item in origin.sessions],
        relevant_shas,
        sorted(
            commit.occurred_at
            for commit in relevant
            if commit.occurred_at is not None and commit.relation != "shared_file"
        ),
    )
    gaps.extend(test_gaps)
    review, review_gaps = _review_evidence(
        db, user, universe, [item.session for item in origin.sessions]
    )
    gaps.extend(review_gaps)
    gaps.append(
        EvidenceGap(
            code="diff_content_unavailable",
            message=(
                "Code-region investigation is incomplete: source diffs are not "
                "stored in the evidence architecture and there is no repository "
                "checkout, so changed files and change types are reported as a "
                "path-only fallback without line-level code regions"
            ),
            severity="info",
        )
    )

    overview = InvestigationOverview(
        input_summary=_overview_summary(payload, res.echo),
        repository_identifiers=sorted(
            {
                item.session.repository_identifier
                for item in origin.sessions
                if item.session.repository_identifier
            }
            | {
                repository
                for commit in relevant
                for repository in commit.repository_identifiers
            }
        ),
        affected_files=sorted(
            res.matches.affected.values(), key=lambda item: item.path
        ),
        relevant_commits=relevant,
        regression_range_complete=res.regression_range_complete,
        regression_incomplete_reasons=res.regression_incomplete_reasons,
    )
    investigation_id = _investigation_id(payload)
    explicit_path = (
        payload.file_path if payload.investigation_type == "bug_description" else None
    )
    conclusion = _build_conclusion(
        payload, relevant, origin, ai, tests, review, gaps, res.keywords, explicit_path
    )
    graph = _build_graph(
        investigation_id,
        payload,
        res,
        relevant,
        origin,
        code_changes,
        ai,
        tests,
        review,
        universe,
    )
    return InvestigationResult(
        investigation_id=investigation_id,
        generated_at=datetime.now(timezone.utc),
        input=res.echo,
        overview=overview,
        code_changes=code_changes,
        code_change_limitations=code_limitations,
        development_origin=origin,
        ai_contribution=ai,
        tests=tests,
        review=review,
        evidence_gaps=_dedupe_gaps(gaps),
        conclusion=conclusion,
        graph=graph,
    )
