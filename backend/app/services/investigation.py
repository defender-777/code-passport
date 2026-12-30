"""Deterministic bug-to-origin investigation over recorded evidence.

The engine resolves an investigation input (commit SHA, file path, bug
description or regression range) into the evidence already recorded by the
Code Passport development-session pipeline and correlates it:

* relevant commits and their recorded changed paths,
* the development sessions linked to those commits through explicit evidence
  fields (commit_sha, session start/end commit, parent chain) — never through
  timestamp proximity,
* recorded agent-activity events with their classification, model metadata and
  provenance kept as separate categories,
* test execution evidence, without claiming bug coverage,
* linked artifacts, reviewer decisions, owner attestations and verification,
* an investigation graph built on the existing evidence identifiers.

Every correlation carries a certainty (confirmed / probable / unknown) and a
basis. Missing evidence is reported explicitly as an evidence gap. The engine
never fabricates a root cause, a model identifier or agent activity.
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
    AIContributionEntry as _AIEntry,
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
    ValidationIssue,
)
from app.services.evidence_chain import ensure_utc
from app.services.evidence_correlation import analyze_session

_OPERATION_TYPES = {EvidenceEventType.TEST_RUN, EvidenceEventType.BUILD_RUN}
_FILE_ACTIVITY_TYPES = {
    EvidenceEventType.FILE_CREATED,
    EvidenceEventType.FILE_MODIFIED,
    EvidenceEventType.FILE_DELETED,
    EvidenceEventType.FILE_RENAMED,
}
_PATH_TOKEN_RE = re.compile(
    r"(?<![\w./-])((?:[\w.-]+/)*[\w.-]+\.(?:py|pyi|ts|tsx|js|jsx|mjs|cjs|java|kt|"
    r"go|rs|c|h|cc|cpp|hpp|cs|rb|php|swift|scala|sql|sh|yml|yaml|json|toml|md))"
)
_WORD_RE = re.compile(r"[A-Za-z0-9_]+")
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
    "line",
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


# ---------------------------------------------------------------------------
# Evidence universe
# ---------------------------------------------------------------------------


@dataclass
class _Universe:
    sessions: list[DevelopmentSession]
    sessions_by_id: dict[str, DevelopmentSession]
    events: list[EvidenceEvent]
    events_by_session: dict[str, list[EvidenceEvent]]
    commit_events: dict[str, list[EvidenceEvent]]
    events_by_commit: dict[str, list[EvidenceEvent]]
    changed_paths_by_commit: dict[str, list[CommitChangedPath]]
    parent_map: dict[str, list[str]]
    known_shas: set[str]
    rename_map: dict[str, str]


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


def _build_universe(
    db: DbSession, user: User, repository_identifier: str | None
) -> _Universe:
    session_statement = select(DevelopmentSession).where(
        DevelopmentSession.owner_id == user.id
    )
    if repository_identifier is not None:
        session_statement = session_statement.where(
            DevelopmentSession.repository_identifier == repository_identifier
        )
    sessions = sorted(
        db.scalars(session_statement).all(),
        key=lambda item: (ensure_utc(item.started_at), str(item.id)),
    )
    sessions_by_id = {str(session.id): session for session in sessions}
    events: list[EvidenceEvent] = []
    if sessions_by_id:
        events = sorted(
            db.scalars(
                select(EvidenceEvent).where(
                    EvidenceEvent.session_id.in_([session.id for session in sessions]),
                    EvidenceEvent.owner_id == user.id,
                )
            ).all(),
            key=_event_sort_key,
        )

    events_by_session: dict[str, list[EvidenceEvent]] = {
        key: [] for key in sessions_by_id
    }
    commit_events: dict[str, list[EvidenceEvent]] = {}
    events_by_commit: dict[str, list[EvidenceEvent]] = {}
    changed_paths_by_commit: dict[str, list[CommitChangedPath]] = {}
    parent_map: dict[str, list[str]] = {}
    known_shas: set[str] = set()
    rename_map: dict[str, str] = {}

    for session in sessions:
        for sha in (session.start_commit_sha, session.end_commit_sha):
            if sha:
                known_shas.add(sha.lower())

    for event in events:
        session_key = str(event.session_id)
        events_by_session.setdefault(session_key, []).append(event)
        if event.commit_sha:
            sha = event.commit_sha.lower()
            known_shas.add(sha)
            events_by_commit.setdefault(sha, []).append(event)
        if event.parent_sha:
            known_shas.add(event.parent_sha.lower())
        if (
            event.event_type == EvidenceEventType.COMMIT_CREATED.value
            and event.commit_sha
        ):
            sha = event.commit_sha.lower()
            commit_events.setdefault(sha, []).append(event)
            parents = [parent.lower() for parent in _parent_shas(event)]
            for parent in parents:
                known_shas.add(parent)
            if parents:
                existing = parent_map.setdefault(sha, [])
                for parent in parents:
                    if parent not in existing:
                        existing.append(parent)
            existing_paths = changed_paths_by_commit.setdefault(sha, [])
            seen_path_keys = {
                (item.path, item.change_type, item.previous_path)
                for item in existing_paths
            }
            for item in _commit_changed_paths(event):
                key = (item.path, item.change_type, item.previous_path)
                if key not in seen_path_keys:
                    existing_paths.append(item)
                    seen_path_keys.add(key)
                if item.change_type == "renamed" and item.previous_path:
                    rename_map.setdefault(item.previous_path, item.path)
        elif event.event_type == EvidenceEventType.FILE_RENAMED.value:
            if event.previous_relative_path and event.relative_path:
                rename_map.setdefault(event.previous_relative_path, event.relative_path)
        elif (
            event.event_type == EvidenceEventType.AGENT_ACTIVITY.value and event.details
        ):
            details = event.details
            model_id = details.get("model_id")
            if isinstance(model_id, str) and model_id.strip():
                pass

    for sha in list(parent_map):
        parent_map[sha] = sorted(dict.fromkeys(parent_map[sha]))

    return _Universe(
        sessions=sessions,
        sessions_by_id=sessions_by_id,
        events=events,
        events_by_session=events_by_session,
        commit_events=commit_events,
        events_by_commit=events_by_commit,
        changed_paths_by_commit=changed_paths_by_commit,
        parent_map=parent_map,
        known_shas=known_shas,
        rename_map=rename_map,
    )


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


def _regression_range(
    universe: _Universe, base: str, head: str
) -> tuple[list[str] | None, str | None]:
    """Return commits reachable from head down to (excluding) base.

    The path is taken from recorded parent_sha links only. When no recorded
    ancestry path reaches base, the range cannot be established.
    """
    if base == head:
        return [], None
    came_from: dict[str, str] = {}
    visited: set[str] = {head}
    queue: deque[str] = deque([head])
    while queue:
        current = queue.popleft()
        if current == base:
            break
        for parent in universe.parent_map.get(current, []):
            if parent not in visited:
                visited.add(parent)
                came_from[parent] = current
                queue.append(parent)
    if base not in visited:
        return None, (
            "No recorded parent chain connects head_commit to base_commit; the "
            "regression range could not be established from evidence."
        )
    chain: list[str] = []
    node = base
    while node != head:
        node = came_from[node]
        chain.append(node)
    chain.reverse()
    return chain, None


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


def _extract_path_hints(text: str) -> list[str]:
    hints: list[str] = []
    for match in _PATH_TOKEN_RE.finditer(text or ""):
        candidate = match.group(1)
        while candidate.startswith("/"):
            candidate = candidate[1:]
        if candidate.startswith("./"):
            candidate = candidate[2:]
        if candidate and candidate not in hints:
            hints.append(candidate)
    return hints


def _extract_keywords(texts: list[str], exclude: set[str]) -> list[str]:
    keywords: list[str] = []
    for text in texts:
        if not text:
            continue
        cleaned = _PATH_TOKEN_RE.sub(" ", text)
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


def _path_tokens(path: str) -> set[str]:
    tokens: set[str] = set()
    for raw in _WORD_RE.findall(path):
        for token in _CAMEL_RE.sub(" ", raw).split():
            lowered = token.lower()
            if len(lowered) >= 3 and lowered not in _STOPWORDS:
                tokens.add(lowered)
    return tokens


def _suffix_path_match(candidate: str, known_paths: set[str]) -> str | None:
    """Match an input path hint against recorded paths deterministically."""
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
# Result construction
# ---------------------------------------------------------------------------


@dataclass
class _Match:
    commits: dict[str, dict[str, Any]] = field(default_factory=dict)
    affected: dict[str, AffectedFile] = field(default_factory=dict)
    event_scopes: dict[str, str] = field(default_factory=dict)


def _matching_paths_for_text(
    universe: _Universe, keywords: list[str], path_candidates: list[str]
) -> list[tuple[str, list[str]]]:
    """Deterministically match candidate paths and keyword tokens to recorded
    paths. Returns (path, matched_by) sorted by relevance then path."""
    known_paths: set[str] = set()
    for event in universe.events:
        if event.relative_path and event.relative_path != ".":
            known_paths.add(event.relative_path)
        if event.previous_relative_path:
            known_paths.add(event.previous_relative_path)
    for paths in universe.changed_paths_by_commit.values():
        for item in paths:
            known_paths.add(item.path)
            if item.previous_path:
                known_paths.add(item.previous_path)

    matched: dict[str, list[str]] = {}

    def add(path: str, basis: str) -> None:
        matched.setdefault(path, [])
        if basis not in matched[path]:
            matched[path].append(basis)

    for candidate in path_candidates:
        resolved = _suffix_path_match(candidate, known_paths)
        if resolved:
            add(resolved, "path_reported_in_input")
        else:
            # A path hint that has no exact recorded match is a probable
            # candidate only when its file name is shared with a recorded path.
            basename = candidate.rsplit("/", 1)[-1]
            for path in sorted(known_paths):
                if path.rsplit("/", 1)[-1] == basename:
                    add(path, "path_filename_hint")

    scored: list[tuple[int, str]] = []
    for path in sorted(known_paths):
        tokens = _path_tokens(path)
        if not tokens:
            continue
        overlap = sorted(set(keywords) & tokens)
        if overlap:
            scored.append((len(overlap), path))
    scored.sort(key=lambda item: (-item[0], item[1]))
    for _, path in scored[:_MAX_KEYWORD_PATHS]:
        add(path, "keyword_token_match")

    order = {
        "path_reported_in_input": 0,
        "path_filename_hint": 1,
        "keyword_token_match": 2,
    }
    return sorted(
        (
            (path, sorted(basis, key=lambda item: order.get(item, 9)))
            for path, basis in matched.items()
        ),
        key=lambda item: (
            min(order.get(basis, 9) for basis in item[1]),
            item[0],
        ),
    )


def _keyword_matching_events(
    universe: _Universe, keywords: list[str], target_paths: set[str]
) -> dict[str, list[str]]:
    """Map event_id -> matched keywords for keyword or path matched events."""
    if not keywords and not target_paths:
        return {}
    matches: dict[str, list[str]] = {}
    for event in universe.events:
        event_tokens: set[str] = set()
        if event.relative_path and event.relative_path != ".":
            event_tokens |= _path_tokens(event.relative_path)
        if event.previous_relative_path:
            event_tokens |= _path_tokens(event.previous_relative_path)
        details = event.details or {}
        for path in details.get("affected_paths", []) or []:
            if isinstance(path, str):
                event_tokens |= _path_tokens(path)
        for item in details.get("changed_paths", []) or []:
            if isinstance(item, dict):
                for key in ("path", "previous_path"):
                    value = item.get(key)
                    if isinstance(value, str):
                        event_tokens |= _path_tokens(value)
        for key in ("command_label", "notes", "event_kind", "agent_name"):
            value = details.get(key)
            if isinstance(value, str) and key in {"command_label", "notes"}:
                event_tokens |= {
                    token.lower()
                    for token in _WORD_RE.findall(value)
                    if len(token) >= 3 and token.lower() not in _STOPWORDS
                }
        path_hit = bool(
            event.relative_path in target_paths
            or event.previous_relative_path in target_paths
            or any(
                isinstance(item, dict)
                and (
                    item.get("path") in target_paths
                    or item.get("previous_path") in target_paths
                )
                for item in details.get("changed_paths", []) or []
            )
        )
        overlap = sorted(set(keywords) & event_tokens)
        if path_hit and overlap:
            matches[event.event_id] = ["path_match", *overlap]
        elif path_hit:
            matches[event.event_id] = ["path_match"]
        elif overlap:
            matches[event.event_id] = overlap
    if len(matches) > _MAX_KEYWORD_EVENTS:
        ordered_ids = sorted(
            matches,
            key=lambda event_id: (
                -len(matches[event_id]),
                event_id,
            ),
        )[:_MAX_KEYWORD_EVENTS]
        matches = {event_id: matches[event_id] for event_id in ordered_ids}
    return matches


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
    changed_paths = list(universe.changed_paths_by_commit.get(sha, []))
    stats = None
    is_merge = False
    truncated = False
    git_branch = None
    occurred_at = None
    repositories: list[str] = []
    event_ids: list[str] = []
    for event in commit_events:
        details = event.details or {}
        if stats is None:
            stats = _commit_stats(event)
        is_merge = is_merge or bool(details.get("is_merge", False))
        truncated = truncated or bool(details.get("changed_paths_truncated", False))
        if git_branch is None and event.git_branch:
            git_branch = event.git_branch
        if occurred_at is None:
            occurred_at = ensure_utc(event.occurred_at)
        if (
            event.repository_identifier
            and event.repository_identifier not in repositories
        ):
            repositories.append(event.repository_identifier)
        event_ids.append(event.event_id)
    for event_id in extra_event_ids or []:
        if event_id not in event_ids:
            event_ids.append(event_id)
    session_ids: list[str] = []
    for event in universe.events_by_commit.get(sha, []):
        key = str(event.session_id)
        if key not in session_ids:
            session_ids.append(key)
    for session in universe.sessions:
        if sha in {
            (session.start_commit_sha or "").lower(),
            (session.end_commit_sha or "").lower(),
        }:
            key = str(session.id)
            if key not in session_ids:
                session_ids.append(key)
    if occurred_at is None:
        # The commit is referenced but no commit_created evidence exists.
        referenced = universe.events_by_commit.get(sha, [])
        if referenced:
            occurred_at = ensure_utc(referenced[0].occurred_at)
            git_branch = git_branch or referenced[0].git_branch
            if (
                referenced[0].repository_identifier
                and referenced[0].repository_identifier not in repositories
            ):
                repositories.append(referenced[0].repository_identifier)
    parents = universe.parent_map.get(sha, [])
    return RelevantCommit(
        commit_sha=sha,
        short_sha=_short(sha),
        relation=relation,  # type: ignore[arg-type]
        certainty=certainty,  # type: ignore[arg-type]
        basis=basis,
        repository_identifiers=sorted(repositories),
        git_branch=git_branch,
        parent_shas=parents,
        occurred_at=occurred_at,
        changed_paths=changed_paths,
        changed_paths_truncated=truncated,
        stats=stats,
        is_merge=is_merge,
        evidence_event_ids=sorted(dict.fromkeys(event_ids)),
        session_ids=sorted(session_ids),
    )


def _summary_affected(
    matches: _Match,
    path: str,
    *,
    basis: str,
    commit_sha: str | None = None,
    event_id: str | None = None,
    change_type: str | None = None,
) -> None:
    item = matches.affected.get(path)
    if item is None:
        item = AffectedFile(path=path)
        matches.affected[path] = item
    if basis not in item.matched_by:
        item.matched_by.append(basis)
    if change_type and change_type not in item.change_types:
        item.change_types.append(change_type)
    if commit_sha and commit_sha not in item.commit_shas:
        item.commit_shas.append(commit_sha)
    if event_id and event_id not in item.evidence_event_ids:
        item.evidence_event_ids.append(event_id)


def _resolve_input(
    universe: _Universe, payload: InvestigationCreate
) -> tuple[
    InvestigationInputEcho,
    _Match,
    list[RelevantCommit],
    dict[str, list[CorrelationBasisItem]],
    dict[str, set[str]],
    list[EvidenceGap],
    list[str],
    list[str],
]:
    """Resolve the investigation input into commits, files and session links.

    Returns: input echo, matches, relevant commits, session links discovered
    from recorded evidence, related commits per session, evidence gaps,
    extracted keywords, code change limitations.
    """
    gaps: list[EvidenceGap] = []
    limitations: list[str] = []
    matches = _Match()
    relevant: dict[str, RelevantCommit] = {}
    session_links: dict[str, list[CorrelationBasisItem]] = {}
    session_commits: dict[str, set[str]] = {}

    def add_link(session_id: str, item: CorrelationBasisItem) -> None:
        session_links.setdefault(session_id, []).append(item)
        if item.commit_sha:
            session_commits.setdefault(session_id, set()).add(item.commit_sha)

    def add_commit(record: RelevantCommit) -> None:
        existing = relevant.get(record.commit_sha)
        if existing is None:
            relevant[record.commit_sha] = record
            return
        rank = {"confirmed": 0, "probable": 1, "unknown": 2}
        if rank[record.certainty] < rank[existing.certainty]:
            relevant[record.commit_sha] = record
        merged = relevant[record.commit_sha]
        for event_id in record.evidence_event_ids:
            if event_id not in merged.evidence_event_ids:
                merged.evidence_event_ids.append(event_id)
        for session_id in record.session_ids:
            if session_id not in merged.session_ids:
                merged.session_ids.append(session_id)

    def compute_commit_links(sha: str) -> None:
        for event in universe.commit_events.get(sha, []):
            add_link(
                str(event.session_id),
                CorrelationBasisItem(
                    basis="commit_created_event",
                    description=(
                        f"Session recorded commit_created evidence for {_short(sha)}"
                    ),
                    certainty="confirmed",
                    commit_sha=sha,
                    evidence_event_ids=[event.event_id],
                ),
            )
        for session in universe.sessions:
            if sha in {
                (session.start_commit_sha or "").lower(),
                (session.end_commit_sha or "").lower(),
            }:
                add_link(
                    str(session.id),
                    CorrelationBasisItem(
                        basis="session_boundary_commit",
                        description=f"Session start/end commit matches {_short(sha)}",
                        certainty="confirmed",
                        commit_sha=sha,
                        evidence_event_ids=[],
                    ),
                )
        for event in universe.events_by_commit.get(sha, []):
            if event.event_type == EvidenceEventType.COMMIT_CREATED.value:
                continue
            add_link(
                str(event.session_id),
                CorrelationBasisItem(
                    basis="event_commit_reference",
                    description=(
                        f"Evidence event {event.event_id} in the session references "
                        f"commit {_short(sha)}"
                    ),
                    certainty="confirmed",
                    commit_sha=sha,
                    evidence_event_ids=[event.event_id],
                ),
            )

    raw_kind = payload.investigation_type
    resolved_commit, commit_candidates = _resolve_sha(
        payload.commit_sha, universe.known_shas
    )
    resolved_base, _base_candidates = _resolve_sha(
        payload.base_commit, universe.known_shas
    )
    resolved_head, _head_candidates = _resolve_sha(
        payload.head_commit, universe.known_shas
    )

    texts = [
        payload.bug_description or "",
        payload.error_message or "",
        payload.stack_trace or "",
    ]
    path_candidates: list[str] = []
    for candidate in _extract_path_hints("\n".join(texts)):
        if candidate not in path_candidates:
            path_candidates.append(candidate)
    keywords = _extract_keywords(texts, set()) if raw_kind == "bug_description" else []

    echo = InvestigationInputEcho(
        investigation_type=payload.investigation_type,
        commit_sha=payload.commit_sha,
        resolved_commit_sha=resolved_commit,
        base_commit=payload.base_commit,
        resolved_base_commit=resolved_base,
        head_commit=payload.head_commit,
        resolved_head_commit=resolved_head,
        file_path=payload.file_path,
        bug_description=payload.bug_description,
        error_message=payload.error_message,
        stack_trace=payload.stack_trace,
        repository_identifier=payload.repository_identifier,
        extracted_path_hints=path_candidates if raw_kind == "bug_description" else [],
        extracted_keywords=keywords,
    )

    # --- explicit commit input -------------------------------------------------
    if raw_kind in {"commit", "bug_description"} and payload.commit_sha is not None:
        if resolved_commit is None:
            if commit_candidates:
                gaps.append(
                    EvidenceGap(
                        code="ambiguous_commit_sha",
                        message=(
                            f"Commit reference {payload.commit_sha} matches multiple "
                            "recorded commits: "
                            + ", ".join(
                                candidate[:12] for candidate in commit_candidates
                            )
                        ),
                        related=[EvidenceRef(kind="git_commit", id=payload.commit_sha)],
                    )
                )
            else:
                gaps.append(
                    EvidenceGap(
                        code="commit_not_found_in_evidence",
                        message=(
                            f"Commit {payload.commit_sha} was not found in recorded "
                            "evidence for this account"
                        ),
                        related=[EvidenceRef(kind="git_commit", id=payload.commit_sha)],
                    )
                )
                add_commit(
                    _commit_record(
                        universe,
                        payload.commit_sha,
                        relation="requested",
                        certainty="unknown",
                        basis="commit_not_found_in_recorded_evidence",
                    )
                )
        else:
            add_commit(
                _commit_record(
                    universe,
                    resolved_commit,
                    relation="requested",
                    certainty="confirmed",
                    basis="commit_found_in_recorded_evidence",
                )
            )
            compute_commit_links(resolved_commit)
            for path in universe.changed_paths_by_commit.get(resolved_commit, []):
                _summary_affected(
                    matches,
                    path.path,
                    basis="commit_changed_paths",
                    commit_sha=resolved_commit,
                    change_type=path.change_type,
                )

    # --- file input ------------------------------------------------------------
    if raw_kind == "file" and payload.file_path:
        aliases = _path_aliases(universe, payload.file_path)
        for alias in sorted(aliases):
            _summary_affected(matches, alias, basis="input_file_path")
        linked_commits: set[str] = set()
        for event in universe.events:
            matched_event = (
                event.relative_path in aliases
                or event.previous_relative_path in aliases
            )
            if event.event_type == EvidenceEventType.COMMIT_CREATED.value:
                matched_commit_paths = [
                    item
                    for item in _commit_changed_paths(event)
                    if item.path in aliases or item.previous_path in aliases
                ]
                if matched_commit_paths and event.commit_sha:
                    sha = event.commit_sha.lower()
                    linked_commits.add(sha)
                    for item in matched_commit_paths:
                        _summary_affected(
                            matches,
                            item.path,
                            basis="commit_changed_path_path_match",
                            commit_sha=sha,
                            event_id=event.event_id,
                            change_type=item.change_type,
                        )
                continue
            if not matched_event:
                continue
            for alias in sorted(
                {event.relative_path, event.previous_relative_path} & aliases
            ):
                _summary_affected(
                    matches,
                    alias,
                    basis="file_activity_path_match",
                    event_id=event.event_id,
                )
            session_id = str(event.session_id)
            add_link(
                session_id,
                CorrelationBasisItem(
                    basis="file_activity_path_match",
                    description=(
                        f"Session recorded {event.event_type} for {event.relative_path}"
                    ),
                    certainty="confirmed",
                    evidence_event_ids=[event.event_id],
                ),
            )
            if event.commit_sha:
                sha = event.commit_sha.lower()
                linked_commits.add(sha)
                session_commits.setdefault(session_id, set()).add(sha)
        for sha in sorted(linked_commits):
            direct_changed = [
                event.event_id
                for event in universe.commit_events.get(sha, [])
                if any(
                    item.path in aliases or item.previous_path in aliases
                    for item in _commit_changed_paths(event)
                )
            ]
            if direct_changed:
                add_commit(
                    _commit_record(
                        universe,
                        sha,
                        relation="changed_file",
                        certainty="confirmed",
                        basis="commit_changed_path_path_match",
                        extra_event_ids=direct_changed,
                    )
                )
            else:
                referenced_by = [
                    event.event_id
                    for event in universe.events
                    if (event.commit_sha or "").lower() == sha
                    and (
                        event.relative_path in aliases
                        or event.previous_relative_path in aliases
                    )
                ]
                add_commit(
                    _commit_record(
                        universe,
                        sha,
                        relation="changed_file",
                        certainty="confirmed",
                        basis="file_activity_commit_reference",
                        extra_event_ids=referenced_by,
                    )
                )
            compute_commit_links(sha)
        if not linked_commits:
            gaps.append(
                EvidenceGap(
                    code="missing_commit_evidence_for_file",
                    message=(
                        f"No recorded commit changed {payload.file_path}; only file "
                        "activity evidence, if any, could be correlated"
                    ),
                    related=[EvidenceRef(kind="file", id=payload.file_path)],
                )
            )

    # --- bug description input -------------------------------------------------
    if raw_kind == "bug_description":
        matched_paths = _matching_paths_for_text(universe, keywords, path_candidates)
        keyword_paths: set[str] = set()
        for path, matched_by in matched_paths:
            keyword_paths.add(path)
            for basis in matched_by:
                _summary_affected(matches, path, basis=basis)
        event_keywords = _keyword_matching_events(universe, keywords, keyword_paths)
        events_by_id = {event.event_id: event for event in universe.events}
        for event_id, tokens in sorted(event_keywords.items()):
            event = events_by_id.get(event_id)
            if event is None:
                continue
            session_id = str(event.session_id)
            path_match = "path_match" in tokens
            certainty = "confirmed" if path_match else "probable"
            add_link(
                session_id,
                CorrelationBasisItem(
                    basis=(
                        "path_activity_match"
                        if certainty == "confirmed"
                        else "keyword_matched_activity"
                    ),
                    description=(
                        f"Session contains event {event.event_id} matched to the bug "
                        "report"
                    ),
                    certainty=certainty,  # type: ignore[arg-type]
                    evidence_event_ids=[event.event_id],
                ),
            )
            if event.commit_sha:
                session_commits.setdefault(session_id, set()).add(
                    event.commit_sha.lower()
                )
            if event.event_type == EvidenceEventType.COMMIT_CREATED.value:
                if event.commit_sha:
                    add_commit(
                        _commit_record(
                            universe,
                            event.commit_sha.lower(),
                            relation="keyword_match",
                            certainty="probable",
                            basis="keyword_matched_commit",
                            extra_event_ids=[event.event_id],
                        )
                    )
            elif (
                event.commit_sha and event.commit_sha.lower() in universe.commit_events
            ):
                add_commit(
                    _commit_record(
                        universe,
                        event.commit_sha.lower(),
                        relation="keyword_match",
                        certainty="probable",
                        basis="keyword_matched_event_commit_reference",
                        extra_event_ids=[event.event_id],
                    )
                )
        confirmed_paths = {
            path
            for path, matched_by in matched_paths
            if "path_reported_in_input" in matched_by
        }
        for sha, paths in sorted(universe.changed_paths_by_commit.items()):
            hits = [
                item
                for item in paths
                if item.path in keyword_paths or item.previous_path in keyword_paths
            ]
            if not hits:
                continue
            direct = any(
                item.path in confirmed_paths or item.previous_path in confirmed_paths
                for item in hits
            )
            add_commit(
                _commit_record(
                    universe,
                    sha,
                    relation="keyword_match",
                    certainty="confirmed" if direct else "probable",
                    basis=(
                        "path_reported_in_input"
                        if direct
                        else "keyword_matched_commit_changed_path"
                    ),
                )
            )
        if not matched_paths and not event_keywords and not relevant:
            gaps.append(
                EvidenceGap(
                    code="no_matching_evidence",
                    message=(
                        "The bug description did not deterministically match any "
                        "recorded file path, commit change or activity metadata"
                    ),
                )
            )

    # --- regression input ------------------------------------------------------
    if raw_kind == "regression":
        for raw, resolved, label in (
            (payload.base_commit, resolved_base, "base_commit"),
            (payload.head_commit, resolved_head, "head_commit"),
        ):
            if resolved is None:
                gaps.append(
                    EvidenceGap(
                        code="commit_not_found_in_evidence",
                        message=(
                            f"{label} {raw} was not found in recorded evidence for "
                            "this account"
                        ),
                        related=[EvidenceRef(kind="git_commit", id=raw or "")],
                    )
                )
        if resolved_base is None or resolved_head is None:
            gaps.append(
                EvidenceGap(
                    code="insufficient_ancestry_evidence",
                    message=(
                        "The regression range could not be established because "
                        "base_commit or head_commit is not present in recorded evidence"
                    ),
                    related=[
                        EvidenceRef(
                            kind="git_commit",
                            id=resolved_base or payload.base_commit or "",
                        ),
                        EvidenceRef(
                            kind="git_commit",
                            id=resolved_head or payload.head_commit or "",
                        ),
                    ],
                )
            )
            if resolved_head is not None:
                add_commit(
                    _commit_record(
                        universe,
                        resolved_head,
                        relation="requested",
                        certainty="confirmed",
                        basis="head_commit_found_in_recorded_evidence",
                    )
                )
        if resolved_base is not None and resolved_head is not None:
            range_shas, range_error = _regression_range(
                universe, resolved_base, resolved_head
            )
            if range_shas is None:
                gaps.append(
                    EvidenceGap(
                        code="insufficient_ancestry_evidence",
                        message=range_error
                        or "The regression range could not be established from evidence",
                        related=[
                            EvidenceRef(kind="git_commit", id=resolved_base),
                            EvidenceRef(kind="git_commit", id=resolved_head),
                        ],
                    )
                )
                add_commit(
                    _commit_record(
                        universe,
                        resolved_head,
                        relation="requested",
                        certainty="confirmed",
                        basis="head_commit_found_in_recorded_evidence",
                    )
                )
            else:
                for sha in range_shas:
                    add_commit(
                        _commit_record(
                            universe,
                            sha,
                            relation="regression_range",
                            certainty="confirmed",
                            basis="recorded_parent_chain",
                        )
                    )
                    compute_commit_links(sha)
                    for path in universe.changed_paths_by_commit.get(sha, []):
                        _summary_affected(
                            matches,
                            path.path,
                            basis="regression_range_commit_changed_paths",
                            commit_sha=sha,
                            change_type=path.change_type,
                        )
                if not range_shas:
                    gaps.append(
                        EvidenceGap(
                            code="empty_regression_range",
                            message=(
                                "No recorded commits lie between base_commit and "
                                "head_commit"
                            ),
                        )
                    )

    # --- ancestry and shared-file context for commit investigations -----------
    requested_sha = None
    if raw_kind in {"commit", "bug_description"} and resolved_commit:
        if raw_kind == "commit" or resolved_commit in relevant:
            requested_sha = resolved_commit

    if requested_sha:
        ancestors = _ancestors(universe, requested_sha)
        for sha in sorted(ancestors, key=lambda item: (ancestors[item], item)):
            if sha in relevant:
                continue
            if len(relevant) >= _MAX_RELEVANT_COMMITS:
                break
            add_commit(
                _commit_record(
                    universe,
                    sha,
                    relation="ancestor",
                    certainty="probable",
                    basis="recorded_parent_chain",
                )
            )
        for commit_sha, events in sorted(universe.commit_events.items()):
            if commit_sha == requested_sha or commit_sha in relevant:
                continue
            if requested_sha not in _ancestors(universe, commit_sha):
                continue
            for event in events:
                add_link(
                    str(event.session_id),
                    CorrelationBasisItem(
                        basis="descendant_commit_evidence",
                        description=(
                            f"Session recorded commit {_short(commit_sha)}, which "
                            f"descends from {_short(requested_sha)}"
                        ),
                        certainty="probable",
                        commit_sha=commit_sha,
                        evidence_event_ids=[event.event_id],
                    ),
                )
        requested_paths = {
            path.path
            for path in universe.changed_paths_by_commit.get(requested_sha, [])
        }
        if requested_paths:
            shared: list[tuple[str, list[str]]] = []
            for sha, paths in universe.changed_paths_by_commit.items():
                if sha == requested_sha or sha in relevant:
                    continue
                hits = sorted(
                    item.path
                    for item in paths
                    if item.path in requested_paths
                    or item.previous_path in requested_paths
                )
                if hits:
                    shared.append((sha, hits))
            for sha, hits in sorted(shared)[:10]:
                add_commit(
                    _commit_record(
                        universe,
                        sha,
                        relation="shared_file",
                        certainty="probable",
                        basis="shared_changed_path",
                    )
                )
                for hit in hits:
                    _summary_affected(
                        matches,
                        hit,
                        basis="shared_file_commit",
                        commit_sha=sha,
                    )

    relevant_list = sorted(
        relevant.values(),
        key=lambda item: (
            {
                "requested": 0,
                "regression_range": 1,
                "changed_file": 1,
                "base_commit": 2,
                "ancestor": 3,
                "shared_file": 4,
                "keyword_match": 5,
            }.get(item.relation, 9),
            item.occurred_at or datetime.max.replace(tzinfo=timezone.utc),
            item.commit_sha,
        ),
    )[:_MAX_RELEVANT_COMMITS]

    matches.commits = {
        item.commit_sha: {"relation": item.relation} for item in relevant_list
    }
    return (
        echo,
        matches,
        relevant_list,
        session_links,
        session_commits,
        gaps,
        keywords,
        limitations,
    )


def _code_changes(
    relevant: list[RelevantCommit], matches: _Match
) -> tuple[list[CodeChangeRegion], list[str]]:
    regions: list[CodeChangeRegion] = []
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
    seen: set[tuple[str, str, str]] = set()
    for commit in relevant:
        if commit.relation not in {
            "requested",
            "regression_range",
            "changed_file",
            "keyword_match",
        }:
            continue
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
            _summary_affected(
                matches,
                path.path,
                basis={
                    "confirmed": "commit_changed_paths",
                    "probable": "probable_commit_changed_path",
                }[certainty],
                commit_sha=commit.commit_sha,
            )
    if any(commit.certainty == "unknown" for commit in relevant):
        limitations.append(
            "The requested commit was not found in recorded evidence; no code "
            "changes can be reported for it."
        )
    return regions, limitations


def _agent_entries(
    universe: _Universe,
    sessions: list[DevelopmentSession],
    affected_paths: set[str],
    relevant_shas: set[str],
) -> tuple[AIContribution, list[EvidenceGap]]:
    entries: list[AIContributionEntry] = []
    gaps: list[EvidenceGap] = []
    model_evidence: dict[str, ModelEvidence] = {}
    session_keys = {str(session.id) for session in sessions}
    without_model = 0

    agent_events: list[tuple[DevelopmentSession, EvidenceEvent]] = []
    for session in sessions:
        for event in universe.events_by_session.get(str(session.id), []):
            if event.event_type == EvidenceEventType.AGENT_ACTIVITY.value:
                agent_events.append((session, event))

    for session, event in sorted(
        agent_events,
        key=lambda pair: (_event_sort_key(pair[1]), str(pair[0].id)),
    ):
        details = event.details or {}
        agent_name = str(details.get("agent_name") or "unknown")
        classification = str(details.get("classification") or "UNKNOWN")
        event_kind = str(details.get("event_kind") or "unknown")
        finaliser = None
        raw_model = details.get("model_id")
        model_id = (
            raw_model.strip()
            if isinstance(raw_model, str) and raw_model.strip()
            else None
        )
        if model_id is None:
            without_model += 1
        affected = [
            path
            for path in details.get("affected_paths", []) or []
            if isinstance(path, str)
        ]
        overlap = sorted(set(affected) & affected_paths)
        commit_sha = (event.commit_sha or "").lower() or None
        if commit_sha and commit_sha in relevant_shas:
            link_basis = "agent_event_commit_reference"
            link_certainty = "confirmed"
        elif overlap:
            link_basis = "affected_paths_overlap"
            link_certainty = "probable"
        else:
            link_basis = "activity_in_linked_session"
            link_certainty = "probable"
        entry = AIContributionEntry(
            evidence_event_id=event.event_id,
            session_id=session.id,
            agent_name=agent_name,
            agent_version=details.get("agent_version"),
            agent_session_id=details.get("agent_session_id"),
            event_kind=event_kind,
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
        entries.append(entry)
        if model_id:
            model = model_evidence.setdefault(
                model_id,
                ModelEvidence(
                    model_id=model_id,
                    identification_provenance="reported_in_agent_event",
                ),
            )
            if agent_name not in model.agent_names:
                model.agent_names.append(agent_name)
            if event.event_id not in model.evidence_event_ids:
                model.evidence_event_ids.append(event.event_id)

    agent_identities = sorted({entry.agent_name for entry in entries})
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

    limitations = [
        "Agent activity evidence is not automatically intercepted from Copilot, "
        "Cursor or other AI tools; it exists only where an authorized adapter or "
        "user-confirmed record supplied it.",
        "A user-confirmed agent contribution is not proof of an observed tool "
        "execution; classifications are reported verbatim and kept separate.",
        "A model identifier is reported only when the agent activity record "
        "contains one; missing identifiers remain unknown.",
        "Agent activity is evidence of process, not proof of authorship; "
        "human/AI attribution remains inconclusive.",
    ]
    contribution = AIContribution(
        entries=entries,
        agent_identities=agent_identities,
        model_evidence=list(model_evidence.values()),
        entries_without_model=without_model,
        attribution_note=(
            "Observed development activity is supporting evidence only. Directly "
            "observed agent events, user-confirmed agent activity, editor file "
            "activity, git evidence and unobserved agent activity stay separate "
            "categories; no authorship claim is made."
        ),
        limitations=limitations,
    )
    _ = session_keys
    return contribution, gaps


def _test_evidence(
    universe: _Universe,
    sessions: list[DevelopmentSession],
    relevant_shas: set[str],
    relevant_commit_times: list[datetime],
) -> tuple[TestEvidence, list[EvidenceGap]]:
    gaps: list[EvidenceGap] = []
    session_keys = {str(session.id) for session in sessions}
    executions: list[TestExecution] = []
    seen: set[str] = set()
    for event in universe.events:
        if event.event_type != EvidenceEventType.TEST_RUN.value:
            continue
        event_session = str(event.session_id)
        commit_sha = (event.commit_sha or "").lower() or None
        in_linked_session = event_session in session_keys
        same_commit = bool(commit_sha and commit_sha in relevant_shas)
        if not in_linked_session and not same_commit:
            continue
        if event.event_id in seen:
            continue
        seen.add(event.event_id)
        details = event.details or {}
        occurred_at = ensure_utc(event.occurred_at)
        subsequent: bool | None = None
        if relevant_commit_times:
            subsequent = any(occurred_at > moment for moment in relevant_commit_times)
        executions.append(
            TestExecution(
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
        )
    executions.sort(key=lambda item: (item.occurred_at, item.evidence_event_id))
    notes = [
        "Test evidence records that a test command ran and its exit status; the "
        "evidence architecture has no mapping from tests to source lines, so a "
        "passing test is not treated as bug coverage.",
        "Related test executions are evidence of test activity in linked "
        "sessions or referencing the relevant commit; coverage remains unknown.",
    ]
    evidence = TestEvidence(
        executions=executions,
        missing_test_evidence=not executions,
        notes=notes,
    )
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


def _review_evidence(
    db: DbSession,
    user: User,
    universe: _Universe,
    sessions: list[DevelopmentSession],
    matched_event_ids: set[str],
    affected_paths: set[str],
) -> tuple[ReviewAndVerification, list[EvidenceGap]]:
    gaps: list[EvidenceGap] = []
    session_keys = {str(session.id) for session in sessions}
    related_events = [
        event for event in universe.events if str(event.session_id) in session_keys
    ]

    passport_refs: list[DevelopmentPassportRef] = []
    artifact_basis: dict[str, list[str]] = {}
    artifact_order: list[str] = []

    def add_artifact(artifact_id: Any, basis: str) -> None:
        key = str(artifact_id)
        if key not in artifact_basis:
            artifact_basis[key] = []
            artifact_order.append(key)
        if basis not in artifact_basis[key]:
            artifact_basis[key].append(basis)

    for event in related_events:
        if event.artifact_id is not None:
            add_artifact(event.artifact_id, "evidence_event_artifact_id")
    content_hashes = {
        event.content_sha256 for event in related_events if event.content_sha256
    }

    passports = db.scalars(
        select(DevelopmentPassport).where(DevelopmentPassport.owner_id == user.id)
    ).all()
    for passport in sorted(passports, key=lambda item: (str(item.id),)):
        if session_keys & set(passport.session_ids or []):
            passport_refs.append(
                DevelopmentPassportRef(
                    development_passport_id=passport.id,
                    passport_id=passport.passport_id,
                    title=passport.title,
                    submitted_at=(
                        ensure_utc(passport.submitted_at)
                        if passport.submitted_at
                        else None
                    ),
                    artifact_id=passport.artifact_id,
                    session_ids=list(passport.session_ids or []),
                )
            )
            if passport.artifact_id is not None:
                add_artifact(passport.artifact_id, "development_passport_artifact")

    if content_hashes:
        for artifact in db.scalars(
            select(CodeArtifact).where(
                CodeArtifact.owner_id == user.id,
                CodeArtifact.content_hash.in_(content_hashes),
            )
        ).all():
            add_artifact(artifact.id, "content_hash_match")

    records: list[ArtifactReviewRecord] = []
    for artifact_key in artifact_order:
        artifact = db.get(CodeArtifact, uuid.UUID(artifact_key))
        if artifact is None or artifact.owner_id != user.id:
            continue
        decisions_rows = db.scalars(
            select(ApprovalAuditLog)
            .where(ApprovalAuditLog.artifact_id == artifact.id)
            .order_by(ApprovalAuditLog.created_at.asc(), ApprovalAuditLog.id)
        ).all()
        decisions: list[ReviewDecisionRecord] = []
        for row in decisions_rows:
            reviewer = db.get(User, row.reviewer_id)
            decisions.append(
                ReviewDecisionRecord(
                    audit_id=row.id,
                    decision=row.decision,
                    reviewer_id=row.reviewer_id,
                    reviewer_username=reviewer.username if reviewer else None,
                    reason=row.reason,
                    created_at=ensure_utc(row.created_at),
                )
            )
        attestations_rows = db.scalars(
            select(Attestation)
            .where(Attestation.artifact_id == artifact.id)
            .order_by(Attestation.created_at.asc(), Attestation.id)
        ).all()
        attestations = [
            AttestationRecord(
                attestation_id=row.id,
                created_at=ensure_utc(row.created_at),
                rekor_status=row.rekor_status,
                rekor_verified=bool(row.rekor_verified),
                rekor_uuid=row.rekor_uuid,
            )
            for row in attestations_rows
        ]
        if attestations:
            verified = all(row.rekor_verified for row in attestations_rows)
            status = (
                "rekor_inclusion_verified"
                if verified
                else attestations_rows[0].rekor_status or "attestation_recorded"
            )
            owner_status = "attested"
        else:
            status = "not_attested"
            owner_status = "not_attested"
        if decisions:
            reviewer_status = decisions[-1].decision
        elif artifact.approval_status in {
            "pending",
            "not_required",
            "approved",
            "rejected",
        }:
            reviewer_status = (
                artifact.approval_status
                if artifact.approval_status != "pending"
                else "pending"
            )
        else:
            reviewer_status = "none"
        records.append(
            ArtifactReviewRecord(
                artifact_id=artifact.id,
                passport_id=artifact.passport_id,
                language=artifact.language,
                content_hash=artifact.content_hash,
                authorship_type=artifact.authorship_type,
                approval_status=artifact.approval_status,
                link_basis=artifact_basis[artifact_key],
                review_decisions=decisions,
                reviewer_approval_status=reviewer_status,  # type: ignore[arg-type]
                owner_attestation_status=owner_status,  # type: ignore[arg-type]
                attestations=attestations,
                artifact_verification_status=status,
            )
        )

    limitations = []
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
    _ = matched_event_ids, affected_paths
    return (
        ReviewAndVerification(
            artifacts=records,
            development_passports=passport_refs,
            limitations=limitations,
        ),
        gaps,
    )


def _build_graph(
    investigation_id: str,
    payload: InvestigationCreate,
    echo: InvestigationInputEcho,
    matches: _Match,
    relevant: list[RelevantCommit],
    origin: DevelopmentOrigin,
    code_changes: list[CodeChangeRegion],
    ai: AIContribution,
    tests: TestEvidence,
    review: ReviewAndVerification,
    universe: _Universe,
) -> InvestigationGraph:
    nodes: dict[str, GraphNode] = {}
    edges: list[GraphEdge] = []
    edge_keys: set[tuple[str, str, str]] = set()

    def add_node(node: GraphNode) -> None:
        if node.node_id not in nodes:
            nodes[node.node_id] = node

    def add_edge(
        source: str,
        target: str,
        relationship: str,
        certainty: str,
        basis: str,
        event_ids: list[str] | None = None,
    ) -> None:
        key = (source, target, relationship)
        if key in edge_keys:
            return
        edge_keys.add(key)
        edges.append(
            GraphEdge(
                source=source,
                target=target,
                relationship=relationship,
                certainty=certainty,  # type: ignore[arg-type]
                basis=basis,
                evidence_event_ids=event_ids or [],
            )
        )

    investigation_node = f"investigation:{investigation_id}"
    add_node(
        GraphNode(
            node_id=investigation_node,
            kind="investigation",
            label=f"Investigation ({payload.investigation_type})",
            attributes={
                "investigation_type": payload.investigation_type,
                "repository_identifier": payload.repository_identifier,
            },
            navigation={"investigation_id": investigation_id},
        )
    )

    relevant_ids = {commit.commit_sha for commit in relevant}
    commit_event_ids: set[str] = set()
    for commit in relevant:
        node_id = f"commit:{commit.commit_sha}"
        certainty = (
            commit.certainty
            if commit.certainty in {"confirmed", "probable"}
            else "unknown"
        )
        add_node(
            GraphNode(
                node_id=node_id,
                kind="git_commit",
                label=commit.short_sha,
                certainty=certainty,  # type: ignore[arg-type]
                attributes={
                    "relation": commit.relation,
                    "basis": commit.basis,
                    "git_branch": commit.git_branch,
                    "occurred_at": (
                        commit.occurred_at.isoformat() if commit.occurred_at else None
                    ),
                    "changed_paths_count": len(commit.changed_paths),
                },
                navigation={
                    "commit_sha": commit.commit_sha,
                    "evidence_event_ids": commit.evidence_event_ids,
                    "session_ids": commit.session_ids,
                },
            )
        )
        add_edge(
            investigation_node,
            node_id,
            "investigates_commit",
            commit.certainty if commit.certainty != "unknown" else "unknown",
            commit.basis,
            commit.evidence_event_ids,
        )

    for path, affected in sorted(matches.affected.items()):
        node_id = f"file:{path}"
        add_node(
            GraphNode(
                node_id=node_id,
                kind="changed_file",
                label=path,
                certainty=(
                    "confirmed"
                    if any(
                        basis
                        in {
                            "commit_changed_paths",
                            "commit_changed_path_path_match",
                            "regression_range_commit_changed_paths",
                            "input_file_path",
                            "path_reported_in_input",
                        }
                        for basis in affected.matched_by
                    )
                    else "probable"
                ),
                attributes={
                    "change_types": affected.change_types,
                    "matched_by": affected.matched_by,
                },
                navigation={
                    "path": path,
                    "evidence_event_ids": affected.evidence_event_ids,
                    "commit_shas": affected.commit_shas,
                },
            )
        )
        add_edge(
            investigation_node,
            node_id,
            "investigates_file",
            (
                "confirmed"
                if affected.matched_by
                and any(
                    basis
                    in {
                        "commit_changed_paths",
                        "commit_changed_path_path_match",
                        "regression_range_commit_changed_paths",
                        "input_file_path",
                        "path_reported_in_input",
                    }
                    for basis in affected.matched_by
                )
                else "probable"
            ),
            ",".join(affected.matched_by) or "input",
            affected.evidence_event_ids,
        )

    for region in code_changes:
        commit_node = f"commit:{region.commit_sha}"
        file_node = f"file:{region.path}"
        if commit_node in nodes and file_node in nodes:
            add_edge(
                commit_node,
                file_node,
                "changes_file",
                region.certainty,
                region.basis,
                region.evidence_event_ids,
            )

    session_ids = {str(item.session.id) for item in origin.sessions}
    session_node_for = lambda session_id: f"session:{session_id}"  # noqa: E731
    for item in origin.sessions:
        session_id = str(item.session.id)
        node_id = session_node_for(session_id)
        add_node(
            GraphNode(
                node_id=node_id,
                kind="development_session",
                label=(
                    f"Session {session_id[:8]} ({item.session.repository_identifier})"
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
                },
                navigation={
                    "session_id": session_id,
                    "api_path": f"/api/development-sessions/{session_id}",
                    "evidence_api_path": f"/api/development-sessions/{session_id}/evidence",
                },
            )
        )
        for basis in item.correlation_basis:
            if basis.commit_sha:
                commit_node = f"commit:{basis.commit_sha}"
                if commit_node in nodes:
                    add_edge(
                        commit_node,
                        node_id,
                        "linked_to_session",
                        basis.certainty,
                        basis.basis,
                        basis.evidence_event_ids,
                    )
        for event_ref in item.evidence:
            event_node = f"event:{event_ref.event_id}"
            add_node(
                GraphNode(
                    node_id=event_node,
                    kind="evidence_event",
                    label=f"{event_ref.event_type} {event_ref.event_id}",
                    certainty="confirmed",
                    attributes={
                        "event_type": event_ref.event_type,
                        "occurred_at": event_ref.occurred_at.isoformat(),
                        "commit_sha": event_ref.commit_sha,
                        "relative_path": event_ref.relative_path,
                    },
                    navigation={
                        "event_id": event_ref.event_id,
                        "session_id": session_id,
                        "api_path": (
                            f"/api/development-sessions/{session_id}/evidence"
                        ),
                    },
                )
            )
            add_edge(
                node_id,
                event_node,
                "contains_event",
                "confirmed",
                "evidence_event_session_id",
                [event_ref.event_id],
            )
            if event_ref.commit_sha and f"commit:{event_ref.commit_sha}" in nodes:
                add_edge(
                    event_node,
                    f"commit:{event_ref.commit_sha}",
                    "records_commit",
                    "confirmed",
                    "evidence_commit_reference",
                    [event_ref.event_id],
                )

    for commit in relevant:
        for event_id in commit.evidence_event_ids:
            event = next((e for e in universe.events if e.event_id == event_id), None)
            if event is None or not commit.commit_sha:
                continue
            commit_event_ids.add(event_id)
            event_node = f"event:{event_id}"
            if event_node in nodes:
                add_edge(
                    event_node,
                    f"commit:{commit.commit_sha}",
                    "records_commit",
                    "confirmed",
                    "commit_created_evidence",
                    [event_id],
                )

    for entry in ai.entries:
        agent_node = f"agent:{entry.agent_name}"
        add_node(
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
        add_node(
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
        session_node = session_node_for(str(entry.session_id))
        if session_node in nodes:
            add_edge(
                session_node,
                agent_node,
                "contains_agent_activity",
                entry.link_certainty,
                entry.link_basis,
                [entry.evidence_event_id],
            )
            add_edge(
                session_node,
                event_node,
                "contains_event",
                "confirmed",
                "evidence_event_session_id",
                [entry.evidence_event_id],
            )
        if entry.link_basis == "agent_event_commit_reference":
            for commit in relevant:
                if commit.commit_sha and commit.commit_sha in relevant_ids:
                    event = next(
                        (
                            e
                            for e in universe.events
                            if e.event_id == entry.evidence_event_id
                            and (e.commit_sha or "").lower() == commit.commit_sha
                        ),
                        None,
                    )
                    if event is not None:
                        add_edge(
                            f"commit:{commit.commit_sha}",
                            event_node,
                            "referenced_by_agent_activity",
                            "confirmed",
                            "agent_event_commit_reference",
                            [entry.evidence_event_id],
                        )
        add_edge(
            event_node,
            agent_node,
            "records_agent_identity",
            "confirmed",
            "agent_activity_details",
            [entry.evidence_event_id],
        )
        if entry.model_id:
            model_node = f"model:{entry.model_id}"
            add_node(
                GraphNode(
                    node_id=model_node,
                    kind="model_metadata",
                    label=entry.model_id,
                    certainty="confirmed",
                    attributes={"identification_provenance": "reported_in_agent_event"},
                    navigation={"model_id": entry.model_id},
                )
            )
            add_edge(
                agent_node,
                model_node,
                "reports_model",
                "confirmed",
                "agent_event_model_id",
                [entry.evidence_event_id],
            )

    for model in ai.model_evidence:
        model_node = f"model:{model.model_id}"
        if model_node not in nodes:
            add_node(
                GraphNode(
                    node_id=model_node,
                    kind="model_metadata",
                    label=model.model_id,
                    attributes={
                        "identification_provenance": model.identification_provenance
                    },
                    navigation={"model_id": model.model_id},
                )
            )
        for event_id in model.evidence_event_ids:
            add_edge(
                f"event:{event_id}",
                model_node,
                "reports_model",
                "confirmed",
                "agent_event_model_id",
                [event_id],
            )

    for execution in tests.executions:
        test_node = f"test:{execution.evidence_event_id}"
        add_node(
            GraphNode(
                node_id=test_node,
                kind="test_execution",
                label=f"Test: {execution.command_label or execution.evidence_event_id}",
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
        session_node = session_node_for(str(execution.session_id))
        if session_node in nodes:
            add_edge(
                session_node,
                test_node,
                "contains_test_execution",
                "confirmed",
                "test_run_event_session",
                [execution.evidence_event_id],
            )
        if execution.commit_sha and f"commit:{execution.commit_sha}" in nodes:
            add_edge(
                f"commit:{execution.commit_sha}",
                test_node,
                "test_references_commit",
                execution.association_certainty,
                "test_run_commit_reference",
                [execution.evidence_event_id],
            )

    for artifact in review.artifacts:
        artifact_node = f"artifact:{artifact.artifact_id}"
        add_node(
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
        for session_id in session_ids:
            session_node = session_node_for(session_id)
            if session_node in nodes:
                add_edge(
                    session_node,
                    artifact_node,
                    "linked_artifact",
                    "confirmed"
                    if "evidence_event_artifact_id" in artifact.link_basis
                    else "probable",
                    ",".join(artifact.link_basis) or "artifact_link",
                )
        for decision in artifact.review_decisions:
            decision_node = f"review:{decision.audit_id}"
            add_node(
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
            add_edge(
                artifact_node,
                decision_node,
                "reviewed_by",
                "confirmed",
                "approval_audit_log",
            )
        for attestation in artifact.attestations:
            attestation_node = f"attestation:{attestation.attestation_id}"
            add_node(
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
            add_edge(
                artifact_node,
                attestation_node,
                "attested_by_owner",
                "confirmed",
                "attestation_record",
            )

    for passport in review.development_passports:
        passport_node = f"passport:{passport.development_passport_id}"
        add_node(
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
            session_node = session_node_for(session_id)
            if session_node in nodes:
                add_edge(
                    session_node,
                    passport_node,
                    "covered_by_passport",
                    "confirmed",
                    "development_passport_session_ids",
                )
        if passport.artifact_id is not None:
            artifact_node = f"artifact:{passport.artifact_id}"
            if artifact_node in nodes:
                add_edge(
                    passport_node,
                    artifact_node,
                    "submitted_as_artifact",
                    "confirmed",
                    "development_passport_artifact_id",
                )

    return InvestigationGraph(
        nodes=list(nodes.values()),
        edges=edges,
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
            "Every node carries navigation metadata pointing at the underlying "
            "evidence record; edge certainty and basis state how the "
            "relationship was established.",
        ],
    )


def _build_conclusion(
    payload: InvestigationCreate,
    echo: InvestigationInputEcho,
    relevant: list[RelevantCommit],
    origin: DevelopmentOrigin,
    ai: AIContribution,
    tests: TestEvidence,
    review: ReviewAndVerification,
    gaps: list[EvidenceGap],
    keywords: list[str],
) -> InvestigationConclusion:
    confirmed: list[Finding] = []
    probable: list[Finding] = []
    unresolved: list[str] = []

    for commit in relevant:
        if commit.certainty == "confirmed" and commit.evidence_event_ids:
            changed = ", ".join(item.path for item in commit.changed_paths[:8])
            statement = f"Commit {commit.short_sha} is recorded in evidence" + (
                f" and changed: {changed}" if changed else ""
            )
            confirmed.append(
                Finding(
                    statement=statement,
                    certainty="confirmed",
                    basis=commit.basis,
                    evidence_refs=[
                        EvidenceRef(
                            kind="evidence_event",
                            id=event_id,
                            detail=f"commit evidence for {commit.short_sha}",
                        )
                        for event_id in commit.evidence_event_ids
                    ][:10],
                )
            )
        elif commit.certainty == "confirmed":
            confirmed.append(
                Finding(
                    statement=(
                        f"Commit {commit.short_sha} is referenced by recorded evidence"
                    ),
                    certainty="confirmed",
                    basis=commit.basis,
                    evidence_refs=[
                        EvidenceRef(kind="git_commit", id=commit.commit_sha)
                    ],
                )
            )
        elif commit.certainty == "probable":
            probable.append(
                Finding(
                    statement=(
                        f"Commit {commit.short_sha} is potentially related "
                        f"({commit.relation})"
                    ),
                    certainty="probable",
                    basis=commit.basis,
                    evidence_refs=[
                        EvidenceRef(kind="git_commit", id=commit.commit_sha)
                    ],
                )
            )

    for session_origin in origin.sessions:
        if session_origin.certainty == "confirmed":
            bases = ", ".join(item.basis for item in session_origin.correlation_basis)
            confirmed.append(
                Finding(
                    statement=(
                        f"Development session {str(session_origin.session.id)[:8]} is "
                        f"linked to the relevant commit through recorded evidence "
                        f"({bases})"
                    ),
                    certainty="confirmed",
                    basis=bases,
                    evidence_refs=[
                        EvidenceRef(
                            kind="development_session",
                            id=str(session_origin.session.id),
                            detail=session_origin.session.repository_identifier,
                        ),
                        *[
                            EvidenceRef(kind="evidence_event", id=event_id)
                            for basis in session_origin.correlation_basis
                            for event_id in basis.evidence_event_ids
                        ],
                    ][:10],
                )
            )
        else:
            bases = ", ".join(item.basis for item in session_origin.correlation_basis)
            probable.append(
                Finding(
                    statement=(
                        f"Development session {str(session_origin.session.id)[:8]} is "
                        f"probably related through {bases}"
                    ),
                    certainty="probable",
                    basis=bases,
                    evidence_refs=[
                        EvidenceRef(
                            kind="development_session",
                            id=str(session_origin.session.id),
                        )
                    ],
                )
            )

    for entry in ai.entries:
        category = {
            True: "directly observed agent activity",
            False: (
                "user-confirmed agent activity"
                if entry.user_confirmed
                else f"agent activity classified {entry.classification}"
            ),
        }[entry.directly_observed]
        statement = (
            f"Agent '{entry.agent_name}' recorded {category} "
            f"({entry.event_kind}) in session {str(entry.session_id)[:8]}"
        )
        if entry.model_id:
            statement += f"; reported model {entry.model_id}"
        target = confirmed if entry.link_certainty == "confirmed" else probable
        target.append(
            Finding(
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
        )

    for execution in tests.executions:
        if execution.association == "same_commit":
            confirmed.append(
                Finding(
                    statement=(
                        f"Test run '{execution.command_label or execution.evidence_event_id}' "
                        f"referenced the relevant commit with exit status "
                        f"{execution.exit_status}"
                    ),
                    certainty="confirmed",
                    basis="test_run_commit_reference",
                    evidence_refs=[
                        EvidenceRef(
                            kind="evidence_event",
                            id=execution.evidence_event_id,
                            detail="test_run",
                        )
                    ],
                )
            )
        else:
            probable.append(
                Finding(
                    statement=(
                        f"Test run '{execution.command_label or execution.evidence_event_id}' "
                        f"was recorded in a linked development session"
                    ),
                    certainty="probable",
                    basis="test_run_in_linked_session",
                    evidence_refs=[
                        EvidenceRef(
                            kind="evidence_event",
                            id=execution.evidence_event_id,
                            detail="test_run",
                        )
                    ],
                )
            )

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
                        f"recorded (verification: "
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

    for gap in gaps:
        unresolved.append(gap.message)
    if payload.investigation_type == "bug_description":
        if keywords:
            unresolved.append(
                "Keyword matching identified candidate files and commits from "
                f"the bug description ({', '.join(keywords[:8])}); these are "
                "probable correlations, not an established root cause."
            )
        unresolved.append(
            "The reported bug cause was not established; the evidence identifies "
            "potential origin records only."
        )
    if any(item.relation == "shared_file" for item in relevant):
        unresolved.append(
            "Earlier commits touching the same files are listed as potentially "
            "related; their causal relationship to the bug is unknown."
        )
    if payload.investigation_type == "regression":
        unresolved.append(
            "The regression range is derived from recorded parent links; whether "
            "a commit in the range introduced the defect cannot be confirmed "
            "without diff content."
        )
    if not origin.sessions:
        unresolved.append(
            "Which development session, if any, produced the relevant change could "
            "not be established from recorded evidence; timestamps alone were not "
            "used for correlation."
        )
    deduped: list[str] = []
    seen_questions: set[str] = set()
    for item in unresolved:
        if item not in seen_questions:
            seen_questions.add(item)
            deduped.append(item)

    return InvestigationConclusion(
        confirmed_findings=confirmed,
        probable_correlations=probable,
        unresolved_questions=deduped,
    )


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


def run_investigation(
    db: DbSession, user: User, payload: InvestigationCreate
) -> InvestigationResult:
    """Resolve and correlate an investigation request for one account.

    Evidence access is scoped to the authenticated account's own sessions and
    artifacts, so an investigation can never reveal another account's evidence
    and cannot bypass the existing RBAC model.
    """
    universe = _build_universe(db, user, payload.repository_identifier)
    (
        echo,
        matches,
        relevant,
        session_links,
        session_commits,
        gaps,
        keywords,
        _,
    ) = _resolve_input(universe, payload)

    relevant_shas = {commit.commit_sha for commit in relevant}
    code_changes, code_limitations = _code_changes(relevant, matches)
    affected_paths = set(matches.affected)

    origin = _build_origin(
        db,
        universe,
        session_links,
        session_commits,
        relevant_shas,
        affected_paths,
    )
    if not origin.sessions:
        gaps.append(
            EvidenceGap(
                code="missing_session_linkage",
                message=(
                    "No development session is linked to the relevant changes "
                    "through recorded commit or file-activity evidence"
                ),
            )
        )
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

    relevant_times = sorted(
        commit.occurred_at
        for commit in relevant
        if commit.occurred_at is not None and commit.relation != "shared_file"
    )
    tests, test_gaps = _test_evidence(
        universe,
        [item.session for item in origin.sessions],
        relevant_shas,
        relevant_times,
    )
    gaps.extend(test_gaps)

    matched_event_ids = {
        ref.event_id for item in origin.sessions for ref in item.evidence
    }
    review, review_gaps = _review_evidence(
        db,
        user,
        universe,
        [item.session for item in origin.sessions],
        matched_event_ids,
        affected_paths,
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
        input_summary=_overview_summary(payload, echo),
        repository_identifiers=sorted(
            {
                session.session.repository_identifier
                for session in origin.sessions
                if session.session.repository_identifier
            }
            | {
                repository
                for commit in relevant
                for repository in commit.repository_identifiers
            }
        ),
        affected_files=sorted(matches.affected.values(), key=lambda item: item.path),
        relevant_commits=relevant,
    )

    investigation_id = _investigation_id(payload)
    graph = _build_graph(
        investigation_id,
        payload,
        echo,
        matches,
        relevant,
        origin,
        code_changes,
        ai,
        tests,
        review,
        universe,
    )
    conclusion = _build_conclusion(
        payload,
        echo,
        relevant,
        origin,
        ai,
        tests,
        review,
        gaps,
        keywords,
    )

    gap_records: list[EvidenceGap] = []
    seen_codes: set[tuple[str, str]] = set()
    for gap in gaps:
        key = (gap.code, gap.message)
        if key in seen_codes:
            continue
        seen_codes.add(key)
        gap_records.append(gap)

    return InvestigationResult(
        investigation_id=investigation_id,
        generated_at=datetime.now(timezone.utc),
        input=echo,
        overview=overview,
        code_changes=code_changes,
        code_change_limitations=code_limitations,
        development_origin=origin,
        ai_contribution=ai,
        tests=tests,
        review=review,
        evidence_gaps=gap_records,
        conclusion=conclusion,
        graph=graph,
    )


def _build_origin(
    db: DbSession,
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
        basis_items: list[CorrelationBasisItem] = []
        seen_basis: set[tuple] = set()
        for item in session_links[session_id]:
            key = (
                item.basis,
                item.commit_sha,
                tuple(item.evidence_event_ids),
                item.certainty,
            )
            if key in seen_basis:
                continue
            seen_basis.add(key)
            basis_items.append(item)
        if not basis_items:
            continue
        certainty = (
            "confirmed"
            if any(item.certainty == "confirmed" for item in basis_items)
            else "probable"
        )
        all_events = universe.events_by_session.get(session_id, [])
        analysis = analyze_session(session, all_events)
        related_sha_set = {sha for sha in session_commits.get(session_id, set()) if sha}
        related_sha_set |= {
            item.commit_sha
            for item in basis_items
            if item.commit_sha and item.commit_sha in relevant_shas
        }
        evidence_refs: list[SessionEvidenceRef] = []
        for event in all_events:
            is_relevant = (
                (event.commit_sha or "").lower() in relevant_shas
                or event.relative_path in affected_paths
                or event.previous_relative_path in affected_paths
                or any(
                    item.evidence_event_ids
                    and event.event_id in item.evidence_event_ids
                    for item in basis_items
                )
                or event.event_type
                in {
                    EvidenceEventType.SESSION_STARTED.value,
                    EvidenceEventType.SESSION_STOPPED.value,
                    EvidenceEventType.COMMIT_CREATED.value,
                    EvidenceEventType.AGENT_ACTIVITY.value,
                    EvidenceEventType.TEST_RUN.value,
                }
            )
            if not is_relevant:
                continue
            evidence_refs.append(
                SessionEvidenceRef(
                    event_id=event.event_id,
                    event_type=event.event_type,
                    occurred_at=ensure_utc(event.occurred_at),
                    summary=_event_summary(event),
                    relative_path=event.relative_path,
                    commit_sha=event.commit_sha,
                )
            )
        evidence_refs = evidence_refs[:_MAX_EVENT_REFS]
        session_payload = DevelopmentSessionRead.model_validate(session).model_copy(
            update={"event_count": len(all_events)}
        )
        origins.append(
            SessionOrigin(
                session=session_payload,
                certainty=certainty,  # type: ignore[arg-type]
                correlation_basis=basis_items,
                related_commits=sorted(related_sha_set),
                evidence=evidence_refs,
                total_events=len(all_events),
                integrity_status=(
                    analysis.integrity.status if analysis.integrity else "empty"
                ),
                integrity_issues=(
                    list(analysis.integrity.issues) if analysis.integrity else []
                ),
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
        "A linked session is evidence of related development activity, not proof "
        "that it caused the reported bug.",
    ]
    return DevelopmentOrigin(
        linkage_status=status,  # type: ignore[arg-type]
        sessions=origins,
        limitations=limitations,
    )
