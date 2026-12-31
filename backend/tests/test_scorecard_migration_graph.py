"""Alembic migration graph checks for PR #31's scorecard revision.

PR #31 adds ``0011_verification_scorecards`` on top of
``0010_development_passports``. PR #32 adds the parallel attribution branch
(``0011_code_attribution`` → ``0012_attribution_lineage``) and an empty merge
revision (``0013_merge_scorecard_attribution``) that joins both heads.

These tests validate the PR #31 revision stays intact and that the graph has a
single head, both in PR #31's own branch and in the combined state with PR #32's
merge revision present. The executable upgrade/downgrade round trip is run
with Alembic itself against a scratch database.
"""

import re
from pathlib import Path

REVISIONS_DIR = Path(__file__).resolve().parent.parent / "migrations" / "versions"

_REVISION_RE = re.compile(r'^revision\s*=\s*"([^"]+)"', re.MULTILINE)
_DOWN_RE = re.compile(r"^down_revision\s*=\s*(.+)$", re.MULTILINE)

SCORECARD_HEAD = "0011_verification_scorecards"
MERGE_HEAD = "0013_merge_scorecard_attribution"


def _load_graph() -> dict[str, list[str]]:
    graph: dict[str, list[str]] = {}
    for path in sorted(REVISIONS_DIR.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        revision_match = _REVISION_RE.search(text)
        if revision_match is None:
            continue
        revision = revision_match.group(1)
        assert revision not in graph, f"duplicate Alembic revision id {revision}"
        down_match = _DOWN_RE.search(text)
        parents: list[str] = []
        if down_match is not None:
            raw = down_match.group(1).strip()
            parents = [item for item in re.findall(r'"([^"]+)"', raw) if item]
        graph[revision] = parents
    return graph


def test_scorecard_revision_keeps_its_identifier_and_parent():
    graph = _load_graph()
    assert graph[SCORECARD_HEAD] == ["0010_development_passports"]
    assert "0011_code_attribution" not in graph or graph["0011_code_attribution"] == [
        "0010_development_passports"
    ]


def test_earlier_migrations_are_unchanged():
    graph = _load_graph()
    assert graph["0009_role_audit_logs"] == ["0008_generation_provenance"]
    assert graph["0010_development_passports"] == ["0009_role_audit_logs"]


def test_single_head_in_pr31_and_combined_state():
    graph = _load_graph()
    referenced = {parent for parents in graph.values() for parent in parents}
    heads = sorted(node for node in graph if node not in referenced)
    if MERGE_HEAD in graph:
        assert sorted(graph[MERGE_HEAD]) == sorted(
            [SCORECARD_HEAD, "0012_attribution_lineage"]
        )
        assert heads == [MERGE_HEAD]
    else:
        assert heads == [SCORECARD_HEAD]
