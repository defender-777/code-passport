"""Alembic migration graph tests for PR #32's attribution revisions.

PR #31 (``0011_verification_scorecards``) and PR #32 (``0011_code_attribution``
→ ``0012_attribution_lineage``) both descend from ``0010_development_passports``.
PR #32 carries an empty merge revision (``0013_merge_scorecard_attribution``)
that joins the two branch heads, so the combined repository has exactly one
Alembic head. These tests check the graph statically; the executable
upgrade/downgrade round trip is validated with Alembic itself.
"""

import re
from pathlib import Path

REVISIONS_DIR = Path(__file__).resolve().parent.parent / "migrations" / "versions"

_REVISION_RE = re.compile(r'^revision\s*=\s*"([^"]+)"', re.MULTILINE)
_DOWN_RE = re.compile(r"^down_revision\s*=\s*(.+)$", re.MULTILINE)

PR31_HEAD = "0011_verification_scorecards"
PR32_HEAD = "0013_merge_scorecard_attribution"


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


def test_attribution_revision_chain_and_merge_head():
    graph = _load_graph()
    assert "0011_code_attribution" in graph
    assert graph["0011_code_attribution"] == ["0010_development_passports"]
    assert "0012_attribution_lineage" in graph
    assert graph["0012_attribution_lineage"] == ["0011_code_attribution"]
    assert PR32_HEAD in graph
    assert sorted(graph[PR32_HEAD]) == sorted(
        ["0011_verification_scorecards", "0012_attribution_lineage"]
    )


def test_migration_0009_is_unchanged():
    graph = _load_graph()
    assert graph["0009_role_audit_logs"] == ["0008_generation_provenance"]
    assert "0010_development_passports" in graph
    assert graph["0010_development_passports"] == ["0009_role_audit_logs"]


def test_single_head_in_combined_integration_state():
    graph = _load_graph()
    present = set(graph)
    # Every parent resolves to a known revision in the combined state; when
    # PR #31's revision file is not present (PR #32 alone) it is the only
    # unresolved target, joined by the merge revision.
    unresolved = {
        parent
        for parents in graph.values()
        for parent in parents
        if parent not in present
    }
    assert unresolved <= {PR31_HEAD}
    referenced = {parent for parents in graph.values() for parent in parents}
    heads = sorted(node for node in present if node not in referenced)
    assert heads == [PR32_HEAD]
