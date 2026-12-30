"""Merge the verification-scorecard and code-attribution migration branches.

PR #31 (``0011_verification_scorecards``) and PR #32 (``0011_code_attribution``
→ ``0012_attribution_lineage``) both descend from ``0010_development_passports``.
This empty merge revision joins the two branch heads so the combined repository
has a single Alembic head, without renumbering or rewriting either branch's
history (migration ``0009`` and everything earlier are untouched).

Revision ID: 0013_merge_scorecard_attribution
Revises: 0011_verification_scorecards, 0012_attribution_lineage
"""

from alembic import op  # noqa: F401  (kept for parity with other revisions)

revision = "0013_merge_scorecard_attribution"
down_revision = ("0011_verification_scorecards", "0012_attribution_lineage")
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Merge point only: both parent revisions apply their own schema changes.
    pass


def downgrade() -> None:
    # Un-merging leaves both branch heads intact.
    pass
