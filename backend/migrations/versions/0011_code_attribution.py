"""Human-AI code attribution: hashed file revisions, attribution regions, history.

Additive changes only:
- ``code_file_revisions`` stores hash-only file snapshots (per-line SHA-256
  digests, never source content) used to map attribution deterministically
  between revisions.
- ``code_attributions`` stores evidence-backed attribution for a line region.
- ``code_attribution_events`` stores how an attribution changed across
  revisions (preserved / modified / deleted / renamed / uncertain / conflict).

Existing tables, migration history and RBAC migration 0009 are untouched.

Revision ID: 0011_code_attribution
Revises: 0010_development_passports
"""

from alembic import op
import sqlalchemy as sa

revision = "0011_code_attribution"
down_revision = "0010_development_passports"
branch_labels = None
depends_on = None


_USERS_ID = "users.id"
_SET_NULL = "SET NULL"
_DEVELOPMENT_SESSIONS_ID = "development_sessions.id"


def upgrade() -> None:
    op.create_table(
        "code_file_revisions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "owner_id",
            sa.Uuid(),
            sa.ForeignKey(_USERS_ID),
            nullable=False,
            index=True,
        ),
        sa.Column(
            "session_id",
            sa.Uuid(),
            sa.ForeignKey(_DEVELOPMENT_SESSIONS_ID, ondelete=_SET_NULL),
            nullable=True,
        ),
        sa.Column("repository_identifier", sa.String(255), nullable=False, index=True),
        sa.Column("relative_path", sa.String(1024), nullable=False, index=True),
        sa.Column("previous_relative_path", sa.String(1024), nullable=True),
        sa.Column("revision_label", sa.String(100), nullable=False, index=True),
        sa.Column("commit_sha", sa.String(64), nullable=True),
        sa.Column("parent_commit_sha", sa.String(64), nullable=True),
        sa.Column("git_branch", sa.String(255), nullable=True),
        sa.Column("change_kind", sa.String(16), nullable=True),
        sa.Column("file_digest", sa.String(64), nullable=False),
        sa.Column("line_hashes", sa.JSON, nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "owner_id",
            "repository_identifier",
            "relative_path",
            "revision_label",
            name="uq_code_file_revisions_owner_file_revision",
        ),
    )
    op.create_index(
        "ix_code_file_revisions_owner_repository_path",
        "code_file_revisions",
        ["owner_id", "repository_identifier", "relative_path"],
    )

    op.create_table(
        "code_attributions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "owner_id",
            sa.Uuid(),
            sa.ForeignKey(_USERS_ID),
            nullable=False,
            index=True,
        ),
        sa.Column(
            "revision_id",
            sa.Uuid(),
            sa.ForeignKey("code_file_revisions.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column("repository_identifier", sa.String(255), nullable=False, index=True),
        sa.Column("relative_path", sa.String(1024), nullable=False, index=True),
        sa.Column("commit_sha", sa.String(64), nullable=True),
        sa.Column("parent_commit_sha", sa.String(64), nullable=True),
        sa.Column("start_line", sa.Integer(), nullable=False),
        sa.Column("end_line", sa.Integer(), nullable=False),
        sa.Column("line_hashes", sa.JSON, nullable=False),
        sa.Column("region_hash", sa.String(64), nullable=False),
        sa.Column("contribution_type", sa.String(32), nullable=False, index=True),
        sa.Column("contributor_type", sa.String(16), nullable=False),
        sa.Column("provenance", sa.String(16), nullable=False, index=True),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("basis", sa.String(120), nullable=False),
        sa.Column("agent_identity", sa.String(120), nullable=True),
        sa.Column("model_identifier", sa.String(255), nullable=True),
        sa.Column(
            "session_id",
            sa.Uuid(),
            sa.ForeignKey(_DEVELOPMENT_SESSIONS_ID, ondelete=_SET_NULL),
            nullable=True,
        ),
        sa.Column("evidence_event_ids", sa.JSON, nullable=False),
        sa.Column(
            "source_attribution_id",
            sa.Uuid(),
            sa.ForeignKey("code_attributions.id", ondelete=_SET_NULL),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.CheckConstraint(
            "provenance IN ('verified', 'user_confirmed', 'observed', "
            "'inferred', 'unknown')",
            name="ck_code_attributions_provenance_valid",
        ),
        sa.CheckConstraint(
            "contribution_type IN ('ai_generated', 'human_written', "
            "'human_modified', 'collaborative', 'unknown')",
            name="ck_code_attributions_contribution_valid",
        ),
        sa.CheckConstraint(
            "contributor_type IN ('human', 'ai_agent', 'mixed', 'unknown')",
            name="ck_code_attributions_contributor_valid",
        ),
        sa.CheckConstraint(
            "start_line >= 1 AND end_line >= start_line",
            name="ck_code_attributions_line_range_valid",
        ),
    )
    op.create_index(
        "ix_code_attributions_owner_repository_path",
        "code_attributions",
        ["owner_id", "repository_identifier", "relative_path"],
    )

    op.create_table(
        "code_attribution_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "owner_id",
            sa.Uuid(),
            sa.ForeignKey(_USERS_ID),
            nullable=False,
            index=True,
        ),
        sa.Column(
            "attribution_id",
            sa.Uuid(),
            sa.ForeignKey("code_attributions.id", ondelete="CASCADE"),
            nullable=True,
        ),
        sa.Column(
            "revision_id",
            sa.Uuid(),
            sa.ForeignKey("code_file_revisions.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column("repository_identifier", sa.String(255), nullable=False, index=True),
        sa.Column("relative_path", sa.String(1024), nullable=False),
        sa.Column("event_type", sa.String(16), nullable=False, index=True),
        sa.Column("from_commit_sha", sa.String(64), nullable=True),
        sa.Column("to_commit_sha", sa.String(64), nullable=True),
        sa.Column("detail", sa.JSON, nullable=True),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.CheckConstraint(
            "event_type IN ('created', 'preserved', 'modified', 'renamed', "
            "'deleted', 'uncertain', 'conflict', 'inserted')",
            name="ck_code_attribution_events_type_valid",
        ),
    )


def downgrade() -> None:
    op.drop_table("code_attribution_events")
    op.drop_table("code_attributions")
    op.drop_index(
        "ix_code_file_revisions_owner_repository_path",
        table_name="code_file_revisions",
    )
    op.drop_table("code_file_revisions")
