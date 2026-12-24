"""Add git/test/build evidence metadata and per-session hash chain.

Revision ID: 0006_automatic_evidence_engine
Revises: 0005_active_session_uniqueness
"""

from alembic import op
import sqlalchemy as sa

revision = "0006_automatic_evidence_engine"
down_revision = "0005_active_session_uniqueness"
branch_labels = None
depends_on = None

_OLD_EVENT_TYPES = (
    "'file_created', 'file_modified', 'file_deleted', 'file_renamed', "
    "'session_started', 'session_stopped', 'branch_changed'"
)
_NEW_EVENT_TYPES = (
    _OLD_EVENT_TYPES
    + ", 'commit_created', 'repository_changed', 'test_run', 'build_run'"
)


def upgrade() -> None:
    with op.batch_alter_table("evidence_events", recreate="always") as batch:
        batch.drop_constraint("ck_evidence_events_type_valid", type_="check")
        batch.add_column(sa.Column("parent_sha", sa.String(length=64), nullable=True))
        batch.add_column(
            sa.Column("repository_identifier", sa.String(length=255), nullable=True)
        )
        batch.add_column(sa.Column("artifact_id", sa.Uuid(), nullable=True))
        batch.add_column(sa.Column("details", sa.JSON(), nullable=True))
        batch.add_column(sa.Column("sequence", sa.Integer(), nullable=True))
        batch.add_column(sa.Column("prev_hash", sa.String(length=64), nullable=True))
        batch.add_column(sa.Column("event_hash", sa.String(length=64), nullable=True))
        batch.create_check_constraint(
            "ck_evidence_events_type_valid",
            f"event_type IN ({_NEW_EVENT_TYPES})",
        )
        batch.create_foreign_key(
            "fk_evidence_events_artifact_id",
            "code_artifacts",
            ["artifact_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch.create_index(
            "uq_evidence_events_session_commit",
            ["session_id", "commit_sha"],
            unique=True,
            sqlite_where=sa.text("event_type = 'commit_created'"),
            postgresql_where=sa.text("event_type = 'commit_created'"),
        )
        batch.create_index(
            "ix_evidence_events_session_sequence",
            ["session_id", "sequence"],
            unique=False,
        )


def downgrade() -> None:
    # Rows using the new event types must be removed before the old CHECK
    # constraint can be restored. This is a destructive downgrade for such rows.
    op.execute(
        "DELETE FROM evidence_events WHERE event_type IN "
        "('commit_created', 'repository_changed', 'test_run', 'build_run')"
    )
    with op.batch_alter_table("evidence_events", recreate="always") as batch:
        batch.drop_index("ix_evidence_events_session_sequence")
        batch.drop_index("uq_evidence_events_session_commit")
        batch.drop_constraint("fk_evidence_events_artifact_id", type_="foreignkey")
        batch.drop_constraint("ck_evidence_events_type_valid", type_="check")
        batch.drop_column("event_hash")
        batch.drop_column("prev_hash")
        batch.drop_column("sequence")
        batch.drop_column("details")
        batch.drop_column("artifact_id")
        batch.drop_column("repository_identifier")
        batch.drop_column("parent_sha")
        batch.create_check_constraint(
            "ck_evidence_events_type_valid",
            f"event_type IN ({_OLD_EVENT_TYPES})",
        )
