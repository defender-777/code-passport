"""Add development sessions and evidence events.

Revision ID: 0004_development_sessions
Revises: 0003_auth_approval_security
"""

from alembic import op
import sqlalchemy as sa

revision = "0004_development_sessions"
down_revision = "0003_auth_approval_security"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "development_sessions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("owner_id", sa.Uuid(), nullable=False),
        sa.Column("repository_identifier", sa.String(length=255), nullable=False),
        sa.Column("repository_name", sa.String(length=255), nullable=True),
        sa.Column("git_branch", sa.String(length=255), nullable=True),
        sa.Column("start_commit_sha", sa.String(length=64), nullable=True),
        sa.Column("end_commit_sha", sa.String(length=64), nullable=True),
        sa.Column(
            "status", sa.String(length=16), nullable=False, server_default="active"
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "status IN ('active', 'completed')",
            name="ck_development_sessions_status_valid",
        ),
        sa.ForeignKeyConstraint(["owner_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_development_sessions_owner_id",
        "development_sessions",
        ["owner_id"],
        unique=False,
    )
    op.create_index(
        "ix_development_sessions_repository_identifier",
        "development_sessions",
        ["repository_identifier"],
        unique=False,
    )
    op.create_index(
        "ix_development_sessions_status",
        "development_sessions",
        ["status"],
        unique=False,
    )

    op.create_table(
        "evidence_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("event_id", sa.String(length=64), nullable=False),
        sa.Column("session_id", sa.Uuid(), nullable=False),
        sa.Column("owner_id", sa.Uuid(), nullable=False),
        sa.Column("event_type", sa.String(length=32), nullable=False),
        sa.Column("relative_path", sa.String(length=1024), nullable=False),
        sa.Column("previous_relative_path", sa.String(length=1024), nullable=True),
        sa.Column("content_sha256", sa.String(length=64), nullable=True),
        sa.Column("git_branch", sa.String(length=255), nullable=True),
        sa.Column("commit_sha", sa.String(length=64), nullable=True),
        sa.Column(
            "evidence_source",
            sa.String(length=100),
            nullable=False,
            server_default="vscode-extension",
        ),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "event_type IN ('file_created', 'file_modified', 'file_deleted', "
            "'file_renamed', 'session_started', 'session_stopped', 'branch_changed')",
            name="ck_evidence_events_type_valid",
        ),
        sa.ForeignKeyConstraint(
            ["session_id"], ["development_sessions.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["owner_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "session_id", "event_id", name="uq_evidence_events_session_event"
        ),
    )
    op.create_index(
        "ix_evidence_events_session_id", "evidence_events", ["session_id"], unique=False
    )
    op.create_index(
        "ix_evidence_events_owner_id", "evidence_events", ["owner_id"], unique=False
    )
    op.create_index(
        "ix_evidence_events_event_type",
        "evidence_events",
        ["event_type"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_evidence_events_event_type", table_name="evidence_events")
    op.drop_index("ix_evidence_events_owner_id", table_name="evidence_events")
    op.drop_index("ix_evidence_events_session_id", table_name="evidence_events")
    op.drop_table("evidence_events")
    op.drop_index("ix_development_sessions_status", table_name="development_sessions")
    op.drop_index(
        "ix_development_sessions_repository_identifier",
        table_name="development_sessions",
    )
    op.drop_index("ix_development_sessions_owner_id", table_name="development_sessions")
    op.drop_table("development_sessions")
