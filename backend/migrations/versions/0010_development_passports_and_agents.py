"""Development passports, agent-activity evidence and session pause support.

Additive changes only:
- ``development_passports`` table consolidating development-session evidence
  into a reviewable, cryptographically attestable unit.
- ``agent_activity``, ``session_paused`` and ``session_resumed`` evidence event
  types (check-constraint rebuild; existing rows and hashes untouched).
- ``paused`` development-session status (check-constraint rebuild).

Revision ID: 0010_development_passports
Revises: 0009_role_audit_logs
"""

from alembic import op
import sqlalchemy as sa

revision = "0010_development_passports"
down_revision = "0009_role_audit_logs"
branch_labels = None
depends_on = None

_OLD_EVENT_TYPES = (
    "file_created",
    "file_modified",
    "file_deleted",
    "file_renamed",
    "session_started",
    "session_stopped",
    "branch_changed",
    "commit_created",
    "repository_changed",
    "test_run",
    "build_run",
)
_NEW_EVENT_TYPES = _OLD_EVENT_TYPES + (
    "agent_activity",
    "session_paused",
    "session_resumed",
)


def upgrade() -> None:
    with op.batch_alter_table("evidence_events", recreate="always") as batch:
        batch.drop_constraint("ck_evidence_events_type_valid", type_="check")
        batch.create_check_constraint(
            "ck_evidence_events_type_valid",
            "event_type IN ("
            + ", ".join("'" + value + "'" for value in _NEW_EVENT_TYPES)
            + ")",
        )
    with op.batch_alter_table("development_sessions", recreate="always") as batch:
        batch.drop_constraint("ck_development_sessions_status_valid", type_="check")
        batch.create_check_constraint(
            "ck_development_sessions_status_valid",
            "status IN ('active', 'paused', 'completed')",
        )
    op.create_table(
        "development_passports",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "passport_id", sa.String(48), nullable=False, unique=True, index=True
        ),
        sa.Column(
            "owner_id",
            sa.Uuid(),
            sa.ForeignKey("users.id"),
            nullable=False,
            index=True,
        ),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("repository_identifier", sa.String(255), nullable=False, index=True),
        sa.Column("git_branch", sa.String(255), nullable=True),
        sa.Column("session_ids", sa.JSON, nullable=False),
        sa.Column("evidence_summary", sa.JSON, nullable=False),
        sa.Column("evidence_digest", sa.String(64), nullable=False, index=True),
        sa.Column("event_count", sa.Integer, nullable=False),
        sa.Column("commit_count", sa.Integer, nullable=False),
        sa.Column("agent_event_count", sa.Integer, nullable=False),
        sa.Column(
            "attribution_classification",
            sa.String(32),
            nullable=False,
            server_default="inconclusive",
        ),
        sa.Column(
            "artifact_id",
            sa.Uuid(),
            sa.ForeignKey("code_artifacts.id"),
            nullable=True,
            unique=True,
        ),
        sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )


def downgrade() -> None:
    op.drop_table("development_passports")
    with op.batch_alter_table("development_sessions", recreate="always") as batch:
        batch.drop_constraint("ck_development_sessions_status_valid", type_="check")
        batch.create_check_constraint(
            "ck_development_sessions_status_valid",
            "status IN ('active', 'completed')",
        )
    with op.batch_alter_table("evidence_events", recreate="always") as batch:
        batch.drop_constraint("ck_evidence_events_type_valid", type_="check")
        batch.create_check_constraint(
            "ck_evidence_events_type_valid",
            "event_type IN ("
            + ", ".join("'" + value + "'" for value in _OLD_EVENT_TYPES)
            + ")",
        )
