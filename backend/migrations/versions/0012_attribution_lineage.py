"""Attribution lineage integrity: authorship confirmation events and revision supersession.

Additive changes only:
- ``authorship_confirmed`` evidence event type (check-constraint rebuild on
  ``evidence_events``; existing rows and hashes untouched).
- ``code_file_revisions.evidence_signature`` records the evidence snapshot that
  produced a revision, so a repeated submission with materially changed
  evidence is reconciled as a new superseding revision instead of silently
  returning stale attribution.
- ``code_file_revisions.supersedes_revision_id`` links a reconciling revision
  to the revision it supersedes. Historical revisions are never rewritten.

Migration 0009 and all earlier history are untouched.

Revision ID: 0012_attribution_lineage
Revises: 0011_code_attribution
"""

from alembic import op
import sqlalchemy as sa

revision = "0012_attribution_lineage"
down_revision = "0011_code_attribution"
branch_labels = None
depends_on = None

_USERS_ID = "users.id"
_SET_NULL = "SET NULL"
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
    "agent_activity",
    "session_paused",
    "session_resumed",
)
_NEW_EVENT_TYPES = _OLD_EVENT_TYPES + ("authorship_confirmed",)


def _event_type_check(values: tuple[str, ...]) -> str:
    return "event_type IN (" + ", ".join("'" + value + "'" for value in values) + ")"


def upgrade() -> None:
    with op.batch_alter_table("code_file_revisions", recreate="always") as batch:
        batch.add_column(sa.Column("evidence_signature", sa.String(64), nullable=True))
        batch.add_column(sa.Column("supersedes_revision_id", sa.Uuid(), nullable=True))
        batch.create_foreign_key(
            "fk_code_file_revisions_supersedes",
            "code_file_revisions",
            ["supersedes_revision_id"],
            ["id"],
            ondelete=_SET_NULL,
        )
    with op.batch_alter_table("evidence_events", recreate="always") as batch:
        batch.drop_constraint("ck_evidence_events_type_valid", type_="check")
        batch.create_check_constraint(
            "ck_evidence_events_type_valid", _event_type_check(_NEW_EVENT_TYPES)
        )


def downgrade() -> None:
    with op.batch_alter_table("evidence_events", recreate="always") as batch:
        batch.drop_constraint("ck_evidence_events_type_valid", type_="check")
        batch.create_check_constraint(
            "ck_evidence_events_type_valid", _event_type_check(_OLD_EVENT_TYPES)
        )
    with op.batch_alter_table("code_file_revisions", recreate="always") as batch:
        batch.drop_constraint("fk_code_file_revisions_supersedes", type_="foreignkey")
        batch.drop_column("supersedes_revision_id")
        batch.drop_column("evidence_signature")
