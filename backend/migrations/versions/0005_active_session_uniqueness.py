"""Enforce one active development session per owner and repository.

Revision ID: 0005_active_session_uniqueness
Revises: 0004_development_sessions
"""

from alembic import op
import sqlalchemy as sa

revision = "0005_active_session_uniqueness"
down_revision = "0004_development_sessions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "uq_development_sessions_active_owner_repo",
        "development_sessions",
        ["owner_id", "repository_identifier"],
        unique=True,
        sqlite_where=sa.text("status = 'active'"),
        postgresql_where=sa.text("status = 'active'"),
    )


def downgrade() -> None:
    op.drop_index(
        "uq_development_sessions_active_owner_repo",
        table_name="development_sessions",
    )
