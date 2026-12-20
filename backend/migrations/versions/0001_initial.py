"""Create users, code artifacts, and attestations.

Revision ID: 0001_initial
Revises:
"""
from alembic import op
import sqlalchemy as sa

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def _uuid_type():
    return sa.Uuid(as_uuid=True)


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", _uuid_type(), nullable=False),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column("username", sa.String(length=100), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("email"),
        sa.UniqueConstraint("username"),
    )
    op.create_index("ix_users_email", "users", ["email"], unique=False)
    op.create_index("ix_users_username", "users", ["username"], unique=False)

    op.create_table(
        "code_artifacts",
        sa.Column("id", _uuid_type(), nullable=False),
        sa.Column("passport_id", sa.String(length=48), nullable=False),
        sa.Column("source_code", sa.Text(), nullable=False),
        sa.Column("language", sa.String(length=80), nullable=False),
        sa.Column("authorship_type", sa.String(length=32), nullable=False),
        sa.Column("human_author", sa.String(length=255), nullable=True),
        sa.Column("ai_model", sa.String(length=255), nullable=True),
        sa.Column("prompt_hash", sa.String(length=64), nullable=True),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column("risk_class", sa.String(length=16), nullable=False),
        sa.Column("approval_status", sa.String(length=16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("passport_id"),
    )
    op.create_index("ix_code_artifacts_approval_status", "code_artifacts", ["approval_status"], unique=False)
    op.create_index("ix_code_artifacts_authorship_type", "code_artifacts", ["authorship_type"], unique=False)
    op.create_index("ix_code_artifacts_content_hash", "code_artifacts", ["content_hash"], unique=False)
    op.create_index("ix_code_artifacts_passport_id", "code_artifacts", ["passport_id"], unique=True)

    op.create_table(
        "attestations",
        sa.Column("id", _uuid_type(), nullable=False),
        sa.Column("artifact_id", _uuid_type(), nullable=False),
        sa.Column("predicate_type", sa.String(length=255), nullable=False),
        sa.Column("statement", sa.JSON(), nullable=False),
        sa.Column("dsse_envelope", sa.JSON(), nullable=False),
        sa.Column("signature", sa.Text(), nullable=False),
        sa.Column("rekor_log_index", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["artifact_id"], ["code_artifacts.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_attestations_artifact_id", "attestations", ["artifact_id"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_attestations_artifact_id", table_name="attestations")
    op.drop_table("attestations")
    op.drop_index("ix_code_artifacts_passport_id", table_name="code_artifacts")
    op.drop_index("ix_code_artifacts_content_hash", table_name="code_artifacts")
    op.drop_index("ix_code_artifacts_authorship_type", table_name="code_artifacts")
    op.drop_index("ix_code_artifacts_approval_status", table_name="code_artifacts")
    op.drop_table("code_artifacts")
    op.drop_index("ix_users_username", table_name="users")
    op.drop_index("ix_users_email", table_name="users")
    op.drop_table("users")
