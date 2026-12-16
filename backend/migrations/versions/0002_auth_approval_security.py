"""Add authentication, ownership, and approval audit records.

Revision ID: 0002_auth_approval_security
Revises: 0001_initial
"""
from alembic import op
import sqlalchemy as sa

revision = "0002_auth_approval_security"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("password_hash", sa.String(length=512), nullable=True))
    op.add_column("users", sa.Column("role", sa.String(length=20), nullable=False, server_default="user"))
    op.add_column("users", sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()))
    op.create_index("ix_users_role", "users", ["role"], unique=False)

    op.add_column("code_artifacts", sa.Column("owner_id", sa.Uuid(), nullable=True))
    op.create_index("ix_code_artifacts_owner_id", "code_artifacts", ["owner_id"], unique=False)
    op.create_foreign_key(
        "fk_code_artifacts_owner_id_users",
        "code_artifacts",
        "users",
        ["owner_id"],
        ["id"],
    )

    op.create_table(
        "approval_audit_logs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("artifact_id", sa.Uuid(), nullable=False),
        sa.Column("reviewer_id", sa.Uuid(), nullable=False),
        sa.Column("decision", sa.String(length=16), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["artifact_id"], ["code_artifacts.id"]),
        sa.ForeignKeyConstraint(["reviewer_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_approval_audit_logs_artifact_id", "approval_audit_logs", ["artifact_id"], unique=False)
    op.create_index("ix_approval_audit_logs_reviewer_id", "approval_audit_logs", ["reviewer_id"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_approval_audit_logs_reviewer_id", table_name="approval_audit_logs")
    op.drop_index("ix_approval_audit_logs_artifact_id", table_name="approval_audit_logs")
    op.drop_table("approval_audit_logs")
    op.drop_constraint("fk_code_artifacts_owner_id_users", "code_artifacts", type_="foreignkey")
    op.drop_index("ix_code_artifacts_owner_id", table_name="code_artifacts")
    op.drop_column("code_artifacts", "owner_id")
    op.drop_index("ix_users_role", table_name="users")
    op.drop_column("users", "is_active")
    op.drop_column("users", "role")
    op.drop_column("users", "password_hash")
