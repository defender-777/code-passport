"""Add authentication, ownership, and approval audit records.

Revision ID: 0003_auth_approval_security
Revises: 0002_rekor_evidence
"""

from alembic import op
import sqlalchemy as sa

revision = "0003_auth_approval_security"
down_revision = "0002_rekor_evidence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Legacy accounts remain valid but cannot authenticate until a password is set.
    op.add_column(
        "users", sa.Column("password_hash", sa.String(length=512), nullable=True)
    )
    op.add_column(
        "users",
        sa.Column("role", sa.String(length=20), nullable=False, server_default="user"),
    )
    op.add_column(
        "users",
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
    )
    with op.batch_alter_table("users") as batch_op:
        batch_op.create_check_constraint(
            "ck_users_role_valid",
            "role IN ('user', 'reviewer', 'admin')",
        )
    op.create_index("ix_users_role", "users", ["role"], unique=False)
    op.drop_index("ix_users_email", table_name="users")
    op.create_index("ix_users_email", "users", ["email"], unique=True)
    op.drop_index("ix_users_username", table_name="users")
    op.create_index("ix_users_username", "users", ["username"], unique=True)

    op.create_table(
        "generation_records",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("owner_id", sa.Uuid(), nullable=False),
        sa.Column("ai_model", sa.String(length=255), nullable=True),
        sa.Column("prompt_hash", sa.String(length=64), nullable=False),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["owner_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_generation_records_owner_id", "generation_records", ["owner_id"]
    )

    with op.batch_alter_table("code_artifacts") as batch_op:
        batch_op.add_column(sa.Column("owner_id", sa.Uuid(), nullable=True))
        batch_op.add_column(sa.Column("generation_record_id", sa.Uuid(), nullable=True))
        batch_op.create_foreign_key(
            "fk_code_artifacts_owner_id_users",
            "users",
            ["owner_id"],
            ["id"],
        )
        batch_op.create_foreign_key(
            "fk_code_artifacts_generation_record_id_generation_records",
            "generation_records",
            ["generation_record_id"],
            ["id"],
        )
        batch_op.create_index("ix_code_artifacts_owner_id", ["owner_id"], unique=False)
        batch_op.create_unique_constraint(
            "uq_code_artifacts_generation_record_id", ["generation_record_id"]
        )

    op.create_table(
        "approval_audit_logs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("artifact_id", sa.Uuid(), nullable=False),
        sa.Column("reviewer_id", sa.Uuid(), nullable=False),
        sa.Column("decision", sa.String(length=16), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "decision IN ('approved', 'rejected')",
            name="ck_approval_decision_valid",
        ),
        sa.ForeignKeyConstraint(["artifact_id"], ["code_artifacts.id"]),
        sa.ForeignKeyConstraint(["reviewer_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("artifact_id", name="uq_approval_audit_logs_artifact_id"),
    )
    op.create_index(
        "ix_approval_audit_logs_reviewer_id",
        "approval_audit_logs",
        ["reviewer_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_table("approval_audit_logs")
    with op.batch_alter_table("code_artifacts") as batch_op:
        batch_op.drop_constraint(
            "uq_code_artifacts_generation_record_id", type_="unique"
        )
        batch_op.drop_constraint(
            "fk_code_artifacts_generation_record_id_generation_records",
            type_="foreignkey",
        )
        batch_op.drop_index("ix_code_artifacts_owner_id")
        batch_op.drop_constraint("fk_code_artifacts_owner_id_users", type_="foreignkey")
        batch_op.drop_column("generation_record_id")
        batch_op.drop_column("owner_id")
    op.drop_index("ix_generation_records_owner_id", table_name="generation_records")
    op.drop_table("generation_records")
    op.drop_index("ix_users_role", table_name="users")
    op.drop_index("ix_users_email", table_name="users")
    op.create_index("ix_users_email", "users", ["email"], unique=False)
    op.drop_index("ix_users_username", table_name="users")
    op.create_index("ix_users_username", "users", ["username"], unique=False)
    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_constraint("ck_users_role_valid", type_="check")
        batch_op.drop_column("is_active")
        batch_op.drop_column("role")
        batch_op.drop_column("password_hash")
