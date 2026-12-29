"""Add role_audit_logs for administrative role-change records.

Append-only audit of reviewer promotions/revocations: acting administrator,
target user, previous role, new role, optional reason and timestamp.

Revision ID: 0009_role_audit_logs
Revises: 0008_generation_provenance
"""

from alembic import op
import sqlalchemy as sa

revision = "0009_role_audit_logs"
down_revision = "0008_generation_provenance"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "role_audit_logs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("admin_id", sa.Uuid(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column(
            "target_user_id", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False
        ),
        sa.Column("previous_role", sa.String(20), nullable=False),
        sa.Column("new_role", sa.String(20), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
    op.create_index(
        "ix_role_audit_logs_admin_id", "role_audit_logs", ["admin_id"]
    )
    op.create_index(
        "ix_role_audit_logs_target_user_id", "role_audit_logs", ["target_user_id"]
    )


def downgrade() -> None:
    op.drop_index(
        "ix_role_audit_logs_target_user_id", table_name="role_audit_logs"
    )
    op.drop_index("ix_role_audit_logs_admin_id", table_name="role_audit_logs")
    op.drop_table("role_audit_logs")
