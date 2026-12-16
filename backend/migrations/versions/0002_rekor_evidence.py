"""Persist Sigstore Rekor receipt and inclusion evidence.

Revision ID: 0002_rekor_evidence
Revises: 0001_initial
"""

from alembic import op
import sqlalchemy as sa

revision = "0002_rekor_evidence"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "attestations", sa.Column("rekor_uuid", sa.String(length=128), nullable=True)
    )
    op.add_column(
        "attestations", sa.Column("rekor_integrated_time", sa.Integer(), nullable=True)
    )
    op.add_column(
        "attestations", sa.Column("rekor_log_id", sa.String(length=128), nullable=True)
    )
    op.add_column(
        "attestations", sa.Column("rekor_entry_url", sa.Text(), nullable=True)
    )
    op.add_column(
        "attestations", sa.Column("rekor_inclusion_proof", sa.JSON(), nullable=True)
    )
    op.add_column(
        "attestations",
        sa.Column(
            "rekor_verified", sa.Boolean(), server_default=sa.false(), nullable=False
        ),
    )
    op.create_index(
        "ix_attestations_rekor_uuid", "attestations", ["rekor_uuid"], unique=False
    )


def downgrade() -> None:
    op.drop_index("ix_attestations_rekor_uuid", table_name="attestations")
    op.drop_column("attestations", "rekor_verified")
    op.drop_column("attestations", "rekor_inclusion_proof")
    op.drop_column("attestations", "rekor_entry_url")
    op.drop_column("attestations", "rekor_log_id")
    op.drop_column("attestations", "rekor_integrated_time")
    op.drop_column("attestations", "rekor_uuid")
