"""Verification scorecards bound to an evidence snapshot.

Additive change only: a new append-only ``verification_scorecards`` table.
No existing table, migration or signing behaviour is modified.

Revision ID: 0011_verification_scorecards
Revises: 0010_development_passports
"""

from alembic import op
import sqlalchemy as sa

revision = "0011_verification_scorecards"
down_revision = "0010_development_passports"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "verification_scorecards",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("subject_key", sa.String(80), nullable=False, index=True),
        sa.Column(
            "artifact_id",
            sa.Uuid(),
            sa.ForeignKey("code_artifacts.id"),
            nullable=True,
            index=True,
        ),
        sa.Column(
            "development_passport_id",
            sa.Uuid(),
            sa.ForeignKey("development_passports.id"),
            nullable=True,
            index=True,
        ),
        sa.Column(
            "requested_by",
            sa.Uuid(),
            sa.ForeignKey("users.id"),
            nullable=False,
            index=True,
        ),
        sa.Column("snapshot_digest", sa.String(64), nullable=False, index=True),
        sa.Column("snapshot", sa.JSON, nullable=False),
        sa.Column("result", sa.JSON, nullable=False),
        sa.Column("overall_score", sa.Integer, nullable=True),
        sa.Column("classification", sa.String(32), nullable=False),
        sa.Column("evidence_completeness", sa.Float, nullable=False),
        sa.Column("scoring_definition_version", sa.String(32), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "(artifact_id IS NOT NULL AND development_passport_id IS NULL) "
            "OR (artifact_id IS NULL AND development_passport_id IS NOT NULL)",
            name="ck_verification_scorecards_subject",
        ),
        sa.UniqueConstraint(
            "subject_key",
            "snapshot_digest",
            "scoring_definition_version",
            name="uq_verification_scorecards_snapshot",
        ),
    )


def downgrade() -> None:
    op.drop_table("verification_scorecards")
