"""Enforce at most one attestation per artifact at the database level.

The API already rejects a second attestation for an artifact; the unique
constraint closes the concurrent-request window where two requests both pass
the application-level check before either commits.

Revision ID: 0007_attestation_unique_artifact
Revises: 0006_automatic_evidence_engine
"""

from alembic import op
import sqlalchemy as sa

revision = "0007_attestation_unique_artifact"
down_revision = "0006_automatic_evidence_engine"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Preflight: fail loudly BEFORE altering the table if legacy data already
    # violates the constraint, instead of aborting mid-migration.
    duplicates = (
        op.get_bind()
        .execute(
            sa.text(
                "SELECT artifact_id, COUNT(*) FROM attestations "
                "GROUP BY artifact_id HAVING COUNT(*) > 1"
            )
        )
        .fetchall()
    )
    if duplicates:
        listing = ", ".join(f"{row[0]} ({row[1]} rows)" for row in duplicates)
        raise RuntimeError(
            "Migration 0007 cannot add uq_attestations_artifact_id: duplicate "
            f"attestations exist for artifact_id values: {listing}. Resolve the "
            "duplicates (retain the earliest legitimate attestation) before "
            "re-running the upgrade."
        )
    with op.batch_alter_table("attestations", recreate="always") as batch:
        batch.create_unique_constraint("uq_attestations_artifact_id", ["artifact_id"])


def downgrade() -> None:
    with op.batch_alter_table("attestations", recreate="always") as batch:
        batch.drop_constraint("uq_attestations_artifact_id", type_="unique")
