"""Additive AI generation provenance metadata to generation_records.

Captures, per generation, the requested model (exact backend request), the
provider, the provider response ID, temperature, usage, finish reason,
provider routing metadata, and the generation timestamp alongside the
already-stored actual response model (``ai_model``).

All new columns are nullable. Existing rows keep NULLs: they are never
assigned invented model identities, and legacy statements remain valid.

Revision ID: 0008_generation_provenance
Revises: 0007_attestation_unique_artifact
"""

from alembic import op
import sqlalchemy as sa

revision = "0008_generation_provenance"
down_revision = "0007_attestation_unique_artifact"
branch_labels = None
depends_on = None


_COLUMNS = (
    ("requested_model", sa.String(255)),
    ("provider", sa.String(255)),
    ("provider_response_id", sa.String(255)),
    ("temperature", sa.Float),
    ("usage", sa.JSON),
    ("finish_reason", sa.String(64)),
    ("provider_metadata", sa.JSON),
    ("generation_timestamp", sa.String(64)),
)


def upgrade() -> None:
    with op.batch_alter_table("generation_records", recreate="always") as batch:
        for name, type_ in _COLUMNS:
            batch.add_column(sa.Column(name, type_, nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("generation_records", recreate="always") as batch:
        for name, _type in reversed(_COLUMNS):
            batch.drop_column(name)
