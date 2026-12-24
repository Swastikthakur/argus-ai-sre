"""Add owner-declared private business and KPI configuration."""

from alembic import op
from argus import db

revision = "0008_business_context"
down_revision = "0007_recovery_evidence"
branch_labels = None
depends_on = None


def upgrade():
    db.register_models()
    db.Base.metadata.tables["business_contexts"].create(op.get_bind(), checkfirst=True)


def downgrade():
    raise RuntimeError("Business context requires a verified backup before downgrade.")
