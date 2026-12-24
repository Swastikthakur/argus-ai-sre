"""Add private synthetic recovery trials and expiring review policies."""
from alembic import op
from argus import db

revision = "0007_recovery_evidence"
down_revision = "0006_external_alert_cursor"
branch_labels = None
depends_on = None


def upgrade():
    db.register_models()
    for name in ("recovery_trials", "recovery_review_policies"):
        db.Base.metadata.tables[name].create(op.get_bind(), checkfirst=True)


def downgrade():
    raise RuntimeError("Recovery evidence requires a verified backup before downgrade.")
