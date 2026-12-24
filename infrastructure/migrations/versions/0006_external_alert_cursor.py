"""Add a durable per-tenant external alert event-time watermark."""

from alembic import op
from argus import db

revision = "0006_external_alert_cursor"
down_revision = "0005_declared_topology"
branch_labels = None
depends_on = None


def upgrade():
    db.Base.metadata.tables["external_alert_cursors"].create(op.get_bind(), checkfirst=True)


def downgrade():
    raise RuntimeError("Alert watermark history requires a verified backup before downgrade.")
