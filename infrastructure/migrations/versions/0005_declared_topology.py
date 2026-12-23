"""Add a tenant-scoped operator-declared topology map."""

from alembic import op
from argus import db

revision = "0005_declared_topology"
down_revision = "0004_enterprise_platform"
branch_labels = None
depends_on = None


def upgrade():
    db.register_models()
    db.Base.metadata.tables["declared_topologies"].create(op.get_bind(), checkfirst=True)


def downgrade():
    raise RuntimeError("Declared topology data requires a verified backup before downgrade.")
