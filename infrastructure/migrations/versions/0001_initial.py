"""Initial ARGUS workspace, telemetry, incident and remediation schema."""
from alembic import op
from argus import db
revision="0001_initial"
down_revision=None
branch_labels=None
depends_on=None
def upgrade():
    connection=op.get_bind()
    if connection.dialect.name=="postgresql":
        if not connection.exec_driver_sql("SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname='vector')").scalar():
            connection.exec_driver_sql("CREATE EXTENSION IF NOT EXISTS vector")
    db.Base.metadata.create_all(connection)
def downgrade():
    raise RuntimeError("ARGUS initial schema downgrade is intentionally destructive; restore a verified backup instead.")
