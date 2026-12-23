"""Add tamper-evident audit chain; preserve old entries as unsigned legacy records."""
from alembic import op
import sqlalchemy as sa
from argus import db

revision = "0003_audit_signing"
down_revision = "0002_monitoring"
branch_labels = None
depends_on = None


def upgrade():
    connection = op.get_bind()
    cols = {c["name"] for c in sa.inspect(connection).get_columns("audit_log")}
    for name, typ, default in (
        ("sequence", sa.Integer(), "0"),
        ("previous_hash", sa.String(64), ""),
        ("event_hash", sa.String(64), ""),
    ):
        if name not in cols:
            op.add_column("audit_log", sa.Column(name, typ, nullable=False, server_default=default))
    db.AuditHead.__table__.create(connection, checkfirst=True)
    workspaces = sa.table("workspaces", sa.column("id"))
    heads = sa.table("audit_heads", sa.column("tenant"), sa.column("sequence"), sa.column("event_hash"))
    for row in connection.execute(sa.select(workspaces.c.id)):
        if not connection.execute(sa.select(heads.c.tenant).where(heads.c.tenant == row.id)).first():
            connection.execute(heads.insert().values(tenant=row.id, sequence=0, event_hash=""))


def downgrade():
    raise RuntimeError("Restore a verified backup instead of removing audit evidence.")
