"""Add production monitoring and revocable scoped credentials."""
from alembic import op
import sqlalchemy as sa
from argus import db

revision = "0002_monitoring"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade():
    connection = op.get_bind()
    # 0001 historically used metadata.create_all; accommodate both older and fresh schemas.
    cols = {x["name"] for x in sa.inspect(connection).get_columns("incidents")}
    if "source" not in cols:
        op.add_column("incidents", sa.Column("source", sa.String(20), nullable=False, server_default="demo"))
    if "namespace" not in cols:
        op.add_column("incidents", sa.Column("namespace", sa.String(63), nullable=True))
    cols = {x["name"] for x in sa.inspect(connection).get_columns("access_tokens")}
    if "id" not in cols:
        op.add_column("access_tokens", sa.Column("id", sa.String(36), nullable=True))
        table = sa.table("access_tokens", sa.column("digest"), sa.column("id"))
        for row in connection.execute(sa.select(table.c.digest)):
            connection.execute(table.update().where(table.c.digest == row.digest).values(id=db.uid()))
        with op.batch_alter_table("access_tokens") as batch:
            batch.alter_column("id", existing_type=sa.String(36), nullable=False)
            batch.create_unique_constraint("uq_access_token_id", ["id"])
    if "revoked" not in cols:
        op.add_column("access_tokens", sa.Column("revoked", sa.Boolean(), nullable=False, server_default=sa.false()))
    for table in (db.MonitoredService, db.SLOPolicy, db.ExternalSignal, db.ExternalAlert):
        table.__table__.create(connection, checkfirst=True)
    cols = {x["name"] for x in sa.inspect(connection).get_columns("slo_policies")}
    if "created" not in cols:
        op.add_column("slo_policies", sa.Column("created", sa.Float(), nullable=False, server_default="0"))


def downgrade():
    raise RuntimeError("Restore a verified backup instead of dropping monitoring records.")
