"""Add organization, connector, restricted staging and control-plane security tables."""
from alembic import op
from argus import db

revision = "0004_enterprise_platform"
down_revision = "0003_audit_signing"
branch_labels = None
depends_on = None


def upgrade():
    connection = op.get_bind()
    db.register_models()
    names = {
        "organizations", "organization_members", "organization_workspaces",
        "organization_invitations", "managed_connectors", "staging_targets",
        "staging_actions", "rate_buckets", "retention_policies", "audit_anchor_receipts",
    }
    for table in db.Base.metadata.sorted_tables:
        if table.name in names:
            table.create(connection, checkfirst=True)


def downgrade():
    raise RuntimeError("Enterprise evidence and organization data require a verified backup before downgrade.")
