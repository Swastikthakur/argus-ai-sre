"""Explicit schema migration runner using the configured private database."""
from alembic import context
from argus import db

db.register_models()

def upgrade():
    with db.engine.connect() as connection:
        context.configure(connection=connection,target_metadata=db.Base.metadata)
        with context.begin_transaction():
            context.run_migrations()

upgrade()
