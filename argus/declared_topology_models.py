"""Durable tenant-scoped operator-declared topology."""

from sqlalchemy import JSON, ForeignKey, Float, String
from sqlalchemy.orm import Mapped, mapped_column
from argus import db


class DeclaredTopology(db.Base):
    __tablename__ = "declared_topologies"
    tenant: Mapped[str] = mapped_column(String(36), ForeignKey("workspaces.id"), primary_key=True)
    graph: Mapped[dict] = mapped_column(JSON, default=dict)
    updated: Mapped[float] = mapped_column(Float, default=db.now)
