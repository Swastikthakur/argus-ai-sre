"""Durable inventory of scoped outbound customer connectors."""

from sqlalchemy import JSON, Float, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from argus import db


class ManagedConnector(db.Base):
    __tablename__ = "managed_connectors"
    __table_args__ = (UniqueConstraint("tenant", "name", "environment"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=db.uid)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    token_digest: Mapped[str] = mapped_column(ForeignKey("access_tokens.digest"), unique=True)
    name: Mapped[str] = mapped_column(String(63))
    environment: Mapped[str] = mapped_column(String(63))
    created: Mapped[float] = mapped_column(Float, default=db.now)
    last_seen: Mapped[float | None] = mapped_column(Float, nullable=True)
    integrations: Mapped[dict] = mapped_column(JSON, default=dict)
    discovered_services: Mapped[int] = mapped_column(Integer, default=0)
