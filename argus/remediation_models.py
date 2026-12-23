"""Durable explicitly enrolled staging target policies and action state."""
from sqlalchemy import JSON, Boolean, Float, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from argus import db


class StagingTarget(db.Base):
    __tablename__ = "staging_targets"
    __table_args__ = (UniqueConstraint("tenant", "namespace", "deployment"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=db.uid)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    namespace: Mapped[str] = mapped_column(String(63))
    deployment: Mapped[str] = mapped_column(String(63))
    container: Mapped[str] = mapped_column(String(63))
    policy: Mapped[dict] = mapped_column(JSON)
    connector_hash: Mapped[str] = mapped_column(String(64), unique=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created: Mapped[float] = mapped_column(Float, default=db.now)


class StagingAction(db.Base):
    __tablename__ = "staging_actions"
    __table_args__ = (UniqueConstraint("tenant", "idempotency_key"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=db.uid)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    target_id: Mapped[str] = mapped_column(ForeignKey("staging_targets.id"), index=True)
    idempotency_key: Mapped[str] = mapped_column(String(128))
    request: Mapped[dict] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(32), index=True)
    plan: Mapped[dict] = mapped_column(JSON, default=dict)
    plan_hash: Mapped[str] = mapped_column(String(64), default="")
    result: Mapped[dict] = mapped_column(JSON, default=dict)
    lease_hash: Mapped[str] = mapped_column(String(64), default="")
    lease_until: Mapped[float] = mapped_column(Float, default=0)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    created: Mapped[float] = mapped_column(Float, default=db.now)
    approved: Mapped[float | None] = mapped_column(Float, nullable=True)
