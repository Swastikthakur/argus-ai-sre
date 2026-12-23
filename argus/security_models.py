"""Distributed cost/safety controls and durable independent audit anchor receipts."""

from __future__ import annotations
from sqlalchemy import ForeignKey, Float, Integer, String
from sqlalchemy.orm import Mapped, mapped_column
from argus.db import Base, now


class RateBucket(Base):
    __tablename__ = "rate_buckets"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    window: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    count: Mapped[int] = mapped_column(Integer, default=0)


class RetentionPolicy(Base):
    __tablename__ = "retention_policies"
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), primary_key=True)
    raw_signal_days: Mapped[int] = mapped_column(Integer, default=30)
    updated: Mapped[float] = mapped_column(Float, default=now)


class AuditAnchorReceipt(Base):
    __tablename__ = "audit_anchor_receipts"
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), primary_key=True)
    sequence: Mapped[int] = mapped_column(Integer)
    event_hash: Mapped[str] = mapped_column(String(64))
    anchored: Mapped[float] = mapped_column(Float, default=now)
