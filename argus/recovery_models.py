"""Private, synthetic-only recovery evidence and review policies."""

from sqlalchemy import CheckConstraint, Float, ForeignKey, Index, Integer, JSON, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from argus import db


class RecoveryTrial(db.Base):
    __tablename__ = "recovery_trials"
    __table_args__ = (
        UniqueConstraint("tenant", "execution_id"),
        CheckConstraint("outcome in ('passed', 'failed', 'insufficient')"),
        Index("ix_recovery_trial_recent", "tenant", "scope_key", "created", "id"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=db.uid)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"))
    execution_id: Mapped[str] = mapped_column(ForeignKey("remediation_executions.id"))
    scope_key: Mapped[str] = mapped_column(String(64))
    scope: Mapped[dict] = mapped_column(JSON)
    outcome: Mapped[str] = mapped_column(String(16))
    evidence: Mapped[dict] = mapped_column(JSON)
    created: Mapped[float] = mapped_column(Float, default=db.now)


class RecoveryReviewPolicy(db.Base):
    """Explicit, expiring review policy; never an execution permit."""

    __tablename__ = "recovery_review_policies"
    __table_args__ = (CheckConstraint("minimum_trials between 3 and 20"),)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), primary_key=True)
    scope_key: Mapped[str] = mapped_column(String(64), primary_key=True)
    approver_id: Mapped[str] = mapped_column(ForeignKey("access_tokens.id"))
    minimum_trials: Mapped[int] = mapped_column(Integer)
    approved: Mapped[float] = mapped_column(Float)
    expires: Mapped[float] = mapped_column(Float)
