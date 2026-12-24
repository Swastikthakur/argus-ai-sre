"""One versioned, organization-owned business profile per workspace."""

from sqlalchemy import CheckConstraint, Float, ForeignKey, Integer, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from argus import db


class BusinessContext(db.Base):
    __tablename__ = "business_contexts"
    __table_args__ = (CheckConstraint("revision >= 1"),)
    workspace_id: Mapped[str] = mapped_column(ForeignKey("organization_workspaces.workspace_id"), primary_key=True)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id"), index=True)
    revision: Mapped[int] = mapped_column(Integer)
    profile: Mapped[dict] = mapped_column(JSON)
    updated: Mapped[float] = mapped_column(Float)
    updated_by: Mapped[str] = mapped_column(String(36))
