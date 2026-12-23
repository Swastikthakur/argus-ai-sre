"""Distributed database-backed rate limits and explicit bounded telemetry retention."""

from __future__ import annotations
import hashlib
import os
import time
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from argus import db, restricted_metrics
from argus.security_models import RateBucket, RetentionPolicy
from argus.safety import actor, operator

router = APIRouter(prefix="/v1/security", tags=["security"])


def distributed_allow(key: str, maximum: int = 120, now_seconds: float | None = None) -> bool:
    """Atomically reserve an allowance shared by all API replicas.
    Never persist raw bearer tokens or request IPs."""
    now_seconds = time.time() if now_seconds is None else now_seconds
    period = int(now_seconds // 60)
    digest = hashlib.sha256(key.encode()).hexdigest()
    with db.Session() as session:
        insert = pg_insert if db.engine.dialect.name == "postgresql" else sqlite_insert
        stmt = insert(RateBucket).values(key=digest, window=period, count=1)
        reservation = stmt.on_conflict_do_update(
            index_elements=[RateBucket.key, RateBucket.window],
            set_={"count": RateBucket.count + 1},
            where=RateBucket.count < maximum,
        ).returning(RateBucket.count)
        permitted = session.execute(reservation).scalar() is not None
        session.commit()
        return permitted


def reap_rate_buckets():
    with db.Session() as session:
        session.execute(delete(RateBucket).where(RateBucket.window < int(time.time() // 60) - 60))
        session.commit()


class RetentionInput(BaseModel):
    raw_signal_days: int = Field(30, ge=1, le=365)


def self_hosted():
    if os.getenv("ARGUS_PUBLIC_DEMO") == "1" or os.getenv("ARGUS_PRODUCTION") != "1":
        raise HTTPException(403, "Production security configuration is self-hosted only")


@router.get("/retention")
def retention(tenant=Depends(actor)):
    self_hosted()
    with db.Session() as session:
        row = session.get(RetentionPolicy, tenant)
        return {
            "raw_signal_days": min(row.raw_signal_days if row else 29, 29)
            if restricted_metrics.enabled()
            else (row.raw_signal_days if row else 30),
            "scope": "Restricted numeric records only; no derived data persisted."
            if restricted_metrics.enabled()
            else "Raw connector observations only; incident snapshots and audit records are preserved.",
        }


@router.post("/retention")
def set_retention(body: RetentionInput, tenant=Depends(operator)):
    self_hosted()
    if restricted_metrics.enabled() and body.raw_signal_days > restricted_metrics.RETENTION_DAYS:
        raise HTTPException(422, "Restricted metrics retention cannot exceed 29 days")
    with db.Session() as session:
        session.scalar(select(db.Workspace).where(db.Workspace.id == tenant).with_for_update())
        if restricted_metrics.enabled() and restricted_metrics.disconnected(session, tenant):
            raise HTTPException(403, "Disconnected restricted workspace cannot be re-enabled")
        row = session.get(RetentionPolicy, tenant)
        if restricted_metrics.enabled() and body.raw_signal_days > restricted_metrics.days_for(session, tenant):
            raise HTTPException(422, "Restricted retention may only decrease; expired records cannot be restored")
        if row is None:
            row = RetentionPolicy(tenant=tenant, raw_signal_days=body.raw_signal_days)
            session.add(row)
        else:
            row.raw_signal_days = body.raw_signal_days
            row.updated = db.now()
        db.record_audit(session, tenant, "security.retention_policy_changed", raw_signal_days=body.raw_signal_days)
        session.commit()
        return {"raw_signal_days": body.raw_signal_days}


def enforce_retention(batch=200):
    """Bounded prune of raw connector telemetry in configured enterprise mode only."""
    if os.getenv("ARGUS_PRODUCTION") != "1" or os.getenv("ARGUS_PUBLIC_DEMO") == "1":
        return 0
    removed = 0
    with db.Session() as session:
        rows = list(session.scalars(select(db.Workspace.id)))
        for tenant in rows:
            policy = session.get(RetentionPolicy, tenant)
            days = policy.raw_signal_days if policy else 30
            if restricted_metrics.enabled():
                days = min(days, restricted_metrics.RETENTION_DAYS)
            cutoff = db.now() - days * 86400
            ids = list(
                session.scalars(
                    select(db.ExternalSignal.id)
                    .where(db.ExternalSignal.tenant == tenant, db.ExternalSignal.observed < cutoff)
                    .order_by(db.ExternalSignal.observed)
                    .limit(batch)
                )
            )
            if ids:
                session.execute(
                    delete(db.ExternalSignal).where(db.ExternalSignal.tenant == tenant, db.ExternalSignal.id.in_(ids))
                )
                removed += len(ids)
                db.record_audit(session, tenant, "security.raw_telemetry_expired", count=len(ids))
        session.commit()
    return removed


@router.get("/audit-anchor")
def audit_anchor_status(tenant=Depends(actor)):
    self_hosted()
    from argus.audit_anchor import verify_independent

    return verify_independent(tenant)
