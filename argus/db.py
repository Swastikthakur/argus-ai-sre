"""Durable state for a tenant-scoped, synthetic incident laboratory."""

from __future__ import annotations

import os
import hashlib
import hmac
import json
import time
import uuid

from pgvector.sqlalchemy import Vector
from sqlalchemy import (
    JSON,
    Boolean,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
    event,
    select,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session as SASession, mapped_column, sessionmaker
from sqlalchemy.engine import Engine
from typing import Any
from sqlalchemy.pool import NullPool
from sqlalchemy.types import TypeDecorator


def uid() -> str:
    return str(uuid.uuid4())


def now() -> float:
    return time.time()


class Embedding(TypeDecorator):
    impl = JSON
    cache_ok = True

    def load_dialect_impl(self, dialect):
        return dialect.type_descriptor(Vector(384) if dialect.name == "postgresql" else JSON())


class Base(DeclarativeBase):
    pass


class Workspace(Base):
    __tablename__ = "workspaces"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    name: Mapped[str] = mapped_column(String(120), default="ARGUS laboratory")
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created: Mapped[float] = mapped_column(Float, default=now)
    emergency: Mapped[bool] = mapped_column(Boolean, default=False)
    role: Mapped[str] = mapped_column(String(20), default="operator")
    traffic_reserved: Mapped[int] = mapped_column(Integer, default=0)
    fault_reserved: Mapped[int] = mapped_column(Integer, default=0)


class Fault(Base):
    __tablename__ = "faults"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    service: Mapped[str] = mapped_column(String(32), index=True)
    kind: Mapped[str] = mapped_column(String(48))
    started: Mapped[float] = mapped_column(Float, default=now)
    expires: Mapped[float] = mapped_column(Float)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    intensity: Mapped[int] = mapped_column(Integer, default=1)


class Span(Base):
    __tablename__ = "telemetry_spans"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    trace_id: Mapped[str] = mapped_column(String(48), index=True)
    parent_id: Mapped[str | None] = mapped_column(String(48), nullable=True)
    service: Mapped[str] = mapped_column(String(32), index=True)
    path: Mapped[str] = mapped_column(String(100))
    started: Mapped[float] = mapped_column(Float, index=True)
    duration_ms: Mapped[float] = mapped_column(Float)
    status: Mapped[int] = mapped_column(Integer)
    origin_error: Mapped[bool] = mapped_column(Boolean, default=False)
    code: Mapped[str] = mapped_column(String(64), default="ok")
    detail: Mapped[str] = mapped_column(Text, default="")


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    service: Mapped[str] = mapped_column(String(63), index=True)
    title: Mapped[str] = mapped_column(String(180))
    source: Mapped[str] = mapped_column(String(20), default="demo")
    namespace: Mapped[str | None] = mapped_column(String(63), nullable=True)
    severity: Mapped[str] = mapped_column(String(8))
    status: Mapped[str] = mapped_column(String(32), default="open", index=True)
    detected: Mapped[float] = mapped_column(Float, default=now)
    investigated: Mapped[float | None] = mapped_column(Float, nullable=True)
    recovered: Mapped[float | None] = mapped_column(Float, nullable=True)
    root_cause: Mapped[str | None] = mapped_column(String(100), nullable=True)
    evidence: Mapped[list] = mapped_column(JSON, default=list)
    hypotheses: Mapped[list] = mapped_column(JSON, default=list)
    timeline: Mapped[list] = mapped_column(JSON, default=list)
    affected: Mapped[list] = mapped_column(JSON, default=list)
    postmortem: Mapped[dict] = mapped_column(JSON, default=dict)
    usage: Mapped[dict] = mapped_column(JSON, default=dict)


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (UniqueConstraint("tenant", "span_id"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    span_id: Mapped[str] = mapped_column(ForeignKey("telemetry_spans.id"))
    condition: Mapped[str] = mapped_column(String(80))
    created: Mapped[float] = mapped_column(Float, default=now)


class Investigation(Base):
    __tablename__ = "investigations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    stage: Mapped[str] = mapped_column(String(40), default="queued")
    lease_until: Mapped[float] = mapped_column(Float, default=0)
    state: Mapped[dict] = mapped_column(JSON, default=dict)
    usage: Mapped[dict] = mapped_column(JSON, default=dict)
    started: Mapped[float] = mapped_column(Float, default=now)
    ended: Mapped[float | None] = mapped_column(Float, nullable=True)


class Approval(Base):
    __tablename__ = "approval_requests"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), unique=True)
    status: Mapped[str] = mapped_column(String(20), default="pending")
    proposal: Mapped[dict] = mapped_column(JSON)
    decided: Mapped[float | None] = mapped_column(Float, nullable=True)


class Remediation(Base):
    __tablename__ = "remediation_executions"
    __table_args__ = (UniqueConstraint("approval_id"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    approval_id: Mapped[str] = mapped_column(ForeignKey("approval_requests.id"))
    status: Mapped[str] = mapped_column(String(32))
    lease_until: Mapped[float] = mapped_column(Float, default=0)
    result: Mapped[dict] = mapped_column(JSON, default=dict)
    created: Mapped[float] = mapped_column(Float, default=now)


class Deployment(Base):
    __tablename__ = "deployments"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    service: Mapped[str] = mapped_column(String(32))
    version: Mapped[str] = mapped_column(String(50))
    event: Mapped[str] = mapped_column(String(80))
    created: Mapped[float] = mapped_column(Float, default=now)


class Runbook(Base):
    __tablename__ = "runbooks"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    title: Mapped[str] = mapped_column(String(140))
    service: Mapped[str] = mapped_column(String(32))
    text: Mapped[str] = mapped_column(Text)
    embedding: Mapped[list] = mapped_column(Embedding)
    verified: Mapped[bool] = mapped_column(Boolean, default=True)


class Order(Base):
    __tablename__ = "demo_orders"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    status: Mapped[str] = mapped_column(String(32))
    amount: Mapped[int] = mapped_column(Integer)
    created: Mapped[float] = mapped_column(Float, default=now)


class Job(Base):
    __tablename__ = "demo_notification_jobs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    order_id: Mapped[str] = mapped_column(ForeignKey("demo_orders.id"))
    status: Mapped[str] = mapped_column(String(20), default="queued")
    created: Mapped[float] = mapped_column(Float, default=now)


class Audit(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    event: Mapped[str] = mapped_column(String(80))
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    created: Mapped[float] = mapped_column(Float, default=now)

    previous_hash: Mapped[str] = mapped_column(String(64), default="")
    event_hash: Mapped[str] = mapped_column(String(64), default="")
    sequence: Mapped[int] = mapped_column(Integer, default=0)


class AuditHead(Base):
    __tablename__ = "audit_heads"
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), primary_key=True)
    sequence: Mapped[int] = mapped_column(Integer, default=0)
    event_hash: Mapped[str] = mapped_column(String(64), default="")


engine: Engine
Session: sessionmaker[SASession]


def configure(url: str | None = None):
    global engine, Session
    url = url or os.getenv("ARGUS_DATABASE_URL") or "sqlite:///argus.db"
    url = url.replace("postgresql://", "postgresql+psycopg://", 1) if url.startswith("postgresql://") else url
    is_sqlite = url.startswith("sqlite")
    serverless = os.getenv("ARGUS_SERVERLESS") == "1" and not is_sqlite
    options: dict[str, Any] = {"poolclass": NullPool, "connect_args": {"prepare_threshold": None}} if serverless else {}
    if is_sqlite:
        options["connect_args"] = {"check_same_thread": False, "timeout": 15}
    engine = create_engine(url, pool_pre_ping=not serverless, **options)
    if is_sqlite:

        @event.listens_for(engine, "connect")
        def sqlite_settings(conn, _):
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA journal_mode=WAL")

    Session = sessionmaker(engine, expire_on_commit=False)


def register_models():
    # Separate modules keep enterprise feature migrations additive.
    from argus import (
        business_context_models, connector_models, declared_topology_models, enterprise_models,
        recovery_models, remediation_models, security_models,
    )

    return (
        business_context_models, connector_models, declared_topology_models, enterprise_models,
        recovery_models, remediation_models, security_models,
    )


def init_db():
    register_models()
    if engine.dialect.name == "postgresql":
        with engine.begin() as conn:
            if not conn.exec_driver_sql("SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname='vector')").scalar():
                conn.exec_driver_sql("CREATE EXTENSION IF NOT EXISTS vector")
    Base.metadata.create_all(engine)


def audit_digest(tenant, sequence, previous, event_name, payload, created):
    encoded = json.dumps(
        [tenant, sequence, previous, event_name, payload, created],
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode()
    key = os.getenv("ARGUS_AUDIT_KEY")
    return hmac.new(key.encode(), encoded, hashlib.sha256).hexdigest() if key else hashlib.sha256(encoded).hexdigest()


def record_audit(session, tenant: str, event_name: str, **payload):
    if os.getenv("ARGUS_RESTRICTED_METRICS_ONLY") == "1":
        from argus.restricted_metrics import safe_audit_payload

        payload = safe_audit_payload(payload)
    session.flush()
    head = session.scalar(select(AuditHead).where(AuditHead.tenant == tenant).with_for_update())
    if head is None:
        # The workspace's initial audited transaction creates its head.
        head = AuditHead(tenant=tenant, sequence=0, event_hash="")
        session.add(head)
        session.flush()
    # Whole seconds round-trip exactly even through a transaction pooler.
    # The per-tenant sequence preserves complete ordering inside each second.
    created = float(int(now()))
    sequence = head.sequence + 1
    digest = audit_digest(tenant, sequence, head.event_hash, event_name, payload, created)
    session.add(
        Audit(
            tenant=tenant,
            event=event_name,
            payload=payload,
            created=created,
            previous_hash=head.event_hash,
            event_hash=digest,
            sequence=sequence,
        )
    )
    head.sequence = sequence
    head.event_hash = digest
    session.flush()


def verify_audit(tenant):
    with Session() as session:
        head = session.get(AuditHead, tenant)
        sequence, previous, legacy = 0, "", 0
        for row in session.scalars(select(Audit).where(Audit.tenant == tenant).order_by(Audit.id)):
            if row.sequence == 0 and not row.event_hash:
                legacy += 1
                continue
            sequence += 1
            expected = audit_digest(tenant, sequence, previous, row.event, row.payload, row.created)
            if (
                row.sequence != sequence
                or row.previous_hash != previous
                or not hmac.compare_digest(expected, row.event_hash)
            ):
                return {"valid": False, "checked": sequence - 1, "legacy_unsigned": legacy}
            previous = row.event_hash
        valid = (head is None and sequence == 0) or (
            head is not None and head.sequence == sequence and head.event_hash == previous
        )
        return {
            "valid": valid,
            "checked": sequence,
            "legacy_unsigned": legacy,
            "mode": "hmac-sha256" if os.getenv("ARGUS_AUDIT_KEY") else "sha256-demo",
        }


class AccessToken(Base):
    __tablename__ = "access_tokens"
    digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    id: Mapped[str] = mapped_column(String(36), unique=True, default=uid)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    role: Mapped[str] = mapped_column(String(20))
    expires: Mapped[float] = mapped_column(Float)


class EvidenceRecord(Base):
    __tablename__ = "evidence_records"
    __table_args__ = (UniqueConstraint("investigation_id", "span_id"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id"), index=True)
    span_id: Mapped[str] = mapped_column(ForeignKey("telemetry_spans.id"))
    snapshot: Mapped[dict] = mapped_column(JSON)


class HypothesisRecord(Base):
    __tablename__ = "hypotheses"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id"), index=True)
    rank: Mapped[int] = mapped_column(Integer)
    service: Mapped[str] = mapped_column(String(32))
    content: Mapped[dict] = mapped_column(JSON)


class ProviderBudget(Base):
    __tablename__ = "provider_budgets"
    day: Mapped[str] = mapped_column(String(10), primary_key=True)
    reserved: Mapped[int] = mapped_column(Integer, default=0)


class Postmortem(Base):
    __tablename__ = "postmortems"
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), primary_key=True)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    content: Mapped[dict] = mapped_column(JSON)
    updated: Mapped[float] = mapped_column(Float, default=now)


class IncidentMemory(Base):
    __tablename__ = "incident_memory"
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), primary_key=True)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    service: Mapped[str] = mapped_column(String(32))
    content: Mapped[str] = mapped_column(Text)
    embedding: Mapped[list] = mapped_column(Embedding)
    reviewed: Mapped[bool] = mapped_column(Boolean, default=False)
    created: Mapped[float] = mapped_column(Float, default=now)


class MonitoredService(Base):
    __tablename__ = "monitored_services"
    __table_args__ = (UniqueConstraint("tenant", "namespace", "name"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    namespace: Mapped[str] = mapped_column(String(63))
    name: Mapped[str] = mapped_column(String(63))
    last_seen: Mapped[float] = mapped_column(Float, default=now)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict)


class SLOPolicy(Base):
    __tablename__ = "slo_policies"
    __table_args__ = (UniqueConstraint("tenant", "namespace", "service"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    namespace: Mapped[str] = mapped_column(String(63))
    service: Mapped[str] = mapped_column(String(63))
    created: Mapped[float] = mapped_column(Float, default=now)
    objective: Mapped[float] = mapped_column(Float, default=0.99)
    minimum_requests: Mapped[int] = mapped_column(Integer, default=20)
    missing_after: Mapped[int] = mapped_column(Integer, default=180)
    maintenance_until: Mapped[float] = mapped_column(Float, default=0)
    escalate_after: Mapped[int] = mapped_column(Integer, default=900)


class ExternalSignal(Base):
    __tablename__ = "connector_signals"
    __table_args__ = (UniqueConstraint("tenant", "external_id"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    external_id: Mapped[str] = mapped_column(String(128))
    source: Mapped[str] = mapped_column(String(32))
    kind: Mapped[str] = mapped_column(String(32))
    namespace: Mapped[str] = mapped_column(String(63))
    service: Mapped[str] = mapped_column(String(63), index=True)
    observed: Mapped[float] = mapped_column(Float, index=True)
    received: Mapped[float] = mapped_column(Float, default=now)
    payload: Mapped[dict] = mapped_column(JSON)


class ExternalAlert(Base):
    __tablename__ = "external_alerts"
    __table_args__ = (UniqueConstraint("tenant", "fingerprint"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    fingerprint: Mapped[str] = mapped_column(String(160))
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    status: Mapped[str] = mapped_column(String(20), default="firing")
    last_seen: Mapped[float] = mapped_column(Float, default=now)
    escalated: Mapped[bool] = mapped_column(Boolean, default=False)


class ExternalAlertCursor(Base):
    """Durable generic-monitoring state watermark, independent of raw signal retention."""

    __tablename__ = "external_alert_cursors"
    tenant: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(160), primary_key=True)
    observed: Mapped[float] = mapped_column(Float)
    status: Mapped[str] = mapped_column(String(20))
    instance_scoped: Mapped[bool] = mapped_column(Boolean)


configure()
