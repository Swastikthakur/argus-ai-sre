"""Fault vocabulary and access policy. No shell commands or external targets."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets

from fastapi import Header, HTTPException
from sqlalchemy import select, func

from argus import db
from argus.enterprise_models import OrganizationWorkspace

SERVICES = ("gateway", "users", "orders", "inventory", "payments", "notifications")
DEPENDENCIES = {
    "gateway": ["users", "orders"],
    "orders": ["inventory", "payments", "notifications"],
    "users": [],
    "inventory": [],
    "payments": [],
    "notifications": [],
}
FAULTS = {
    "service_crash": "Service unavailable (simulated process failure)",
    "elevated_error_rate": "Elevated application errors",
    "database_connectivity": "Database access failure",
    "slow_database_queries": "Slow database operation",
    "memory_pressure": "Bounded memory allocation",
    "cpu_saturation": "Bounded CPU workload",
    "cache_unavailability": "Cache dependency unavailable",
    "broken_dependency": "Broken service dependency",
    "misconfigured_env": "Invalid demo configuration",
    "faulty_deployment": "Faulty demo release",
    "queue_backlog": "Notification queue delay",
    "increased_latency": "Injected response latency",
    "intermittent_network": "Intermittent dependency failure",
    "pool_exhaustion": "Connection pool unavailable",
    "downstream_timeout": "Downstream call timeout",
}
SLOW = {
    "slow_database_queries",
    "memory_pressure",
    "cpu_saturation",
    "queue_backlog",
    "increased_latency",
    "downstream_timeout",
}
INTERNAL_KEY = os.getenv("ARGUS_INTERNAL_KEY", "local-development-only")
if os.getenv("ARGUS_PRODUCTION") == "1" and (
    len(INTERNAL_KEY) < 32 or INTERNAL_KEY in ("local-development-only", "local-compose-isolated-demo-key")
):
    raise RuntimeError("Production mode requires a unique internal connector secret.")


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_workspace():
    if os.getenv("ARGUS_PRODUCTION") == "1":
        raise HTTPException(403, "Anonymous workspaces disabled in production")
    token = secrets.token_urlsafe(36)
    with db.Session() as s:
        if (
            os.getenv("ARGUS_PUBLIC_DEMO") == "1"
            and s.scalar(select(func.count()).select_from(db.Workspace).where(db.Workspace.created > db.now() - 86400))
            >= 100
        ):
            raise HTTPException(429, "Daily workspace limit reached")
        ws = db.Workspace(token_hash=digest(token))
        s.add(ws)
        s.flush()
        tenant = ws.id
        db.record_audit(s, tenant, "workspace.created")
        s.commit()
    return tenant, token


def session_actor(
    authorization: str = Header(default=""), x_argus_workspace: str = Header(default="")
) -> tuple[str, str]:
    workspace_id = x_argus_workspace if isinstance(x_argus_workspace, str) else ""
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "Bearer token required")
    production = os.getenv("ARGUS_PRODUCTION") == "1"
    raw = authorization[7:]
    with db.Session() as s:
        if not production:
            workspace = s.scalar(select(db.Workspace).where(db.Workspace.token_hash == digest(raw)))
            if workspace is not None and workspace.created > db.now() - 86400:
                if s.get(OrganizationWorkspace, workspace.id) is not None:
                    raise HTTPException(403, "Enterprise workspaces are unavailable in demo mode")
                if workspace_id and workspace_id != workspace.id:
                    raise HTTPException(403, "Token is bound to another workspace")
                return workspace.id, "operator"
        token = s.get(db.AccessToken, digest(raw))
        if token and not token.revoked and token.expires > db.now() and (not production or token.role == "connector"):
            if not production and s.get(OrganizationWorkspace, token.tenant) is not None:
                raise HTTPException(403, "Enterprise workspaces are unavailable in demo mode")
            if workspace_id and workspace_id != token.tenant:
                raise HTTPException(403, "Token is bound to another workspace")
            return token.tenant, token.role
    if production:
        from argus.identity import authenticate

        tenant, role = authenticate(raw, workspace_id)
        with db.Session() as s:
            if s.get(db.Workspace, tenant) is None:
                raise HTTPException(403, "Workspace not provisioned")
        return tenant, role
    raise HTTPException(401, "Invalid or expired session")


def actor(authorization: str = Header(default=""), x_argus_workspace: str = Header(default="")) -> str:
    tenant, role = session_actor(authorization, x_argus_workspace)
    if role not in ("operator", "viewer", "approver"):
        raise HTTPException(403, "Workspace access role required")
    return tenant


def operator(authorization: str = Header(default=""), x_argus_workspace: str = Header(default="")) -> str:
    tenant, role = session_actor(authorization, x_argus_workspace)
    if role != "operator":
        raise HTTPException(403, "Operator role required")
    return tenant


def approver(authorization: str = Header(default=""), x_argus_workspace: str = Header(default="")) -> str:
    tenant, role = session_actor(authorization, x_argus_workspace)
    if role != ("approver" if os.getenv("ARGUS_PRODUCTION") == "1" else "operator"):
        raise HTTPException(403, "Approval role required")
    return tenant


def require_lab():
    if os.getenv("ARGUS_PRODUCTION") == "1":
        raise HTTPException(403, "Synthetic fault controls disabled in enterprise mode")


def scoped_token(tenant: str, role: str, ttl: int = 86400):
    if role not in ("viewer", "connector", "approver"):
        raise ValueError("Invalid access role")
    raw = secrets.token_urlsafe(36)
    with db.Session() as s:
        s.add(db.AccessToken(digest=digest(raw), tenant=tenant, role=role, expires=db.now() + ttl))
        db.record_audit(s, tenant, "access_token.created", role=role)
        s.commit()
    return raw


def viewer_token(tenant: str):
    return scoped_token(tenant, "viewer")


def connector_actor(authorization: str = Header(default=""), x_argus_workspace: str = Header(default="")) -> str:
    tenant, role = session_actor(authorization, x_argus_workspace)
    if role != "connector":
        raise HTTPException(403, "Connector role required")
    if os.getenv("ARGUS_PUBLIC_DEMO") == "1":
        raise HTTPException(403, "External connectors disabled in public demo")
    return tenant


def assert_internal(key: str, tenant: str) -> None:
    require_lab()
    if not hmac.compare_digest(key, INTERNAL_KEY):
        raise HTTPException(403, "Internal demo service only")
    with db.Session() as s:
        if s.get(db.Workspace, tenant) is None:
            raise HTTPException(404, "Workspace not found")
        if s.get(OrganizationWorkspace, tenant) is not None:
            raise HTTPException(403, "Enterprise workspaces cannot be used by the synthetic lab")


def active_fault(tenant: str, service: str):
    with db.Session() as s:
        return s.scalar(
            select(db.Fault)
            .where(
                db.Fault.tenant == tenant,
                db.Fault.service == service,
                db.Fault.active.is_(True),
                db.Fault.expires > db.now(),
            )
            .order_by(db.Fault.started.desc())
        )


def inject(tenant: str, service: str, kind: str, duration: int, intensity: int = 1):
    if service not in SERVICES or kind not in FAULTS:
        raise HTTPException(422, "Unknown demo service or fault")
    if kind == "queue_backlog" and service != "notifications":
        raise HTTPException(422, "Queue backlog applies to notifications only")
    if not 1 <= duration <= 300 or not 1 <= intensity <= 3:
        raise HTTPException(422, "Fault limits: 1–300 seconds, intensity 1–3")
    with db.Session() as s:
        workspace = s.scalar(select(db.Workspace).where(db.Workspace.id == tenant).with_for_update())
        if workspace is None or workspace.emergency:
            raise HTTPException(409, "Emergency stop is active")
        if os.getenv("ARGUS_PUBLIC_DEMO") == "1" and workspace.fault_reserved >= 10:
            raise HTTPException(429, "Workspace fault budget reached")
        recent = s.scalar(select(db.Fault).where(db.Fault.tenant == tenant, db.Fault.started > db.now() - 3))
        if recent:
            raise HTTPException(429, "Wait before introducing another fault")
        if s.scalar(
            select(db.Fault).where(
                db.Fault.tenant == tenant,
                db.Fault.service == service,
                db.Fault.active.is_(True),
                db.Fault.expires > db.now(),
            )
        ):
            raise HTTPException(409, "Service already has an active fault")
        fault = db.Fault(tenant=tenant, service=service, kind=kind, expires=db.now() + duration, intensity=intensity)
        workspace.fault_reserved += 1
        s.add(fault)
        s.flush()
        if kind in ("faulty_deployment", "misconfigured_env"):
            s.add(
                db.Deployment(
                    tenant=tenant,
                    service=service,
                    version="demo-candidate",
                    event="Controlled configuration or deployment change",
                )
            )
        db.record_audit(s, tenant, "fault.injected", service=service, kind=kind, duration=duration)
        s.commit()
        return fault.id
