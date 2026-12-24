"""Tenant-isolated connector lifecycle, with no inbound access to customer infrastructure."""

from __future__ import annotations

import secrets
import os
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from argus import db, restricted_metrics
from argus.connector_models import ManagedConnector
from argus.production import ensure_configured
from argus.safety import actor, connector_actor, digest, operator

router = APIRouter(prefix="/v1/infrastructure", dependencies=[Depends(ensure_configured)])
TOKEN_TTL = 30 * 86400
HEARTBEAT_TIMEOUT = 180
Integration = Literal[
    "kubernetes",
    "prometheus",
    "loki",
    "github",
    "alertmanager",
    "opentelemetry",
    "ingest",
    "cloudwatch",
    "ecs",
    "bitbucket",
]
Health = Literal["healthy", "degraded", "disabled"]


class ConnectorInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(pattern=r"^[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?$")
    environment: str = Field(pattern=r"^[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?$")


class Heartbeat(BaseModel):
    model_config = ConfigDict(extra="forbid")
    integrations: dict[Integration, Health] = Field(max_length=10)
    discovered_services: int = Field(ge=0, le=10000)


def new_token(s, tenant):
    raw = secrets.token_urlsafe(36)
    token = db.AccessToken(digest=digest(raw), tenant=tenant, role="connector", expires=db.now() + TOKEN_TTL)
    s.add(token)
    s.flush()
    return raw, token


def describe(row, token):
    now = db.now()
    if token.revoked:
        status = "revoked"
    elif token.expires <= now:
        status = "expired"
    elif row.last_seen is None:
        status = "pending"
    elif now - row.last_seen > HEARTBEAT_TIMEOUT:
        status = "offline"
    elif "degraded" in row.integrations.values():
        status = "degraded"
    else:
        status = "online"
    return {
        "id": row.id,
        "name": row.name,
        "environment": row.environment,
        "created": row.created,
        "expires_at": token.expires,
        "last_seen": row.last_seen,
        "status": status,
        "integrations": row.integrations,
        "discovered_services": row.discovered_services,
        "heartbeat_timeout_seconds": HEARTBEAT_TIMEOUT,
    }


def owned(s, tenant, connector_id, lock=False):
    query = select(ManagedConnector).where(ManagedConnector.tenant == tenant, ManagedConnector.id == connector_id)
    if lock:
        query = query.with_for_update()
    row = s.scalar(query)
    if not row:
        raise HTTPException(404, "Connector not found")
    token = s.get(db.AccessToken, row.token_digest, with_for_update=lock)
    return row, token


@router.post("/connectors", status_code=201)
def register(body: ConnectorInput, response: Response, tenant=Depends(operator)):
    response.headers["Cache-Control"] = "no-store"
    with db.Session() as s:
        # Serialize registration so a workspace cannot race past its connector quota.
        s.get(db.Workspace, tenant, with_for_update=True)
        if restricted_metrics.enabled():
            restricted_metrics.lock_active_workspace(s, tenant)
            if body.name != restricted_metrics.CONNECTOR_NAME or body.environment != restricted_metrics.NAMESPACE:
                raise HTTPException(422, "Use the restricted generic connector name and namespace")
            if s.scalar(select(ManagedConnector.id).where(ManagedConnector.tenant == tenant).limit(1)):
                raise HTTPException(409, "Restricted workspace permits one managed connector; rotate its token")
        if len(list(s.scalars(select(ManagedConnector.id).where(ManagedConnector.tenant == tenant).limit(100)))) >= 100:
            raise HTTPException(409, "Connector limit reached")
        raw, token = new_token(s, tenant)
        row = ManagedConnector(tenant=tenant, token_digest=token.digest, **body.model_dump())
        s.add(row)
        try:
            s.flush()
        except IntegrityError as exc:
            raise HTTPException(409, "Connector name already registered in this environment") from exc
        db.record_audit(s, tenant, "connector.registered", connector_id=row.id, token_id=token.id)
        s.commit()
        return {**describe(row, token), "token": raw}


@router.get("/connectors")
def connectors(tenant=Depends(actor)):
    with db.Session() as s:
        pairs = s.execute(
            select(ManagedConnector, db.AccessToken)
            .join(db.AccessToken, ManagedConnector.token_digest == db.AccessToken.digest)
            .where(ManagedConnector.tenant == tenant)
            .order_by(ManagedConnector.created)
        )
        return [describe(row, token) for row, token in pairs]


@router.post("/connectors/{connector_id}/rotate")
def rotate(connector_id: str, response: Response, tenant=Depends(operator)):
    response.headers["Cache-Control"] = "no-store"
    with db.Session() as s:
        if restricted_metrics.enabled():
            restricted_metrics.lock_active_workspace(s, tenant)
        row, old_token = owned(s, tenant, connector_id, lock=True)
        old_token.revoked = True
        raw, token = new_token(s, tenant)
        row.token_digest = token.digest
        row.last_seen = None
        row.integrations = {}
        row.discovered_services = 0
        db.record_audit(s, tenant, "connector.rotated", connector_id=row.id, token_id=token.id)
        s.commit()
        return {**describe(row, token), "token": raw}


@router.post("/connectors/{connector_id}/revoke")
def revoke(connector_id: str, tenant=Depends(operator)):
    with db.Session() as s:
        if restricted_metrics.enabled():
            s.get(db.Workspace, tenant, with_for_update=True)
        row, token = owned(s, tenant, connector_id, lock=True)
        if not token.revoked:
            token.revoked = True
            db.record_audit(s, tenant, "connector.revoked", connector_id=row.id, token_id=token.id)
            s.commit()
        return describe(row, token)


@router.get("/connectors/{connector_id}/test")
def test_connection(connector_id: str, tenant=Depends(actor)):
    """Inspect the last authenticated heartbeat, never probe internal URLs from the server."""
    with db.Session() as s:
        row, token = owned(s, tenant, connector_id)
        return describe(row, token)


@router.post("/heartbeat")
def heartbeat(body: Heartbeat, authorization: str = Header(), tenant=Depends(connector_actor)):
    with db.Session() as s:
        if restricted_metrics.enabled():
            restricted_metrics.lock_active_workspace(s, tenant)
            restricted_metrics.validate_heartbeat(body.integrations, body.discovered_services)
            restricted_metrics.active_connector(s, tenant, authorization)
        # Recheck the token binding under the row lock so rotation/revocation races fail closed.
        key = digest(authorization[7:])
        row = s.scalar(
            select(ManagedConnector)
            .where(ManagedConnector.tenant == tenant, ManagedConnector.token_digest == key)
            .with_for_update()
        )
        if not row:
            raise HTTPException(404, "Managed connector required")
        token = s.get(db.AccessToken, key, with_for_update=True)
        if not token or token.revoked or token.expires <= db.now():
            raise HTTPException(401, "Connector credential expired or revoked")
        previous = describe(row, token)["status"]
        row.last_seen = db.now()
        row.integrations = body.integrations
        row.discovered_services = body.discovered_services
        status = describe(row, token)["status"]
        if previous != status:
            db.record_audit(s, tenant, "connector.connection_changed", connector_id=row.id, status=status)
        s.commit()
        return {"status": status, "server_time": row.last_seen}


@router.get("/reader-ready")
def reader_ready(response: Response, authorization: str = Header(), tenant=Depends(connector_actor)):
    """Read-only preflight: verify the restricted workspace and managed token."""
    if (
        not restricted_metrics.enabled()
        or os.getenv("ARGUS_PRODUCTION") != "1"
        or os.getenv("ARGUS_PUBLIC_DEMO") != "0"
        or os.getenv("ARGUS_PROVIDER", "deterministic") != "deterministic"
    ):
        raise HTTPException(403, "Restricted metrics profile required")
    response.headers["Cache-Control"] = "no-store"
    with db.Session() as s:
        restricted_metrics.lock_active_workspace(s, tenant)
        restricted_metrics.active_connector(s, tenant, authorization)
    return {
        "public": False,
        "production": True,
        "restricted_metrics_only": True,
        "provider": "deterministic",
        "managed_connector_active": True,
    }
