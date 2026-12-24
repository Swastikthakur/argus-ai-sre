"""Versioned API for a real, isolated demo incident lifecycle."""

from __future__ import annotations
from contextlib import asynccontextmanager
import asyncio
import os
import time
import json
from collections import defaultdict, deque
from fastapi import FastAPI, Depends, HTTPException, Request, Header
from fastapi.responses import StreamingResponse, JSONResponse, PlainTextResponse
from fastapi.exceptions import RequestValidationError
from sqlalchemy.exc import OperationalError
from pydantic import BaseModel, Field, StrictBool
from sqlalchemy import select, func
from argus import db
from argus.safety import (
    actor,
    session_actor,
    operator,
    approver,
    require_lab,
    viewer_token,
    scoped_token,
    connector_actor,
    create_workspace,
    inject,
    SERVICES,
    DEPENDENCIES,
    FAULTS,
)
from argus.production import (
    Batch,
    PolicyInput,
    ensure_configured,
    ingest,
    install_policy,
    inventory,
    signal_list,
    sweep,
)
from argus.demo import generate_traffic
from argus.knowledge import seed, retrieve
from packages.telemetry.collect import spans, serial, aggregate
from packages.telemetry.detection import detect
from packages.agents.investigate import investigate
from packages.remediation.actions import decide, emergency_stop, verify_recovery
from argus.enterprise import router as enterprise_router
from argus.browser_auth import router as browser_auth_router
from argus.declared_topology import router as topology_router
from argus.operational_evidence import router as operational_evidence_router
from argus.business_context import router as business_context_router
from argus.infrastructure import router as infrastructure_router
from argus.staging_remediation import router as staging_router
from argus.recovery_evidence import router as recovery_review_router
from argus.security_controls import router as security_router, distributed_allow
from argus.request_limits import RequestBodyLimit
from prometheus_client import CollectorRegistry, Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST


@asynccontextmanager
async def lifespan(app):
    from argus.identity import assert_production_config

    assert_production_config()
    db.init_db()
    from argus.restricted_metrics import assert_clean

    assert_clean()
    yield


app = FastAPI(title="ARGUS AI SRE", version="0.1.0", lifespan=lifespan)
for router in (
    enterprise_router,
    infrastructure_router,
    staging_router,
    recovery_review_router,
    security_router,
    browser_auth_router,
    topology_router,
    operational_evidence_router,
    business_context_router,
):
    app.include_router(router)
app.add_middleware(RequestBodyLimit)
registry = CollectorRegistry()
api_requests = Counter(
    "argus_api_requests_total", "Control plane requests", ["method", "route", "status"], registry=registry
)
api_latency = Histogram(
    "argus_api_request_duration_seconds", "Control plane response latency", ["method", "route"], registry=registry
)
limits: dict[str, deque[float]] = defaultdict(deque)


@app.middleware("http")
async def rate_limit(request: Request, call_next):
    from argus import restricted_metrics

    if restricted_metrics.enabled() and not restricted_metrics.allow_route(request.method, request.url.path):
        return JSONResponse({"detail": "Mutation disabled in restricted metrics profile"}, status_code=403)
    ip = request.client.host if request.client else "unknown"
    if request.url.path not in ("/health", "/ready", "/metrics"):
        if os.getenv("ARGUS_PRODUCTION") == "1":
            try:
                token = request.headers.get("authorization", "")
                ip_ok = await asyncio.to_thread(distributed_allow, "ip:" + ip, 600)
                actor_ok = (
                    await asyncio.to_thread(distributed_allow, token, 120) if token.startswith("Bearer ") else True
                )
                permitted = ip_ok and actor_ok
            except OperationalError:
                return JSONResponse({"detail": "Rate limit store temporarily unavailable"}, status_code=503)
        else:
            if len(limits) > 10000:
                limits.clear()
            bucket = limits[ip]
            current = time.monotonic()
            while bucket and bucket[0] < current - 60:
                bucket.popleft()
            permitted = len(bucket) < 120
            if permitted:
                bucket.append(current)
        if not permitted:
            return JSONResponse({"detail": "Rate limit exceeded"}, status_code=429, headers={"Retry-After": "60"})
    started = time.monotonic()
    request_id = db.uid()
    response = await call_next(request)
    route = getattr(request.scope.get("route"), "path", "unmatched")
    method = (
        request.method if request.method in ("GET", "POST", "PATCH", "DELETE", "PUT", "HEAD", "OPTIONS") else "OTHER"
    )
    api_requests.labels(method, route, str(response.status_code)).inc()
    api_latency.labels(method, route).observe(time.monotonic() - started)
    response.headers["X-Request-ID"] = request_id
    return response


@app.get("/metrics", include_in_schema=False)
def control_metrics():
    if os.getenv("ARGUS_PUBLIC_DEMO") == "1":
        raise HTTPException(404, "Not found")
    return PlainTextResponse(generate_latest(registry).decode(), media_type=CONTENT_TYPE_LATEST)


@app.exception_handler(RequestValidationError)
async def invalid_request(request: Request, exc: RequestValidationError):
    # Do not echo untrusted input (including NaN/Infinity, credentials, or
    # raw customer payloads) through the default JSON validation response.
    return JSONResponse({"detail": "Invalid request data", "errors": len(exc.errors())}, status_code=422)


@app.exception_handler(OperationalError)
async def unavailable_database(request: Request, exc: OperationalError):
    return JSONResponse({"detail": "Database temporarily unavailable; retry safely"}, status_code=503)


class Traffic(BaseModel):
    count: int = Field(3, ge=1, le=10)


class FaultInput(BaseModel):
    service: str
    kind: str
    duration: int = Field(120, ge=1, le=300)
    intensity: int = Field(1, ge=1, le=3)


class Decision(BaseModel):
    action: str


class ExternalClosure(BaseModel):
    confirmed: StrictBool


class Search(BaseModel):
    query: str = Field(min_length=2, max_length=300)
    service: str | None = None


def incident_dict(i):
    result = {
        k: getattr(i, k)
        for k in (
            "id",
            "service",
            "title",
            "severity",
            "status",
            "detected",
            "investigated",
            "recovered",
            "root_cause",
            "source",
            "namespace",
            "evidence",
            "hypotheses",
            "timeline",
            "affected",
            "postmortem",
            "usage",
        )
    }
    # Additive/read-only field; historical records without a new assessment
    # deliberately remain unassessed, not retrospectively labelled.
    result["causal_assessment"] = (i.usage or {}).get("causal_assessment")
    result["business_context"] = (i.usage or {}).get("business_context")
    return result


def scoped(s, tenant, id):
    result = s.scalar(select(db.Incident).where(db.Incident.id == id, db.Incident.tenant == tenant))
    if not result:
        raise HTTPException(404, "Incident not found")
    return result


@app.get("/")
def root():
    return {"service": "ARGUS", "mode": os.getenv("ARGUS_DEMO_MODE", "embedded"), "docs": "/docs"}


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/ready")
def ready():
    with db.Session() as s:
        s.execute(select(1))
    return {"status": "ready"}


@app.get("/v1/config")
def config():
    return {
        "provider": os.getenv("ARGUS_PROVIDER", "deterministic"),
        "mode": os.getenv("ARGUS_DEMO_MODE", "embedded"),
        "faults": FAULTS,
        "public": os.getenv("ARGUS_PUBLIC_DEMO") == "1",
        "production": os.getenv("ARGUS_PRODUCTION") == "1",
        "restricted_metrics_only": os.getenv("ARGUS_RESTRICTED_METRICS_ONLY") == "1",
    }


@app.get("/v1/auth/me")
def identity(session=Depends(session_actor)):
    tenant, role = session
    if role == "connector":
        raise HTTPException(403, "Connector credentials do not authorize workspace access")
    return {"workspace_id": tenant, "role": role}


@app.post("/v1/auth/demo", status_code=201)
def demo():
    tenant, token = create_workspace()
    seed(tenant)
    return {"workspace_id": tenant, "token": token, "role": "operator"}


@app.post("/v1/auth/viewer", status_code=201)
def viewer(tenant=Depends(operator)):
    if os.getenv("ARGUS_PRODUCTION") == "1":
        raise HTTPException(403, "Viewer access is controlled by enterprise identity")
    return {"token": viewer_token(tenant), "role": "viewer"}


@app.get("/v1/services")
def services(tenant=Depends(actor)):
    metrics = {r["service"]: r for r in aggregate(tenant)}
    return [
        {
            "name": n,
            "dependencies": DEPENDENCIES[n],
            "telemetry": metrics.get(n),
            "state": (
                "degraded" if metrics[n]["latest_status"] >= 500 or metrics[n]["latest_origin_error"] else "healthy"
            )
            if n in metrics
            else "unobserved",
        }
        for n in SERVICES
    ]


@app.post("/v1/traffic")
async def traffic(body: Traffic, tenant=Depends(operator)):
    require_lab()
    with db.Session() as s:
        workspace = s.scalar(select(db.Workspace).where(db.Workspace.id == tenant).with_for_update())
        if workspace is None or workspace.emergency:
            raise HTTPException(409, "Emergency stop is active")
        if os.getenv("ARGUS_PUBLIC_DEMO") == "1" and workspace.traffic_reserved + body.count > 60:
            raise HTTPException(429, "Workspace traffic budget reached")
        workspace.traffic_reserved += body.count
        s.commit()
    result = await generate_traffic(tenant, body.count)
    return {"requests": result, "incidents": detect(tenant)}


@app.post("/v1/faults", status_code=201)
def faults(body: FaultInput, tenant=Depends(operator)):
    require_lab()
    return {"id": inject(tenant, body.service, body.kind, body.duration, body.intensity)}


@app.get("/v1/faults")
def list_faults(tenant=Depends(actor)):
    with db.Session() as s:
        return [
            {
                "id": f.id,
                "service": f.service,
                "kind": f.kind,
                "expires": f.expires,
                "active": f.active and f.expires > db.now(),
            }
            for f in s.scalars(
                select(db.Fault).where(db.Fault.tenant == tenant).order_by(db.Fault.started.desc()).limit(100)
            )
        ]


@app.post("/v1/detect")
def scan(tenant=Depends(operator)):
    require_lab()
    return {"incidents": detect(tenant)}


@app.get("/v1/incidents")
def incidents(limit: int = 30, offset: int = 0, tenant=Depends(actor)):
    with db.Session() as s:
        return [
            incident_dict(i)
            for i in s.scalars(
                select(db.Incident)
                .where(db.Incident.tenant == tenant)
                .order_by(db.Incident.detected.desc())
                .limit(min(max(1, limit), 100))
                .offset(max(0, offset))
            )
        ]


@app.get("/v1/incidents/{id}")
def incident(id: str, tenant=Depends(actor)):
    with db.Session() as s:
        return incident_dict(scoped(s, tenant, id))


@app.post("/v1/incidents/{id}/investigate")
def investigate_route(id: str, tenant=Depends(operator)):
    with db.Session() as s:
        incident = scoped(s, tenant, id)
        external = incident.source == "external"
        workspace = s.get(db.Workspace, tenant)
        if workspace is None or workspace.emergency:
            raise HTTPException(409, "Emergency stop is active")
    if external:
        from argus.external_investigation import investigate_external

        return incident_dict(investigate_external(tenant, id))
    require_lab()
    return incident_dict(investigate(tenant, id))


@app.get("/v1/approvals")
def approvals(tenant=Depends(actor)):
    with db.Session() as s:
        return [
            {"id": a.id, "incident_id": a.incident_id, "status": a.status, "proposal": a.proposal}
            for a in s.scalars(select(db.Approval).where(db.Approval.tenant == tenant).limit(100))
        ]


@app.post("/v1/approvals/{id}")
async def approve(id: str, body: Decision, tenant=Depends(approver)):
    return await decide(tenant, id, body.action)


@app.post("/v1/incidents/{id}/verify")
async def reverify(id: str, tenant=Depends(operator)):
    return await verify_recovery(tenant, id)


@app.post("/v1/incidents/{id}/close")
def close_external(id: str, body: ExternalClosure, tenant=Depends(operator)):
    if body.confirmed is not True:
        raise HTTPException(422, "Explicit operator confirmation required")
    from argus.production import close_external_incident

    return close_external_incident(tenant, id)


@app.post("/v1/incidents/{id}/memory/review")
def review_memory(id: str, body: Decision, tenant=Depends(operator)):
    if body.action not in ("approve", "reject"):
        raise HTTPException(422, "Expected approve or reject")
    with db.Session() as s:
        memory = s.scalar(
            select(db.IncidentMemory).where(db.IncidentMemory.tenant == tenant, db.IncidentMemory.incident_id == id)
        )
        if not memory:
            raise HTTPException(404, "No verified incident candidate")
        memory.reviewed = body.action == "approve"
        db.record_audit(s, tenant, "memory.reviewed", incident=id, reviewed=memory.reviewed)
        s.commit()
        return {"reviewed": memory.reviewed}


@app.get("/v1/metrics")
def metrics(tenant=Depends(actor)):
    return aggregate(tenant)


@app.get("/v1/logs")
def logs(limit: int = 100, tenant=Depends(actor)):
    return [serial(r) for r in spans(tenant, min(max(limit, 1), 200))]


@app.get("/v1/traces")
def traces(tenant=Depends(actor)):
    groups = {}
    for s in spans(tenant, 300):
        groups.setdefault(s.trace_id, []).append(serial(s))
    return [
        {"trace_id": trace, "spans": sorted(rows, key=lambda r: r["started"])}
        for trace, rows in list(groups.items())[:50]
    ]


@app.get("/v1/deployments")
def deployments(tenant=Depends(actor)):
    with db.Session() as s:
        return [
            {"id": r.id, "service": r.service, "version": r.version, "event": r.event, "created": r.created}
            for r in s.scalars(
                select(db.Deployment)
                .where(db.Deployment.tenant == tenant)
                .order_by(db.Deployment.created.desc())
                .limit(100)
            )
        ]


@app.post("/v1/runbooks/search")
def search(body: Search, tenant=Depends(actor)):
    return retrieve(tenant, body.query, body.service)


@app.get("/v1/runbooks")
def runbooks(tenant=Depends(actor)):
    with db.Session() as s:
        return [
            {"id": r.id, "title": r.title, "service": r.service, "text": r.text, "verified": r.verified}
            for r in s.scalars(select(db.Runbook).where(db.Runbook.tenant == tenant))
        ]


@app.get("/v1/postmortems")
def postmortems(tenant=Depends(actor)):
    with db.Session() as s:
        return [
            {"incident_id": r.id, **r.postmortem}
            for r in s.scalars(select(db.Incident).where(db.Incident.tenant == tenant))
            if r.postmortem
        ]


@app.get("/v1/audit/verify")
def verify_audit_route(tenant=Depends(actor)):
    return db.verify_audit(tenant)


@app.get("/v1/audit")
def audit(tenant=Depends(actor)):
    with db.Session() as s:
        return [
            {"id": r.id, "event": r.event, "payload": r.payload, "created": r.created}
            for r in s.scalars(
                select(db.Audit).where(db.Audit.tenant == tenant).order_by(db.Audit.id.desc()).limit(100)
            )
        ]


@app.get("/v1/analytics")
def analytics(tenant=Depends(actor)):
    with db.Session() as s:
        rows = list(s.scalars(select(db.Incident).where(db.Incident.tenant == tenant)))
        investigation_rows = list(s.scalars(select(db.Investigation).where(db.Investigation.tenant == tenant)))
        resolved = [r for r in rows if r.recovered is not None]
        investigated = [r for r in rows if r.investigated is not None]
        token_counts = [r.usage.get("tokens", 0) for r in investigation_rows]
        return {
            "incidents": len(rows),
            "open": sum(r.status not in ("resolved", "cancelled") for r in rows),
            "resolved": len(resolved),
            "mean_investigation_seconds": sum(r.investigated - r.detected for r in investigated) / len(investigated)
            if investigated
            else None,
            "mean_recovery_seconds": sum(r.recovered - r.detected for r in resolved) / len(resolved)
            if resolved
            else None,
            "tokens": sum(token_counts) if all(type(x) is int and x >= 0 for x in token_counts) else None,
            "severity": {sev: sum(r.severity == sev for r in rows) for sev in ("P1", "P2", "P3")},
            "queue_depth": s.scalar(
                select(func.count()).select_from(db.Job).where(db.Job.tenant == tenant, db.Job.status == "queued")
            ),
        }


@app.post("/v1/emergency-stop")
def stop(tenant=Depends(operator)):
    emergency_stop(tenant)
    return {"stopped": True}


@app.get("/v1/events")
async def events(tenant=Depends(actor)):
    async def stream():
        for _ in range(10):
            yield "data: " + json.dumps(analytics(tenant)) + "\n\n"
            await asyncio.sleep(2)

    return StreamingResponse(stream(), media_type="text/event-stream")


@app.get("/v1/evaluation")
def evaluation(tenant=Depends(actor)):
    from pathlib import Path

    path = Path(os.getenv("ARGUS_EVALUATION_PATH", "docs/evaluation-results.json"))
    if not path.exists():
        return {"status": "not_run", "description": "Run the reproducible evaluation locally to produce results."}
    return json.loads(path.read_text())


@app.get("/v1/diagnostics")
def diagnostics(tenant=Depends(actor)):
    # Public workspace must not inspect infrastructure-wide logs and metrics.
    from packages.telemetry.connectors import postgres_ready, redis_ready, prometheus_health

    result = {"database": postgres_ready(), "redis": redis_ready()}
    if os.getenv("ARGUS_PUBLIC_DEMO") != "1":
        result["prometheus"] = prometheus_health()
    with db.Session() as s:
        db.record_audit(s, tenant, "diagnostics.checked")
        s.commit()
    return result


@app.post("/v1/auth/connector", status_code=201)
def create_connector(tenant=Depends(operator)):
    ensure_configured()
    return {
        "token": scoped_token(tenant, "connector", 86400 * 30),
        "role": "connector",
        "expires_in_seconds": 86400 * 30,
    }


@app.get("/v1/auth/tokens")
def access_tokens(tenant=Depends(operator)):
    with db.Session() as s:
        rows = s.scalars(select(db.AccessToken).where(db.AccessToken.tenant == tenant).limit(100))
        return [{"id": r.id, "role": r.role, "expires": r.expires, "revoked": r.revoked} for r in rows]


@app.post("/v1/auth/tokens/{token_id}/revoke")
def revoke_token(token_id: str, tenant=Depends(operator)):
    with db.Session() as s:
        row = s.scalar(
            select(db.AccessToken)
            .where(db.AccessToken.id == token_id, db.AccessToken.tenant == tenant)
            .with_for_update()
        )
        if row is None:
            raise HTTPException(404, "Token not found")
        row.revoked = True
        db.record_audit(s, tenant, "access_token.revoked", token_id=token_id, role=row.role)
        s.commit()
    return {"revoked": True}


@app.post("/v1/monitor/policy", status_code=201)
def policy(body: PolicyInput, tenant=Depends(operator)):
    return {"id": install_policy(tenant, body)}


@app.get("/v1/monitor/policies")
def monitor_policies(tenant=Depends(actor)):
    ensure_configured()
    with db.Session() as session:
        rows = session.scalars(select(db.SLOPolicy).where(db.SLOPolicy.tenant == tenant).limit(500))
        return [
            {
                key: getattr(row, key)
                for key in (
                    "namespace",
                    "service",
                    "objective",
                    "minimum_requests",
                    "missing_after",
                    "escalate_after",
                    "maintenance_until",
                )
            }
            for row in rows
        ]


@app.get("/v1/monitor/services")
def monitor_services(tenant=Depends(actor)):
    ensure_configured()
    return inventory(tenant)


@app.get("/v1/monitor/signals")
def monitor_signals(namespace: str | None = None, service: str | None = None, tenant=Depends(actor)):
    ensure_configured()
    return signal_list(tenant, namespace, service)


@app.post("/v1/monitor/ingest")
def monitor_ingest(body: Batch, tenant=Depends(connector_actor), authorization: str = Header(default="")):
    return ingest(tenant, body, authorization=authorization)


@app.post("/v1/monitor/sweep")
def monitor_sweep(tenant=Depends(operator)):
    ensure_configured()
    return {"incidents": sweep(tenant)}


@app.post("/v1/otlp/traces")
async def otlp_traces(request: Request, namespace: str, tenant=Depends(connector_actor)):
    from argus.production import otlp_json_signals

    if not request.headers.get("content-type", "").startswith("application/json"):
        raise HTTPException(415, "OTLP JSON only; configure the collector HTTP JSON exporter")
    raw = await request.body()
    if len(raw) > 1_000_000:
        raise HTTPException(413, "OTLP payload exceeds limit")
    try:
        rows = otlp_json_signals(json.loads(raw), namespace)
    except (ValueError, TypeError, AttributeError):
        raise HTTPException(422, "Invalid OTLP payload")
    if not rows:
        return {"partialSuccess": {"rejectedSpans": 0}}
    result = ingest(tenant, Batch(signals=rows))
    return {"partialSuccess": {"rejectedSpans": 0}, "accepted": result["accepted"]}


@app.post("/v1/monitor/alertmanager")
async def alertmanager_webhook(request: Request, tenant=Depends(connector_actor)):
    from argus.production import alertmanager_signals

    raw = await request.body()
    if len(raw) > 250000:
        raise HTTPException(413, "Alert payload too large")
    try:
        rows = alertmanager_signals(json.loads(raw))
    except (ValueError, TypeError, AttributeError):
        raise HTTPException(422, "Invalid Alertmanager payload")
    return ingest(tenant, Batch(signals=rows)) if rows else {"accepted": 0, "duplicates": 0, "incidents": []}
