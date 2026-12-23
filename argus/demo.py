"""Separate demo FastAPI apps. Compose uses real HTTP; portable mode uses ASGI transport."""

from __future__ import annotations

import asyncio
import os
import time

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy import select
from argus import db
from argus.safety import SERVICES, INTERNAL_KEY, active_fault, assert_internal, SLOW
from packages.telemetry.collect import record, prometheus
from argus.queue import notify as wake_queue
from packages.telemetry.otel import service_span

APPS: dict[str, FastAPI] = {}
MODE = os.getenv("ARGUS_DEMO_MODE", "embedded")


class DependencyFailure(Exception):
    def __init__(self, service: str, status: int):
        self.service = service
        self.status = status


async def call_service(service, path, tenant, trace, parent=None, payload=None):
    headers = {
        "x-argus-key": INTERNAL_KEY,
        "x-argus-workspace": tenant,
        "x-argus-trace": trace,
        "x-argus-parent": parent or "",
    }
    headers["traceparent"] = f"00-{trace}-{(parent or db.uid()).replace('-', '')[:16]}-01"
    if os.getenv("ARGUS_OTLP_ENDPOINT"):
        from opentelemetry import propagate

        propagate.inject(headers)
    if MODE == "distributed":
        base = f"http://demo-{service}:8080"
        transport = None
    else:
        base = f"http://demo-{service}"
        transport = httpx.ASGITransport(app=APPS[service])
    try:
        async with httpx.AsyncClient(transport=transport, base_url=base, timeout=7.0) as client:
            res = await client.request("GET" if payload is None else "POST", path, headers=headers, json=payload)
    except httpx.RequestError as exc:
        raise DependencyFailure(service, 504) from exc
    if res.status_code >= 500:
        raise DependencyFailure(service, res.status_code)
    return res.json()


async def apply_fault(tenant, service, trace):
    fault = active_fault(tenant, service)
    if not fault:
        return None
    kind = fault.kind
    if kind == "intermittent_network" and int(trace[-1], 16) % 2 == 0:
        return None
    if kind in SLOW:
        delay = 0.3 + 0.1 * fault.intensity
        if kind == "memory_pressure":
            # Actual but intentionally tiny bounded allocation, never exhaust a host.
            block = bytearray(fault.intensity * 256 * 1024)
            block[0] = 1
        if kind == "cpu_saturation":
            # Bounded computation plus an injected service delay.
            sum(i * i for i in range(fault.intensity * 10_000))
        await asyncio.sleep(delay)
        if kind == "downstream_timeout":
            return (504, "dependency_timeout", "Controlled downstream timeout")
        return (200, kind, "Latency observed under controlled demo workload")
    return (503, kind, "Controlled demo operation failed")


def make_service(service):
    app = FastAPI(title=f"ARGUS demo {service}")

    @app.middleware("http")
    async def telemetry(request: Request, call_next):
        if request.url.path in ("/health", "/metrics", "/docs", "/openapi.json"):
            return await call_next(request)
        tenant = request.headers.get("x-argus-workspace", "")
        try:
            assert_internal(request.headers.get("x-argus-key", ""), tenant)
        except HTTPException as e:
            return JSONResponse({"detail": e.detail}, status_code=e.status_code)
        trace = request.headers.get("x-argus-trace") or db.uid().replace("-", "")
        parent = request.headers.get("x-argus-parent") or None
        sid = db.uid()
        request.state.tenant = tenant
        request.state.trace = trace
        request.state.sid = sid
        with service_span(service, request.url.path, request.headers) as exported:
            if exported:
                context = exported.get_span_context()
                sid = f"{context.span_id:016x}"
                request.state.sid = sid
                exported.set_attribute("argus.trace_id", trace)
            started = db.now()
            mono = time.perf_counter()
            origin = False
            code = "ok"
            detail = ""
            try:
                fault = await apply_fault(tenant, service, trace)
                if fault and fault[0] >= 500:
                    status, code, detail = fault
                    origin = True
                    response = JSONResponse({"error": code}, status_code=status)
                else:
                    response = await call_next(request)
                    if fault:
                        _, code, detail = fault
                        origin = True
                    if response.status_code >= 500:
                        origin = False
                        code = "upstream_error"
                        detail = "Dependency returned a failure"
            except DependencyFailure as e:
                response = JSONResponse({"error": "upstream_error", "dependency": e.service}, status_code=502)
                code = "upstream_error"
                detail = f"Dependency {e.service} returned {e.status}"
            except Exception:
                response = JSONResponse({"error": "service_exception"}, status_code=500)
                origin = True
                code = "service_exception"
                detail = "Demo service operation raised an exception"
            record(
                tenant,
                trace,
                parent,
                sid,
                service,
                request.url.path,
                started,
                (time.perf_counter() - mono) * 1000,
                response.status_code,
                origin,
                code,
                detail,
            )
            if exported:
                exported.set_attribute("http.response.status_code", response.status_code)
                exported.set_attribute("argus.error_code", code)
            return response

    @app.get("/health")
    def health():
        return {"service": service, "status": "healthy"}

    @app.get("/metrics", response_class=PlainTextResponse)
    def metrics():
        return prometheus(service)

    @app.post("/work")
    async def work(request: Request):
        tenant = request.state.tenant
        trace = request.state.trace
        sid = request.state.sid
        if service == "gateway":
            user = await call_service("users", "/work", tenant, trace, sid, {})
            order = await call_service("orders", "/work", tenant, trace, sid, {"user": user["id"]})
            return order
        if service == "users":
            return {"id": "synthetic-customer", "eligible": True}
        if service == "inventory":
            return {"sku": "ARGUS-SAMPLE", "available": True, "quantity": 2}
        if service == "payments":
            return {"authorized": True, "simulated": True, "amount": 2400}
        if service == "orders":
            inventory = await call_service("inventory", "/work", tenant, trace, sid, {})
            payment = await call_service("payments", "/work", tenant, trace, sid, {"amount": 2400})
            with db.Session() as s:
                order = db.Order(tenant=tenant, status="paid" if payment["authorized"] else "rejected", amount=2400)
                s.add(order)
                s.commit()
                oid = order.id
            notify = await call_service("notifications", "/work", tenant, trace, sid, {"order_id": oid})
            return {
                "order_id": oid,
                "paid": payment["authorized"],
                "inventory": inventory["available"],
                "notification": notify["queued"],
            }
        if service == "notifications":
            body = await request.json()
            oid = body.get("order_id")
            with db.Session() as s:
                order = s.scalar(select(db.Order).where(db.Order.id == oid, db.Order.tenant == tenant))
                if not order:
                    return JSONResponse({"error": "unknown_order"}, status_code=404)
                job = db.Job(tenant=tenant, order_id=oid, status="queued")
                s.add(job)
                s.commit()
            wake_queue()
            return {"queued": True, "synthetic": True}
        raise HTTPException(404, "Unknown service")

    return app


for service in SERVICES:
    APPS[service] = make_service(service)


async def generate_traffic(tenant, count=3):
    results = []
    for _ in range(count):
        trace = db.uid().replace("-", "")
        started = time.perf_counter()
        try:
            body = await call_service("gateway", "/work", tenant, trace, payload={})
            results.append(
                {
                    "trace_id": trace,
                    "ok": True,
                    "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
                    "result": body,
                }
            )
        except DependencyFailure as exc:
            results.append(
                {
                    "trace_id": trace,
                    "ok": False,
                    "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
                    "status": exc.status,
                }
            )
    return results
