"""Restricted observability connectors. Only configured internal origins and fixed diagnostics."""

from __future__ import annotations
import os
import httpx
from argus import db
from sqlalchemy import text
from argus.safety import SERVICES


def query_http(name, path, params=None):
    env = {"prometheus": "ARGUS_PROMETHEUS_URL", "loki": "ARGUS_LOKI_URL", "jaeger": "ARGUS_JAEGER_URL"}[name]
    base = os.getenv(env)
    if not base:
        return {"available": False, "reason": "Connector not configured"}
    try:
        with httpx.Client(timeout=4, follow_redirects=False) as c:
            response = c.get(base.rstrip("/") + path, params=params)
            response.raise_for_status()
            return {"available": True, "result": response.json()}
    except Exception as exc:
        return {"available": False, "reason": type(exc).__name__}


def prometheus_health():
    return query_http("prometheus", "/api/v1/query", {"query": 'up{job="argus-demo"}'})


def loki_recent(service):
    if service not in SERVICES:
        raise ValueError("Invalid service")
    return query_http(
        "loki", "/loki/api/v1/query_range", {"query": '{app="argus-demo",service="' + service + '"}', "limit": 20}
    )


def jaeger_trace(trace):
    if len(trace) != 32 or any(c not in "0123456789abcdef" for c in trace):
        raise ValueError("Invalid trace ID")
    return query_http("jaeger", "/api/traces/" + trace)


def postgres_ready():
    with db.Session() as s:
        result = s.execute(text("SELECT 1")).scalar()
    return {"available": result == 1, "dialect": db.engine.dialect.name}


def redis_ready():
    url = os.getenv("ARGUS_REDIS_URL")
    if not url:
        return {"available": False, "reason": "Not configured"}
    try:
        from redis import Redis

        with Redis.from_url(url, socket_connect_timeout=2, socket_timeout=2) as client:
            return {"available": bool(client.ping())}
    except Exception as exc:
        return {"available": False, "reason": type(exc).__name__}
