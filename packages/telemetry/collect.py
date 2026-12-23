"""Persist actual request spans and expose Prometheus metrics."""

from __future__ import annotations

import json
import logging
import os
import httpx
from collections import defaultdict
from statistics import mean
from sqlalchemy import select
from argus import db

log = logging.getLogger("argus.telemetry")
logging.basicConfig(level=logging.INFO, format="%(message)s")


def record(
    tenant, trace_id, parent_id, span_id, service, path, started, duration_ms, status, origin_error, code, detail
):
    with db.Session() as s:
        s.add(
            db.Span(
                id=span_id,
                tenant=tenant,
                trace_id=trace_id,
                parent_id=parent_id,
                service=service,
                path=path,
                started=started,
                duration_ms=duration_ms,
                status=status,
                origin_error=origin_error,
                code=code,
                detail=detail,
            )
        )
        s.commit()
    line = json.dumps(
        {
            "service": service,
            "trace_id": trace_id,
            "span_id": span_id,
            "status": status,
            "duration_ms": round(duration_ms, 2),
            "code": code,
        }
    )
    log.info(line)
    url = os.getenv("ARGUS_LOKI_URL")
    if url:
        try:
            with httpx.Client(timeout=1.5) as c:
                c.post(
                    url.rstrip("/") + "/loki/api/v1/push",
                    json={
                        "streams": [
                            {
                                "stream": {"app": "argus-demo", "service": service},
                                "values": [[str(int(db.now() * 1e9)), line]],
                            }
                        ]
                    },
                )
        except Exception:
            pass


def spans(tenant, limit=200, trace=None, since=None):
    with db.Session() as s:
        q = select(db.Span).where(db.Span.tenant == tenant)
        if trace:
            q = q.where(db.Span.trace_id == trace)
        if since is not None:
            q = q.where(db.Span.started >= since)
        return list(s.scalars(q.order_by(db.Span.started.desc()).limit(min(limit, 1000))))


def serial(span):
    return {
        "id": span.id,
        "trace_id": span.trace_id,
        "parent_id": span.parent_id,
        "service": span.service,
        "path": span.path,
        "started": span.started,
        "duration_ms": round(span.duration_ms, 2),
        "status": span.status,
        "origin_error": span.origin_error,
        "code": span.code,
        "detail": span.detail,
    }


def aggregate(tenant):
    grouped = defaultdict(list)
    for row in spans(tenant, 1000):
        grouped[row.service].append(row)
    return [
        {
            "service": service,
            "requests": len(rows),
            "latest_status": rows[0].status,
            "latest_origin_error": rows[0].origin_error,
            "errors": sum(s.status >= 500 for s in rows),
            "error_rate": round(sum(s.status >= 500 for s in rows) / len(rows), 4),
            "mean_ms": round(mean(s.duration_ms for s in rows), 2),
            "p95_ms": round(sorted(s.duration_ms for s in rows)[max(0, int(0.95 * len(rows)) - 1)], 2),
            "availability": round(sum(s.status < 500 for s in rows) / len(rows), 4),
        }
        for service, rows in sorted(grouped.items())
    ]


def prometheus(service):
    with db.Session() as s:
        rows = list(s.scalars(select(db.Span).where(db.Span.service == service)))
    groups = defaultdict(list)
    for row in rows:
        groups[str(row.status)].append(row)
    result = [
        "# HELP argus_demo_requests_total Actual completed demo requests",
        "# TYPE argus_demo_requests_total counter",
    ]
    for status, items in sorted(groups.items()):
        result.append(f'argus_demo_requests_total{{service="{service}",status="{status}"}} {len(items)}')
    result.extend(
        [
            "# HELP argus_demo_request_duration_seconds Actual measured duration",
            "# TYPE argus_demo_request_duration_seconds summary",
        ]
    )
    result.append(
        f'argus_demo_request_duration_seconds_sum{{service="{service}"}} {sum(r.duration_ms for r in rows) / 1000}'
    )
    result.append(f'argus_demo_request_duration_seconds_count{{service="{service}"}} {len(rows)}')
    return "\n".join(result) + "\n"
