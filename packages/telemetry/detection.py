"""Deterministic alerting and deduplication from observed telemetry, not injected labels."""

from __future__ import annotations
from sqlalchemy import select
from argus import db

LATENCY_MS = 250


def anomalous_span(row, threshold_ms=LATENCY_MS):
    # Parent spans include child latency; their end-to-end threshold is higher.
    threshold = (
        threshold_ms
        if row.origin_error
        else (max(threshold_ms, 1000) if row.service in ("gateway", "orders") else max(threshold_ms, 350))
    )
    return row.status >= 500 or row.duration_ms >= threshold


def detect(tenant: str, threshold_ms: float = LATENCY_MS):
    """Open/group incidents only from actual failing or slow spans."""
    with db.Session() as s:
        rows = list(
            s.scalars(
                select(db.Span)
                .where(db.Span.tenant == tenant, db.Span.started >= db.now() - 300)
                .order_by(db.Span.started.desc())
                .limit(500)
            )
        )
        known = set(s.scalars(select(db.Alert.span_id).where(db.Alert.tenant == tenant)))
        traces: dict[str, list[db.Span]] = {}
        for row in rows:
            traces.setdefault(row.trace_id, []).append(row)
        incidents = []
        for trace, events in traces.items():
            anomalous = [r for r in events if anomalous_span(r, threshold_ms)]
            if not anomalous:
                continue
            sources = [r for r in anomalous if r.origin_error]
            root = min(sources or anomalous, key=lambda r: (r.started, -r.duration_ms))
            if all(r.id in known for r in anomalous):
                continue
            active = s.scalar(
                select(db.Incident)
                .where(
                    db.Incident.tenant == tenant,
                    db.Incident.service == root.service,
                    db.Incident.status.not_in(["resolved", "cancelled"]),
                )
                .limit(1)
            )
            affected = sorted({r.service for r in anomalous})
            if active is None:
                active = db.Incident(
                    tenant=tenant,
                    service=root.service,
                    title=f"{root.service.title()} operational degradation",
                    severity="P1" if any(r.status >= 500 for r in anomalous) else "P2",
                    status="open",
                    affected=affected,
                    timeline=[{"stage": "detected", "at": db.now(), "detail": f"Observed anomalous trace {trace[:8]}"}],
                )
                s.add(active)
                s.flush()
                db.record_audit(s, tenant, "incident.detected", incident=active.id)
            else:
                active.affected = sorted(set(active.affected + affected))
            for row in anomalous:
                if row.id in known:
                    continue
                s.add(
                    db.Alert(
                        tenant=tenant,
                        incident_id=active.id,
                        span_id=row.id,
                        condition="http_error" if row.status >= 500 else "latency_threshold",
                    )
                )
                known.add(row.id)
            if active.id not in incidents:
                incidents.append(active.id)
        s.commit()
        return incidents
