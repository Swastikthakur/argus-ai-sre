"""External telemetry ingestion and multiwindow SLO alerting.

This module is read-only with respect to monitored infrastructure. A customer
connector sends bounded, redacted observations; the public sandbox cannot use it.
"""

from __future__ import annotations
import hashlib
import os
import re
import statistics
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import select, func
from sqlalchemy.exc import IntegrityError

from argus import db
from argus.aws_metrics import validate_cloudwatch
from argus import restricted_metrics

NAME = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?$")
REDACT = [
    re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer\s+)?)[^\s,;]+"),
    re.compile(r"(?i)((?:password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*)[^\s,;]+"),
    re.compile(r"\b(?:gsk_|gh[pousr]_|sk-)[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\b[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", re.I),
]
SENSITIVE_KEYS = {
    "authorization",
    "password",
    "secret",
    "apikey",
    "api_key",
    "access_token",
    "token",
    "cookie",
    "set-cookie",
    "email",
    "refresh_token",
    "session_token",
    "client_secret",
    "private_key",
    "phone",
    "phone_number",
    "customer_name",
    "full_name",
    "personal_id",
    "card_number",
    "credit_card",
    "passport_number",
    "ssn",
}
SENSITIVE_NORMALIZED = {re.sub(r"[^a-z0-9]", "", key) for key in SENSITIVE_KEYS}


def redact(value, depth=0):
    if depth > 5:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        return {
            str(k)[:80]: (
                "[REDACTED]"
                if re.sub(r"[^a-z0-9]", "", str(k).lower()) in SENSITIVE_NORMALIZED
                else redact(v, depth + 1)
            )
            for k, v in list(value.items())[:40]
        }
    if isinstance(value, list):
        return [redact(v, depth + 1) for v in value[:40]]
    if isinstance(value, str):
        value = value[:2000]
        for pattern in REDACT:
            value = pattern.sub("[REDACTED]", value)
        return value
    return value if value is None or isinstance(value, (int, float, bool)) else "[UNSUPPORTED]"


class Identity(BaseModel):
    namespace: str = Field(min_length=1, max_length=63)
    service: str = Field(min_length=1, max_length=63)

    @field_validator("namespace", "service")
    @classmethod
    def valid_name(cls, value):
        if not NAME.fullmatch(value):
            raise ValueError("Invalid Kubernetes-style identity")
        return value


class PolicyInput(Identity):
    objective: float = Field(0.99, gt=0.9, lt=1)
    minimum_requests: int = Field(20, ge=1, le=100000)
    missing_after: int = Field(180, ge=30, le=86400)
    escalate_after: int = Field(900, ge=60, le=86400)
    maintenance_until: float = Field(0, ge=0)


class Signal(Identity):
    external_id: str = Field(min_length=4, max_length=128)
    source: Literal[
        "kubernetes", "prometheus", "alertmanager", "loki", "opentelemetry", "github", "cloudwatch", "ecs", "bitbucket"
    ]
    kind: Literal["inventory", "window", "log", "trace", "deployment", "alert"]
    observed: float
    payload: dict = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_window(self):
        if self.source == "cloudwatch" and not validate_cloudwatch(self.kind, self.payload, NAME):
            raise ValueError("Invalid CloudWatch observation")
        if self.source in ("ecs", "bitbucket") and (
            self.kind != "deployment"
            or set(self.payload) != {"event", "status"}
            or self.payload.get("event") != "deployment_attempt"
            or self.payload.get("status") not in ("in_progress", "completed", "failed", "stopped", "pending")
        ):
            raise ValueError("Invalid private deployment event")
        if self.kind == "window":
            if self.payload.get("window") not in ("5m", "30m", "1h", "6h"):
                raise ValueError("Unsupported SLO window")
            total = self.payload.get("total")
            errors = self.payload.get("errors")
            if (
                not isinstance(total, (int, float))
                or not isinstance(errors, (int, float))
                or not 0 <= errors <= total <= 1e15
            ):
                raise ValueError("Invalid request counters")
        if self.observed > db.now() + 300 or self.observed < db.now() - 86400 * 7:
            raise ValueError("Observation timestamp outside accepted window")
        return self


class Batch(BaseModel):
    signals: list[Signal] = Field(min_length=1, max_length=100)


def ensure_configured():
    if os.getenv("ARGUS_PUBLIC_DEMO") == "1":
        raise HTTPException(403, "External monitoring is disabled in the public demonstration")


def install_policy(tenant, body: PolicyInput):
    ensure_configured()
    if restricted_metrics.enabled():
        raise HTTPException(403, "Persistent SLO incidents disabled in restricted metrics mode")
    with db.Session() as s:
        s.scalar(select(db.Workspace).where(db.Workspace.id == tenant).with_for_update())
        row = s.scalar(
            select(db.SLOPolicy)
            .where(
                db.SLOPolicy.tenant == tenant,
                db.SLOPolicy.namespace == body.namespace,
                db.SLOPolicy.service == body.service,
            )
            .with_for_update()
        )
        if row is None:
            row = db.SLOPolicy(tenant=tenant, **body.model_dump())
            s.add(row)
        else:
            for attr, value in body.model_dump().items():
                setattr(row, attr, value)
        s.flush()
        db.record_audit(s, tenant, "slo.policy_updated", namespace=body.namespace, service=body.service)
        s.commit()
        return row.id


def fingerprint(namespace, service, condition):
    return hashlib.sha256(f"{namespace}/{service}/{condition}".encode()).hexdigest()


def fire(s, tenant, namespace, service, condition, payload, severity="P1"):
    fp = fingerprint(namespace, service, condition)
    previous = s.scalar(
        select(db.ExternalAlert)
        .where(db.ExternalAlert.tenant == tenant, db.ExternalAlert.fingerprint == fp)
        .with_for_update()
    )
    if previous and previous.status == "firing":
        previous.last_seen = db.now()
        return previous.incident_id
    incident = s.scalar(
        select(db.Incident)
        .where(
            db.Incident.tenant == tenant,
            db.Incident.source == "external",
            db.Incident.namespace == namespace,
            db.Incident.service == service,
            db.Incident.status.in_(["open", "investigating", "uncertain"]),
        )
        .order_by(db.Incident.detected.desc())
        .limit(1)
    )
    if incident:
        incident.evidence = (list(incident.evidence) + [payload])[-100:]
        incident.timeline = list(incident.timeline) + [
            {"stage": "correlated_alert", "at": db.now(), "detail": condition}
        ]
    else:
        incident = db.Incident(
            tenant=tenant,
            namespace=namespace,
            service=service,
            source="external",
            title=f"{namespace}/{service}: {condition}",
            severity=severity,
            status="open",
            affected=[service],
            timeline=[{"stage": "connector_alert", "at": db.now(), "detail": condition}],
            evidence=[payload],
        )
        s.add(incident)
        s.flush()
    if previous:
        previous.incident_id = incident.id
        previous.status = "firing"
        previous.last_seen = db.now()
        previous.escalated = False
    else:
        s.add(db.ExternalAlert(tenant=tenant, fingerprint=fp, incident_id=incident.id, status="firing"))
    db.record_audit(s, tenant, "external.incident_detected", incident=incident.id, service=service, condition=condition)
    return incident.id


def resolve_alert(s, tenant, namespace, service, condition):
    alert = s.scalar(
        select(db.ExternalAlert).where(
            db.ExternalAlert.tenant == tenant,
            db.ExternalAlert.fingerprint == fingerprint(namespace, service, condition),
            db.ExternalAlert.status == "firing",
        )
    )
    if not alert:
        return
    alert.status = "resolved"
    s.flush()
    other = s.scalar(
        select(db.ExternalAlert).where(
            db.ExternalAlert.incident_id == alert.incident_id, db.ExternalAlert.status == "firing"
        )
    )
    if not other:
        incident = s.get(db.Incident, alert.incident_id)
        if incident.status in ("open", "investigating", "uncertain"):
            incident.status = "monitor_recovered"
            incident.timeline = list(incident.timeline) + [
                {
                    "stage": "monitor_recovered",
                    "at": db.now(),
                    "detail": "Signal conditions cleared; operator verification remains required.",
                }
            ]
            db.record_audit(s, tenant, "external.monitor_recovered", incident=incident.id)


def evaluate_policy(s, policy):
    if policy.maintenance_until > db.now():
        return []
    rows = list(
        s.scalars(
            select(db.ExternalSignal)
            .where(
                db.ExternalSignal.tenant == policy.tenant,
                db.ExternalSignal.namespace == policy.namespace,
                db.ExternalSignal.service == policy.service,
                db.ExternalSignal.kind == "window",
                db.ExternalSignal.observed >= db.now() - 240,
            )
            .order_by(db.ExternalSignal.observed.desc())
            .limit(32)
        )
    )
    windows = {}
    for row in rows:
        windows.setdefault(row.payload["window"], row)
    budget = 1 - policy.objective

    def burn(window):
        row = windows.get(window)
        if not row or row.payload["total"] < policy.minimum_requests:
            return None
        return row.payload["errors"] / row.payload["total"] / budget

    # Multiwindow, multi-burn-rate pairs from SRE practice; thresholds are ratios, not absolute error counts.
    for short, long, rate in (("5m", "1h", 14.4), ("30m", "6h", 6.0)):
        a, b = burn(short), burn(long)
        if a is not None and b is not None and a >= rate and b >= rate:
            evidence = {
                "kind": "slo_burn",
                "short_window": short,
                "long_window": long,
                "short_burn": round(a, 3),
                "long_burn": round(b, 3),
                "signal_ids": [windows[short].id, windows[long].id],
                "objective": policy.objective,
            }
            return [fire(s, policy.tenant, policy.namespace, policy.service, "slo_error_budget_burn", evidence)]
    if all(burn(w) is not None for w in ("5m", "1h", "30m", "6h")):
        resolve_alert(s, policy.tenant, policy.namespace, policy.service, "slo_error_budget_burn")
    return []


def evaluate_baseline(s, policy):
    """Robust service-specific 5-minute error baseline; require sustained deviation."""
    now = db.now()
    if policy.maintenance_until > now:
        return []
    rows = list(
        s.scalars(
            select(db.ExternalSignal)
            .where(
                db.ExternalSignal.tenant == policy.tenant,
                db.ExternalSignal.namespace == policy.namespace,
                db.ExternalSignal.service == policy.service,
                db.ExternalSignal.kind == "window",
                db.ExternalSignal.observed >= now - 86400,
            )
            .order_by(db.ExternalSignal.observed.desc())
            .limit(4000)
        )
    )
    historical, recent = {}, {}
    for row in rows:
        if row.payload.get("window") != "5m" or row.payload["total"] < policy.minimum_requests:
            continue
        # One sample per 5-minute bucket avoids oversampling a repeated measurement.
        ratio = row.payload["errors"] / row.payload["total"]
        if row.observed <= now - 1800:
            historical.setdefault(int(row.observed // 300), ratio)
        elif row.observed >= now - 240:
            recent.setdefault(int(row.observed // 30), (ratio, row.id))
    if len(historical) < 12 or len(recent) < 3:
        return []
    median = statistics.median(historical.values())
    mad = statistics.median(abs(x - median) for x in historical.values())
    threshold = min(1.0, median + max(0.02, 6 * 1.4826 * mad))
    latest = list(recent.values())[:3]
    if all(ratio > threshold for ratio, _ in latest):
        return [
            fire(
                s,
                policy.tenant,
                policy.namespace,
                policy.service,
                "error_rate_anomaly",
                {
                    "kind": "dynamic_baseline",
                    "historical_buckets": len(historical),
                    "baseline": median,
                    "threshold": threshold,
                    "recent_ratios": [x[0] for x in latest],
                    "signal_ids": [x[1] for x in latest],
                },
                "P2",
            )
        ]
    if all(ratio <= threshold for ratio, _ in latest):
        resolve_alert(s, policy.tenant, policy.namespace, policy.service, "error_rate_anomaly")
    return []


def ingest(tenant, batch: Batch, authorization=None):
    ensure_configured()
    restricted = restricted_metrics.enabled()
    if restricted:
        restricted_metrics.validate_batch(batch)
    accepted = 0
    duplicates = 0
    incidents = []
    with db.Session() as s:
        # Serialize policy evaluation and alert creation per workspace.
        workspace = s.scalar(select(db.Workspace).where(db.Workspace.id == tenant).with_for_update())
        if restricted:
            if workspace is None or workspace.emergency or restricted_metrics.disconnected(s, tenant):
                raise HTTPException(403, "Restricted workspace disconnected or paused")
            restricted_metrics.active_connector(s, tenant, authorization)
            if any(row.observed < restricted_metrics.cutoff(s, tenant) for row in batch.signals):
                raise HTTPException(422, "Observation outside restricted retention window")
        touched = set()
        for observation in batch.signals:
            payload = redact(observation.payload)
            try:
                with s.begin_nested():
                    row = db.ExternalSignal(
                        tenant=tenant,
                        external_id=observation.external_id,
                        source=observation.source,
                        kind=observation.kind,
                        namespace=observation.namespace,
                        service=observation.service,
                        observed=observation.observed,
                        payload=payload,
                    )
                    s.add(row)
                    s.flush()
            except IntegrityError:
                duplicates += 1
                continue
            accepted += 1
            if restricted:
                # Store only the validated source row. No inventory copy, incident, checkpoint or model.
                continue
            touched.add((observation.namespace, observation.service))
            service = s.scalar(
                select(db.MonitoredService)
                .where(
                    db.MonitoredService.tenant == tenant,
                    db.MonitoredService.namespace == observation.namespace,
                    db.MonitoredService.name == observation.service,
                )
                .with_for_update()
            )
            if service is None:
                service = db.MonitoredService(
                    tenant=tenant,
                    namespace=observation.namespace,
                    name=observation.service,
                    last_seen=observation.observed,
                    metadata_json=payload if observation.kind == "inventory" else {},
                )
                s.add(service)
            else:
                service.last_seen = max(service.last_seen, observation.observed)
                if observation.kind == "inventory":
                    service.metadata_json = payload
            if observation.kind == "alert" and observation.source in ("alertmanager", "cloudwatch"):
                condition = observation.source + ":" + str(payload.get("alertname", "alert"))[:60]
                policy = s.scalar(
                    select(db.SLOPolicy).where(
                        db.SLOPolicy.tenant == tenant,
                        db.SLOPolicy.namespace == observation.namespace,
                        db.SLOPolicy.service == observation.service,
                    )
                )
                if payload.get("status") == "firing" and not (policy and policy.maintenance_until > db.now()):
                    incidents.append(
                        fire(
                            s,
                            tenant,
                            observation.namespace,
                            observation.service,
                            condition,
                            {
                                "signal_id": row.id,
                                "kind": observation.source,
                                "alertname": payload.get("alertname")[:60]
                                if isinstance(payload.get("alertname"), str)
                                else "alert",
                            },
                        )
                    )
                elif payload.get("status") == "resolved":
                    resolve_alert(s, tenant, observation.namespace, observation.service, condition)
        for namespace, name in touched:
            policy = s.scalar(
                select(db.SLOPolicy).where(
                    db.SLOPolicy.tenant == tenant, db.SLOPolicy.namespace == namespace, db.SLOPolicy.service == name
                )
            )
            if policy:
                incidents.extend(evaluate_policy(s, policy))
                incidents.extend(evaluate_baseline(s, policy))
        db.record_audit(s, tenant, "telemetry.ingested", accepted=accepted, duplicates=duplicates)
        s.commit()
    return {"accepted": accepted, "duplicates": duplicates, "incidents": list(dict.fromkeys(incidents))}


def sweep(tenant=None):
    """Worker invokes continuously; no new outage when a maintenance window applies."""
    if restricted_metrics.enabled():
        return []
    now = db.now()
    opened = []
    with db.Session() as s:
        query = select(db.SLOPolicy)
        if tenant:
            query = query.where(db.SLOPolicy.tenant == tenant)
        policies = list(s.scalars(query.order_by(db.SLOPolicy.tenant, db.SLOPolicy.id)))
        for workspace_id in sorted({p.tenant for p in policies}):
            s.scalar(select(db.Workspace).where(db.Workspace.id == workspace_id).with_for_update())
        for policy in policies:
            if policy.maintenance_until > now:
                continue
            service = s.scalar(
                select(db.MonitoredService).where(
                    db.MonitoredService.tenant == policy.tenant,
                    db.MonitoredService.namespace == policy.namespace,
                    db.MonitoredService.name == policy.service,
                )
            )
            if service and service.last_seen >= now - policy.missing_after:
                resolve_alert(s, policy.tenant, policy.namespace, policy.service, "missing_telemetry")
            last_seen = service.last_seen if service else policy.created
            if last_seen < now - policy.missing_after:
                opened.append(
                    fire(
                        s,
                        policy.tenant,
                        policy.namespace,
                        policy.service,
                        "missing_telemetry",
                        {"kind": "missing_telemetry", "last_observed": service.last_seen if service else None},
                        "P2",
                    )
                )
        query_alerts = select(db.ExternalAlert).where(
            db.ExternalAlert.status == "firing", db.ExternalAlert.escalated.is_(False)
        )
        if tenant:
            query_alerts = query_alerts.where(db.ExternalAlert.tenant == tenant)
        for alert in s.scalars(query_alerts):
            inc = s.get(db.Incident, alert.incident_id)
            policy = s.scalar(
                select(db.SLOPolicy).where(
                    db.SLOPolicy.tenant == alert.tenant,
                    db.SLOPolicy.namespace == inc.namespace,
                    db.SLOPolicy.service == inc.service,
                )
            )
            if policy and inc.detected + policy.escalate_after < now:
                alert.escalated = True
                db.record_audit(s, alert.tenant, "external.escalation_needed", incident=inc.id)
        s.commit()
    return opened


def inventory(tenant):
    with db.Session() as s:
        if restricted_metrics.enabled():
            if restricted_metrics.disconnected(s, tenant):
                return []
            latest = (
                select(
                    db.ExternalSignal.id.label("rid"),
                    func.row_number()
                    .over(
                        partition_by=(db.ExternalSignal.namespace, db.ExternalSignal.service),
                        order_by=(db.ExternalSignal.observed.desc(), db.ExternalSignal.id.desc()),
                    )
                    .label("rn"),
                )
                .where(
                    db.ExternalSignal.tenant == tenant,
                    db.ExternalSignal.kind == "inventory",
                    db.ExternalSignal.observed >= restricted_metrics.cutoff(s, tenant),
                )
                .subquery()
            )
            rows = s.scalars(
                select(db.ExternalSignal)
                .join(latest, db.ExternalSignal.id == latest.c.rid)
                .where(latest.c.rn == 1)
                .limit(500)
            )
            return [
                {"namespace": r.namespace, "service": r.service, "last_seen": r.observed, "metadata": r.payload}
                for r in rows
            ]
        return [
            {"namespace": r.namespace, "service": r.name, "last_seen": r.last_seen, "metadata": r.metadata_json}
            for r in s.scalars(select(db.MonitoredService).where(db.MonitoredService.tenant == tenant).limit(500))
        ]


def signal_list(tenant, namespace=None, service=None):
    with db.Session() as s:
        q = select(db.ExternalSignal).where(db.ExternalSignal.tenant == tenant)
        if restricted_metrics.enabled():
            if restricted_metrics.disconnected(s, tenant):
                return []
            q = q.where(db.ExternalSignal.observed >= restricted_metrics.cutoff(s, tenant))
        if namespace:
            q = q.where(db.ExternalSignal.namespace == namespace)
        if service:
            q = q.where(db.ExternalSignal.service == service)
        return [
            {
                "id": r.id,
                "source": r.source,
                "kind": r.kind,
                "namespace": r.namespace,
                "service": r.service,
                "observed": r.observed,
                "payload": r.payload,
            }
            for r in s.scalars(q.order_by(db.ExternalSignal.observed.desc()).limit(100))
        ]


def otlp_json_signals(body: dict, namespace: str):
    """Read OTLP/HTTP JSON resource spans, within tightly bounded sizes."""
    if not NAME.fullmatch(namespace):
        raise ValueError("Invalid namespace")

    def attrs(items):
        result = {}
        for item in items[:80]:
            value = item.get("value", {})
            result[item.get("key", "")] = next(iter(value.values()), None)
        return result

    rows = []
    for resource in body.get("resourceSpans", [])[:20]:
        resource_attrs = attrs(resource.get("resource", {}).get("attributes", []))
        service = resource_attrs.get("service.name")
        if not isinstance(service, str) or not NAME.fullmatch(service):
            continue
        for scope in resource.get("scopeSpans", [])[:20]:
            for span in scope.get("spans", [])[:100]:
                try:
                    trace = span["traceId"]
                    sid = span["spanId"]
                    if not re.fullmatch(r"[0-9a-fA-F]{32}", trace) or not re.fullmatch(r"[0-9a-fA-F]{16}", sid):
                        continue
                    detail = attrs(span.get("attributes", []))
                    started = int(span["startTimeUnixNano"])
                    ended = int(span["endTimeUnixNano"])
                    if ended < started:
                        continue
                    code = span.get("status", {}).get("code")
                    rows.append(
                        Signal(
                            namespace=namespace,
                            service=service,
                            external_id=trace + ":" + sid,
                            source="opentelemetry",
                            kind="trace",
                            observed=started / 1e9,
                            payload={
                                "trace_id": trace,
                                "span_id": sid,
                                "parent_span_id": span.get("parentSpanId"),
                                "name": span.get("name", ""),
                                "duration_ms": round((ended - started) / 1e6, 3),
                                "status": "ERROR" if code in (2, "STATUS_CODE_ERROR") else "UNKNOWN_OR_OK",
                                "http_status": detail.get("http.response.status_code", detail.get("http.status_code")),
                            },
                        )
                    )
                except (KeyError, TypeError, ValueError):
                    continue
                if len(rows) >= 100:
                    return rows
    return rows


def alertmanager_signals(body: dict):
    from datetime import datetime

    rows = []
    for alert in body.get("alerts", [])[:100]:
        labels = alert.get("labels", {})
        namespace = labels.get("namespace")
        service = labels.get("service") or labels.get("app")
        if not namespace or not service:
            continue
        try:
            status = alert.get("status", body.get("status", "firing"))
            stamp = alert.get("endsAt") if status == "resolved" else alert.get("startsAt")
            observed = datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp() if stamp else db.now()
            ext = hashlib.sha256(
                str(alert.get("fingerprint", labels)).encode() + f":{status}:{stamp}".encode()
            ).hexdigest()
            rows.append(
                Signal(
                    namespace=namespace,
                    service=service,
                    external_id=ext,
                    source="alertmanager",
                    kind="alert",
                    observed=observed,
                    payload={
                        "alertname": labels.get("alertname", "Alert"),
                        "status": status,
                        "severity": labels.get("severity", "unknown"),
                        "summary": redact(alert.get("annotations", {}).get("summary", "")),
                    },
                )
            )
        except (ValueError, TypeError):
            continue
    return rows
