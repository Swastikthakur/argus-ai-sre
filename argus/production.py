"""External telemetry ingestion and multiwindow SLO alerting.

This module is read-only with respect to monitored infrastructure. A customer
connector sends bounded, redacted observations; the public sandbox cannot use it.
"""

from __future__ import annotations
import hashlib
import json
import math
import os
import re
import statistics
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import select, func, case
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
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(
        r"(?i)\b(?:aws[_ -]?(?:secret[_ -]?access[_ -]?key|access[_ -]?key[_ -]?id|session[_ -]?token)|session[_ -]?id|client[_ -]?secret|phone[_ -]?number|ssn|card[_ -]?number|personal[_ -]?id)\s*[:=]\s*[^\s,;&]+"
    ),
    re.compile(r"(?i)([a-z][a-z0-9+.-]*://)[^\s/@:]+:[^\s/@]+@"),
    re.compile(r"(?i)[?&](?:session|token|access_token|api_key|password)=[^\s&#]+"),
]
SENSITIVE_KEYS = {
    "authorization",
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_session_token",
    "session_id",
    "database_url",
    "connection_string",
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


def redact_text(value):
    value = value[:2000]
    for pattern in REDACT:
        value = pattern.sub("[REDACTED]", value)
    return value


def redact(value, depth=0):
    if depth > 5:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        return {
            redact_text(str(k))[:80]: (
                "[REDACTED]"
                if re.sub(r"[^a-z0-9]", "", str(k).lower()) in SENSITIVE_NORMALIZED
                else redact(v, depth + 1)
            )
            for k, v in list(value.items())[:40]
        }
    if isinstance(value, list):
        return [redact(v, depth + 1) for v in value[:40]]
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, float) and not math.isfinite(value):
        return "[INVALID_NUMBER]"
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

    @field_validator("observed", mode="before")
    @classmethod
    def finite_timestamp(cls, value):
        if type(value) not in (int, float) or not -1e20 <= value <= 1e20 or not math.isfinite(value):
            raise ValueError("Observation timestamp must be a finite numeric value")
        return value

    @model_validator(mode="after")
    def validate_window(self):
        if self.source == "alertmanager" and self.kind == "alert" and "alert_instance" in self.payload:
            key = self.payload["alert_instance"]
            if not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{64}", key):
                raise ValueError("Alert instance must be an opaque SHA-256 identity")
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
                type(total) not in (int, float)
                or type(errors) not in (int, float)
                or not 0 <= errors <= total <= 1e15
                or not math.isfinite(total)
                or not math.isfinite(errors)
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


# Conflicting same-time observations fail closed: firing > insufficient-data >
# resolved. A distinct, strictly newer resolved event is required to clear.
ALERT_STATE_PRIORITY = {"resolved": 0, "insufficient_data": 1, "firing": 2}


def alertmanager_instance_key(source_fingerprint, labels):
    """Hash a stable provider instance identity; never export its original labels."""
    if isinstance(source_fingerprint, str) and 0 < len(source_fingerprint) <= 128:
        material = ["fingerprint", source_fingerprint]
    elif (
        isinstance(labels, dict)
        and labels
        and all(isinstance(k, str) and isinstance(v, str) for k, v in labels.items())
    ):
        material = ["labels", labels]
    else:
        raise ValueError("Alert instance identity unavailable")
    return hashlib.sha256(json.dumps(material, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def accept_alert_state(s, tenant, row, condition, fp, instance_key, scoped_identity):
    """A durable event-time watermark; preserve late rows as evidence only."""
    status = row.payload.get("status")
    if not isinstance(status, str) or status not in ALERT_STATE_PRIORITY:
        return False
    cursor = s.get(db.ExternalAlertCursor, (tenant, fp), with_for_update=True)
    if cursor is None:
        # Upgrades can have an existing alert and raw signal history but no
        # watermark. Initialize from the newest retained valid prior observation.
        name = condition.split(":", 1)[1]
        old_state = db.ExternalSignal.payload["status"].as_string()
        old_name = func.substr(func.coalesce(db.ExternalSignal.payload["alertname"].as_string(), "alert"), 1, 60)
        prior = s.scalar(
            select(db.ExternalSignal)
            .where(
                db.ExternalSignal.tenant == tenant,
                db.ExternalSignal.namespace == row.namespace,
                db.ExternalSignal.service == row.service,
                db.ExternalSignal.source == row.source,
                db.ExternalSignal.kind == "alert",
                db.ExternalSignal.id != row.id,
                old_name == name,
                (db.ExternalSignal.payload["alert_instance"].as_string() == instance_key)
                if instance_key
                else db.ExternalSignal.payload["alert_instance"].as_string().is_(None),
                old_state.in_(tuple(ALERT_STATE_PRIORITY)),
                db.ExternalSignal.observed >= db.now() - 86400 * 7,
                db.ExternalSignal.observed <= db.now() + 300,
            )
            .order_by(db.ExternalSignal.observed.desc(), case(ALERT_STATE_PRIORITY, value=old_state).desc())
            .limit(1)
        )
        if prior is None:
            s.add(
                db.ExternalAlertCursor(
                    tenant=tenant, fingerprint=fp, observed=row.observed, status=status, instance_scoped=scoped_identity
                )
            )
            return True
        cursor = db.ExternalAlertCursor(
            tenant=tenant,
            fingerprint=fp,
            observed=prior.observed,
            status=prior.payload["status"],
            instance_scoped=scoped_identity,
        )
        s.add(cursor)
    old = (cursor.observed, ALERT_STATE_PRIORITY[cursor.status])
    new = (row.observed, ALERT_STATE_PRIORITY[status])
    if new <= old:
        return False
    cursor.observed = row.observed
    cursor.status = status
    cursor.instance_scoped = scoped_identity
    return True


def close_external_incident(tenant, incident_id):
    """Record explicit operator confirmation after all monitored conditions clear.

    No remediation execution or automatic claim of application verification is
    made. The workspace lock serializes closure and ingested or swept alert state.
    """
    ensure_configured()
    if restricted_metrics.enabled():
        raise HTTPException(403, "Incident closure disabled in restricted metrics mode")
    with db.Session() as s:
        workspace = s.get(db.Workspace, tenant, with_for_update=True)
        if workspace is None or workspace.emergency:
            raise HTTPException(409, "Workspace unavailable or emergency stop active")
        incident = s.scalar(
            select(db.Incident).where(db.Incident.tenant == tenant, db.Incident.id == incident_id).with_for_update()
        )
        if incident is None or incident.source != "external":
            raise HTTPException(404, "External incident not found")
        if incident.status == "resolved" and incident.recovered is not None:
            return {"status": "resolved", "incident_id": incident.id, "confirmed_at": incident.recovered}
        if incident.status != "monitor_recovered":
            raise HTTPException(409, "All alert conditions must clear before operator confirmation")
        alerts = list(
            s.scalars(
                select(db.ExternalAlert)
                .where(db.ExternalAlert.tenant == tenant, db.ExternalAlert.incident_id == incident_id)
                .with_for_update()
            )
        )
        if not alerts or any(alert.status != "resolved" for alert in alerts):
            raise HTTPException(409, "Current resolved alert evidence required")
        internal_conditions = {
            fingerprint(incident.namespace, incident.service, condition)
            for condition in ("slo_error_budget_burn", "error_rate_anomaly", "missing_telemetry")
        }
        for alert in alerts:
            if alert.fingerprint in internal_conditions:
                continue
            cursor = s.get(db.ExternalAlertCursor, (tenant, alert.fingerprint))
            if cursor is None or not cursor.instance_scoped or cursor.status != "resolved":
                raise HTTPException(409, "Legacy or unscoped alert requires explicit reconciliation before closure")
        if s.scalar(
            select(db.Investigation.id)
            .where(
                db.Investigation.tenant == tenant,
                db.Investigation.incident_id == incident_id,
                db.Investigation.ended.is_(None),
                db.Investigation.lease_until > db.now(),
            )
            .limit(1)
        ):
            raise HTTPException(409, "Investigation still active; retry after it completes")
        incident.status = "resolved"
        incident.recovered = db.now()
        incident.timeline = list(incident.timeline) + [
            {
                "stage": "operator_confirmed_monitor_recovery",
                "at": incident.recovered,
                "detail": "Operator confirmed closure after monitored alerts cleared. No remediation or independent application verification was executed.",
            }
        ]
        db.record_audit(s, tenant, "external.operator_confirmed_recovery", incident=incident_id)
        s.commit()
        return {"status": "resolved", "incident_id": incident.id, "confirmed_at": incident.recovered}


def fire(s, tenant, namespace, service, condition, payload, severity="P1", alert_fingerprint=None):
    fp = alert_fingerprint or fingerprint(namespace, service, condition)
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
            db.Incident.status.in_(["open", "investigating", "uncertain", "monitor_recovered"]),
        )
        .order_by(db.Incident.detected.desc())
        .limit(1)
    )
    if incident:
        if incident.status == "monitor_recovered":
            # The operator has not confirmed closure yet. A newer firing
            # observation reopens the same incident instead of orphaning its alerts.
            incident.status = "open"
            incident.timeline = list(incident.timeline) + [{"stage": "monitor_reopened", "at": db.now()}]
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
            title=f"{namespace}/{service}: {condition}"[:180],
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


def resolve_alert(s, tenant, namespace, service, condition, alert_fingerprint=None):
    alert = s.scalar(
        select(db.ExternalAlert).where(
            db.ExternalAlert.tenant == tenant,
            db.ExternalAlert.fingerprint == (alert_fingerprint or fingerprint(namespace, service, condition)),
            db.ExternalAlert.status != "resolved",
        )
    )
    if not alert:
        return
    alert.status = "resolved"
    s.flush()
    other = s.scalar(
        select(db.ExternalAlert).where(
            db.ExternalAlert.incident_id == alert.incident_id, db.ExternalAlert.status != "resolved"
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


def mark_alert_unknown(s, tenant, fp):
    """Do not assert healthy or create a new outage from insufficient data."""
    alert = s.scalar(
        select(db.ExternalAlert)
        .where(db.ExternalAlert.tenant == tenant, db.ExternalAlert.fingerprint == fp)
        .with_for_update()
    )
    if alert is None:
        return
    incident = s.get(db.Incident, alert.incident_id)
    if incident.status == "resolved":  # A completed operator decision is historical.
        return
    alert.status = "insufficient_data"
    if incident.status == "monitor_recovered":
        incident.status = "uncertain"
        incident.timeline = list(incident.timeline) + [
            {
                "stage": "monitor_recovery_uncertain",
                "at": db.now(),
                "detail": "A newer or conflicting observation is insufficient to verify recovery.",
            }
        ]
        db.record_audit(s, tenant, "external.monitor_recovery_uncertain", incident=incident.id)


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
                instance_key = payload.get("alert_instance") if observation.source == "alertmanager" else None
                scoped_identity = observation.source == "cloudwatch" or bool(instance_key)
                # Preserve legacy aggregate alert identities; never automatically
                # clear them from a single unscoped resolution or a new instance.
                fp = fingerprint(
                    observation.namespace,
                    observation.service,
                    condition + ":" + instance_key if instance_key else condition,
                )
                if not accept_alert_state(s, tenant, row, condition, fp, instance_key, scoped_identity):
                    continue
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
                            alert_fingerprint=fp,
                        )
                    )
                elif payload.get("status") == "resolved" and scoped_identity:
                    resolve_alert(
                        s, tenant, observation.namespace, observation.service, condition, alert_fingerprint=fp
                    )
                elif payload.get("status") == "insufficient_data":
                    mark_alert_unknown(s, tenant, fp)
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
            instance_key = alertmanager_instance_key(alert.get("fingerprint"), labels)
            ext = hashlib.sha256(f"{instance_key}:{status}:{stamp}".encode()).hexdigest()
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
                        "alert_instance": instance_key,
                        "status": status,
                        "severity": labels.get("severity", "unknown"),
                        "summary": redact(alert.get("annotations", {}).get("summary", "")),
                    },
                )
            )
        except (ValueError, TypeError):
            continue
    return rows
