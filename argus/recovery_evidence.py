"""Evidence-gated recovery review for the private synthetic lab.

A report is not an authorization to act. This module has no executor,
inference provider, infrastructure client or production mutation path.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from argus import db, safety
from argus.enterprise_models import OrganizationWorkspace
from argus.recovery_models import RecoveryReviewPolicy, RecoveryTrial
from packages.telemetry.detection import anomalous_span

router = APIRouter(prefix="/v1/recovery-review", tags=["recovery-review"])
RUNBOOK = "restore_demo_service"
MAX_AGE = 86400
PROBE_COUNT = 3
MAX_SPANS = 100


def enabled():
    return (
        os.getenv("ARGUS_RECOVERY_EVIDENCE") == "1"
        and all(os.getenv(key) != "1" for key in (
            "ARGUS_PUBLIC_DEMO", "ARGUS_PRODUCTION", "ARGUS_RESTRICTED_METRICS_ONLY",
        ))
        and re.fullmatch(r"[0-9a-f]{40}", os.getenv("ARGUS_RECOVERY_RELEASE", "")) is not None
    )


def scope_key(scope):
    return hashlib.sha256(json.dumps(scope, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def workspace(s, tenant, *, lock=False):
    q = select(db.Workspace).where(db.Workspace.id == tenant)
    ws = s.scalar(q.with_for_update() if lock else q)
    return ws if ws is not None and not ws.emergency and s.get(OrganizationWorkspace, tenant) is None else None


def current_scope(s, tenant, service, kind, intensity):
    """Pin actual lab release, verified runbook content, and deployment version."""
    if (
        not enabled() or not workspace(s, tenant)
        or service not in safety.SERVICES or kind not in safety.FAULTS
        or not isinstance(intensity, int) or isinstance(intensity, bool) or not 1 <= intensity <= 3
        or (kind == "queue_backlog" and service != "notifications")
    ):
        return None
    books = list(s.scalars(select(db.Runbook).where(
        db.Runbook.tenant == tenant, db.Runbook.service == service, db.Runbook.verified.is_(True)
    ).limit(2)))
    deployment = s.scalar(select(db.Deployment).where(
        db.Deployment.tenant == tenant, db.Deployment.service == service
    ).order_by(db.Deployment.created.desc(), db.Deployment.id.desc()).limit(1))
    if len(books) != 1 or not deployment:
        return None
    book = books[0]
    return {
        "tenant": tenant,
        "service": service,
        "fault_kind": kind,
        "intensity": intensity,
        "runbook": RUNBOOK,
        "runbook_id": book.id,
        "runbook_sha256": hashlib.sha256(book.text.encode()).hexdigest(),
        "release": os.environ["ARGUS_RECOVERY_RELEASE"],
        "deployment_version": deployment.version,
    }


def capture_scope(s, tenant, approval, incident, faults):
    """Capture only a single active, explicitly restored demo fault before it changes."""
    if (
        not enabled() or len(faults) != 1 or incident.tenant != tenant or incident.source != "demo"
        or approval.tenant != tenant or approval.incident_id != incident.id
        or approval.proposal.get("action") != RUNBOOK
    ):
        return None
    fault = faults[0]
    service = approval.proposal.get("target")
    if fault.tenant != tenant or fault.service != service or incident.root_cause != service:
        return None
    scope = current_scope(s, tenant, service, fault.kind, fault.intensity)
    if scope is None:
        return None
    return {"scope": scope, "fault_id": fault.id}


def _valid_ids(values, maximum):
    return (
        isinstance(values, list) and 0 < len(values) <= maximum
        and all(isinstance(value, str) and 0 < len(value) <= 48 for value in values)
        and len(set(values)) == len(values)
    )


def verify_probe_spans(s, tenant, service, traffic, started):
    """Read only exact own-tenant traces, with nonempty target and root coverage."""
    trace_ids = [row.get("trace_id") for row in traffic]
    if (
        not _valid_ids(trace_ids, PROBE_COUNT) or len(trace_ids) != PROBE_COUNT
        or not math.isfinite(started)
    ):
        return False, []
    probes = list(s.scalars(select(db.Span).where(
        db.Span.tenant == tenant, db.Span.trace_id.in_(trace_ids), db.Span.started >= started,
    ).limit(MAX_SPANS + 1)))
    target = {r.trace_id for r in probes if r.service == service}
    gateway = {r.trace_id for r in probes if r.service == "gateway" and r.parent_id is None}
    complete = bool(probes) and len(probes) <= MAX_SPANS and target == gateway == set(trace_ids)
    clean = complete and all(
        200 <= r.status < 400 and not r.origin_error
        and math.isfinite(r.duration_ms) and r.duration_ms >= 0 and not anomalous_span(r)
        for r in probes
    )
    return clean and all(row.get("ok") is True for row in traffic), probes[:MAX_SPANS]


def record_outcome(s, tenant, execution, incident, traffic, started, recovered):
    """Internal verifier only; derive objective checks from persisted own-tenant spans.

    Record the first observation per manually approved execution, including
    failures. A subsequent retry cannot turn a failed sample into a pass.
    """
    pinned = execution.result.get("recovery_scope")
    if not enabled() or not pinned or not workspace(s, tenant):
        return
    if execution.tenant != tenant or incident.tenant != tenant or incident.source != "demo":
        return
    approval = s.scalar(select(db.Approval).where(
        db.Approval.id == execution.approval_id, db.Approval.tenant == tenant,
        db.Approval.incident_id == incident.id, db.Approval.status == "approved",
    ))
    if approval is None or approval.decided is None:
        return
    scope = pinned["scope"]
    if scope["tenant"] != tenant or scope["runbook"] != RUNBOOK:
        return
    if s.scalar(select(RecoveryTrial.id).where(
        RecoveryTrial.tenant == tenant, RecoveryTrial.execution_id == execution.id
    )):
        return

    service, kind = scope["service"], scope["fault_kind"]
    if approval.proposal.get("action") != RUNBOOK or approval.proposal.get("target") != service:
        return
    fault = s.scalar(select(db.Fault).where(
        db.Fault.id == pinned["fault_id"], db.Fault.tenant == tenant,
        db.Fault.service == service, db.Fault.kind == kind, db.Fault.intensity == scope["intensity"],
    ))
    supporting = approval.proposal.get("evidence_ids")
    origin_ids = []
    if fault is not None and not fault.active and _valid_ids(supporting, 60):
        origin_spans = s.scalars(select(db.Span).where(
            db.Span.tenant == tenant, db.Span.id.in_(supporting), db.Span.service == service,
            db.Span.origin_error.is_(True), db.Span.started >= fault.started,
            db.Span.started <= min(approval.decided, fault.expires),
            db.Span.code == ("dependency_timeout" if kind == "downstream_timeout" else kind),
        ).limit(60))
        origin_ids = [row.id for row in origin_spans if math.isfinite(row.duration_ms) and anomalous_span(row)]

    trace_ids = [row.get("trace_id") for row in traffic]
    clean, probes = verify_probe_spans(s, tenant, service, traffic, max(started, approval.decided))
    stable_scope = current_scope(s, tenant, service, kind, scope["intensity"])
    outcome = "failed" if not recovered else "insufficient"
    # Rollback explicitly changes the deployment version, so this initial evaluator
    # does not promote candidate-version rollback to autonomous eligibility.
    if recovered and stable_scope == scope and origin_ids and clean:
        outcome = "passed"
    trial = RecoveryTrial(
        tenant=tenant, execution_id=execution.id, scope_key=scope_key(scope), scope=scope,
        outcome=outcome, evidence={
            "origin_span_ids": sorted(origin_ids),
            "probe_trace_ids": sorted(trace_ids) if _valid_ids(trace_ids, PROBE_COUNT) else [],
            "probe_count": len(probes),
            "objective_checks_passed": bool(clean),
        },
    )
    s.add(trial)
    s.flush()
    db.record_audit(s, tenant, "recovery.review.trial", trial_id=trial.id, outcome=outcome)


class ScopeInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    service: str = Field(min_length=1, max_length=32)
    fault_kind: str = Field(min_length=1, max_length=48)
    intensity: int = Field(default=1, ge=1, le=3)


class PolicyInput(ScopeInput):
    minimum_trials: int = Field(default=3, ge=3, le=20)
    ttl_seconds: int = Field(default=3600, ge=60, le=MAX_AGE)


def require_scope(s, tenant, body):
    if not enabled():
        raise HTTPException(403, "Recovery review is disabled")
    scope = current_scope(s, tenant, body.service, body.fault_kind, body.intensity)
    if scope is None:
        raise HTTPException(409, "Missing or ineligible current recovery scope")
    return scope


@router.post("/policies")
def approve_review_policy(
    body: PolicyInput, auth=Depends(safety.session_actor), authorization: str = Header(default="")
):
    """Record a distinct human approver's expiring review policy, not an action."""
    tenant, role = auth
    if role != "approver":
        raise HTTPException(403, "Separate approver role required")
    with db.Session() as s:
        if workspace(s, tenant, lock=True) is None:
            raise HTTPException(409, "Workspace disabled")
        scope = require_scope(s, tenant, body)
        token = s.get(db.AccessToken, safety.digest(authorization[7:]))
        current = db.now()
        if (
            token is None or token.tenant != tenant or token.role != "approver"
            or token.revoked or token.expires <= current
        ):
            raise HTTPException(403, "Current separate approver credential required")
        key = scope_key(scope)
        policy = s.get(RecoveryReviewPolicy, (tenant, key))
        if policy is None:
            policy = RecoveryReviewPolicy(tenant=tenant, scope_key=key)
            s.add(policy)
        policy.approver_id = token.id
        policy.minimum_trials = body.minimum_trials
        policy.approved = current
        policy.expires = min(current + body.ttl_seconds, token.expires)
        db.record_audit(s, tenant, "recovery.review.policy", scope_key=key, expires=policy.expires)
        s.commit()
        return {"scope_key": key, "expires": policy.expires, "execution_authorized": False}


def evaluate_review(s, tenant, scope):
    """Bound the query by scope, freshness, and a small recent-sample window."""
    if not enabled() or scope["tenant"] != tenant or workspace(s, tenant) is None:
        return {"eligible_for_review": False, "reason": "disabled", "execution_authorized": False}
    if current_scope(s, tenant, scope["service"], scope["fault_kind"], scope["intensity"]) != scope:
        return {"eligible_for_review": False, "reason": "scope_drift", "execution_authorized": False}
    current = db.now()
    key = scope_key(scope)
    policy = s.get(RecoveryReviewPolicy, (tenant, key))
    if policy is None or policy.expires <= current:
        return {"eligible_for_review": False, "reason": "missing_or_expired_policy", "execution_authorized": False}
    approver = s.scalar(select(db.AccessToken).where(
        db.AccessToken.id == policy.approver_id, db.AccessToken.tenant == tenant,
        db.AccessToken.role == "approver", db.AccessToken.revoked.is_(False), db.AccessToken.expires > current,
    ))
    if approver is None:
        return {"eligible_for_review": False, "reason": "approver_inactive", "execution_authorized": False}
    trials = list(s.scalars(select(RecoveryTrial).where(
        RecoveryTrial.tenant == tenant, RecoveryTrial.scope_key == key,
        RecoveryTrial.created >= current - MAX_AGE, RecoveryTrial.created <= current,
    ).order_by(RecoveryTrial.created.desc(), RecoveryTrial.id.desc()).limit(policy.minimum_trials)))
    passed = sum(row.outcome == "passed" and row.scope == scope for row in trials)
    eligible = len(trials) == policy.minimum_trials and passed == len(trials)
    return {
        "eligible_for_review": eligible,
        "reason": "evidence_satisfied" if eligible else "insufficient_or_failed_recent_evidence",
        "required_trials": policy.minimum_trials, "observed_trials": len(trials), "passed_trials": passed,
        "trial_ids": [row.id for row in trials],
        "execution_authorized": False,
    }


@router.post("/evaluate")
def review_status(body: ScopeInput, tenant: str = Depends(safety.actor)):
    with db.Session() as s:
        return evaluate_review(s, tenant, require_scope(s, tenant, body))
