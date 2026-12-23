"""Customer-enrolled staging deployment changes, never available in public demo."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator
from sqlalchemy import select
from argus import db, safety
from argus.remediation_models import StagingAction, StagingTarget
from argus.enterprise_models import OrganizationWorkspace

router = APIRouter(prefix="/v1/staging", tags=["staging-remediation"])
Name = Annotated[str, StringConstraints(pattern=r"^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$")]
Image = Annotated[str, StringConstraints(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,400}@sha256:[0-9a-f]{64}$")]
Key = Annotated[str, StringConstraints(min_length=8, max_length=128)]
Hash = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class TargetInput(Strict):
    namespace: Name
    deployment: Name
    container: Name
    allowed_images: list[Image] = Field(default_factory=list, max_length=12)
    min_replicas: int = Field(default=1, ge=1, le=5)
    max_replicas: int = Field(default=3, ge=1, le=5)

    @model_validator(mode="after")
    def bounds(self):
        if self.min_replicas > self.max_replicas:
            raise ValueError("Invalid replica interval")
        return self


class ActionInput(Strict):
    target_id: str = Field(min_length=36, max_length=36)
    idempotency_key: Key
    action: Literal["restart", "scale", "rollback"]
    incident_id: str | None = Field(default=None, min_length=36, max_length=36)
    replicas: int | None = Field(default=None, ge=1, le=5)
    image: Image | None = None

    @model_validator(mode="after")
    def parameters(self):
        if (self.action == "scale") != (self.replicas is not None) or (self.action == "rollback") != (self.image is not None):
            raise ValueError("Only scale accepts replicas and only rollback accepts image")
        return self


class Snapshot(Strict):
    uid: str = Field(min_length=1, max_length=128)
    resource_version: str = Field(min_length=1, max_length=128)
    generation: int = Field(ge=1)
    replicas: int = Field(ge=0, le=10000)
    surge: int = Field(ge=0, le=7)
    image: str = Field(min_length=1, max_length=512)
    ready: int = Field(ge=0, le=10000)
    available: int = Field(ge=0, le=10000)
    updated: int = Field(ge=0, le=10000)
    observed_generation: int = Field(ge=0)
    unavailable: int = Field(ge=0, le=10000)
    total: int = Field(ge=0, le=10000)
    applied_action: str = Field(default="", max_length=128)
    environment: Literal["staging"]


class Plan(Strict):
    before: Snapshot
    proposed: Snapshot


class Decision(Strict):
    plan_hash: Hash
    approve: bool


class Report(Strict):
    lease_token: str = Field(min_length=20, max_length=128)
    stage: Literal["dry_run", "execute"]
    outcome: Literal["success", "failed", "uncertain"]
    plan: Plan | None = None
    snapshot: Snapshot | None = None
    error: Literal["precondition", "policy", "api_rejected", "api_unavailable", "recovery_timeout", "invalid_response"] | None = None


def enabled():
    if os.getenv("ARGUS_PUBLIC_DEMO") == "1" or os.getenv("ARGUS_STAGING_REMEDIATION") != "1":
        raise HTTPException(403, "Staging remediation disabled")


def workspace_active(s, tenant):
    ws = s.scalar(select(db.Workspace).where(db.Workspace.id == tenant).with_for_update())
    if ws is None or ws.emergency:
        raise HTTPException(409, "Emergency stop active")
    if os.getenv("ARGUS_PRODUCTION") == "1":
        link = s.get(OrganizationWorkspace, tenant)
        if link is None or link.environment != "staging":
            raise HTTPException(403, "An explicit staging workspace is required")


def target_view(t):
    return {"id": t.id, "namespace": t.namespace, "deployment": t.deployment, "container": t.container,
            "policy": t.policy, "enabled": t.enabled}


def action_view(a):
    return {"id": a.id, "target_id": a.target_id, "request": a.request, "status": a.status,
            "plan": a.plan, "plan_hash": a.plan_hash, "result": a.result, "approved": a.approved}


def strict_approver(auth=Depends(safety.session_actor)):
    tenant, role = auth
    if role != "approver":
        raise HTTPException(403, "Separate approver role required")
    return tenant


def connector_scope(authorization: str = Header(default=""), x_argus_workspace: str = Header(default="")):
    enabled()
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "Action connector token required")
    with db.Session() as s:
        t = s.scalar(select(StagingTarget).where(StagingTarget.connector_hash == safety.digest(authorization[7:]),
                     StagingTarget.enabled.is_(True), StagingTarget.created > db.now()-86400))
        if not t or (x_argus_workspace and t.tenant != x_argus_workspace):
            raise HTTPException(403, "Explicit action connector enrollment required")
        return t.tenant


def binding(s, tenant, auth):
    target = s.scalar(select(StagingTarget).where(
        StagingTarget.tenant == tenant, StagingTarget.connector_hash == safety.digest(auth[7:]),
        StagingTarget.enabled.is_(True), StagingTarget.created > db.now()-86400))
    if not target:
        raise HTTPException(403, "Explicit action connector enrollment required")
    return target


@router.post("/targets", status_code=201)
def enroll(body: TargetInput, tenant: str = Depends(safety.operator)):
    enabled()
    raw = secrets.token_urlsafe(36)
    fingerprint = safety.digest(raw)
    with db.Session() as s:
        workspace_active(s, tenant)
        if s.scalar(select(StagingTarget).where(StagingTarget.tenant == tenant,
                    StagingTarget.namespace == body.namespace, StagingTarget.deployment == body.deployment)):
            raise HTTPException(409, "Deployment already enrolled")
        policy = body.model_dump(exclude={"namespace", "deployment", "container"})
        target = StagingTarget(tenant=tenant, namespace=body.namespace, deployment=body.deployment,
                               container=body.container, policy=policy, connector_hash=fingerprint)
        s.add(target)
        s.flush()
        db.record_audit(s, tenant, "staging.target.enrolled", target_id=target.id,
                        namespace=target.namespace, deployment=target.deployment, policy=policy)
        s.commit()
        return {**target_view(target), "connector_token": raw}


@router.get("/targets")
def targets(tenant: str = Depends(safety.actor)):
    enabled()
    with db.Session() as s:
        return [target_view(t) for t in s.scalars(select(StagingTarget).where(StagingTarget.tenant == tenant))]


@router.delete("/targets/{target_id}")
def disable_target(target_id: str, tenant: str = Depends(safety.operator)):
    enabled()
    with db.Session() as s:
        s.scalar(select(db.Workspace).where(db.Workspace.id == tenant).with_for_update())
        t = s.scalar(select(StagingTarget).where(StagingTarget.id == target_id, StagingTarget.tenant == tenant))
        if not t:
            raise HTTPException(404, "Target not found")
        t.enabled = False
        db.record_audit(s, tenant, "staging.target.disabled", target_id=t.id)
        s.commit()
        return target_view(t)

 
@router.post("/targets/{target_id}/rotate-token")
def rotate_target_token(target_id: str, tenant: str = Depends(safety.operator)):
    enabled()
    with db.Session() as s:
        workspace_active(s, tenant)
        t = s.scalar(select(StagingTarget).where(StagingTarget.id == target_id, StagingTarget.tenant == tenant,
                     StagingTarget.enabled.is_(True)).with_for_update())
        if not t:
            raise HTTPException(404, "Target not found")
        if s.scalar(select(StagingAction).where(StagingAction.target_id == t.id,
                   StagingAction.lease_until > db.now())):
            raise HTTPException(409, "Wait for active connector claim to expire")
        raw = secrets.token_urlsafe(36)
        t.connector_hash = safety.digest(raw)
        t.created = db.now()
        db.record_audit(s, tenant, "staging.target.token_rotated", target_id=t.id)
        s.commit()
        return {**target_view(t), "connector_token": raw}


def permit(req, target):
    if req["action"] == "scale" and not target.policy["min_replicas"] <= req["replicas"] <= target.policy["max_replicas"]:
        raise HTTPException(422, "Replica count exceeds explicitly authorized range")
    if req["action"] == "rollback" and req["image"] not in target.policy["allowed_images"]:
        raise HTTPException(422, "Rollback image is not an authorized digest")


@router.post("/actions", status_code=201)
def propose(body: ActionInput, tenant: str = Depends(safety.operator)):
    enabled()
    with db.Session() as s:
        workspace_active(s, tenant)
        target = s.scalar(select(StagingTarget).where(StagingTarget.id == body.target_id,
                          StagingTarget.tenant == tenant, StagingTarget.enabled.is_(True)))
        if not target:
            raise HTTPException(404, "Target not found")
        req = body.model_dump()
        if body.incident_id:
            incident = s.scalar(select(db.Incident).where(db.Incident.id == body.incident_id,
                       db.Incident.tenant == tenant, db.Incident.source == "external",
                       db.Incident.namespace == target.namespace, db.Incident.service == target.deployment))
            if not incident:
                raise HTTPException(404, "Matching external incident not found")
        previous = s.scalar(select(StagingAction).where(StagingAction.tenant == tenant,
                           StagingAction.idempotency_key == body.idempotency_key))
        if previous:
            if previous.request != req:
                raise HTTPException(409, "Idempotency key already used for another request")
            return action_view(previous)
        permit(req, target)
        for stale in s.scalars(select(StagingAction).where(StagingAction.target_id == target.id,
                              StagingAction.status.in_(["dry_run_pending", "awaiting_approval"]),
                              StagingAction.created < db.now()-900)):
            stale.status = "expired"
            db.record_audit(s, tenant, "staging.action.expired", action_id=stale.id, status=stale.status)
        if s.scalar(select(StagingAction).where(StagingAction.target_id == target.id, StagingAction.status.in_(
                ["dry_run_pending", "awaiting_approval", "approved"]))):
            raise HTTPException(409, "Target already has an active action")
        action = StagingAction(tenant=tenant, target_id=target.id, request=req,
                               idempotency_key=body.idempotency_key, status="dry_run_pending")
        s.add(action)
        s.flush()
        db.record_audit(s, tenant, "staging.action.proposed", action_id=action.id, request=req)
        s.commit()
        return action_view(action)


@router.get("/actions")
def actions(tenant: str = Depends(safety.actor)):
    enabled()
    with db.Session() as s:
        return [action_view(a) for a in s.scalars(select(StagingAction).where(
            StagingAction.tenant == tenant).order_by(StagingAction.created.desc()).limit(100))]


@router.post("/actions/{action_id}/approve")
def approve(action_id: str, body: Decision, tenant: str = Depends(strict_approver)):
    enabled()
    with db.Session() as s:
        workspace_active(s, tenant)
        a = s.scalar(select(StagingAction).where(StagingAction.id == action_id,
                     StagingAction.tenant == tenant).with_for_update())
        if not a:
            raise HTTPException(404, "Action not found")
        if a.status != "awaiting_approval" or not hmac.compare_digest(a.plan_hash, body.plan_hash):
            raise HTTPException(409, "Exact dry-run plan must be approved")
        if a.created < db.now() - 900:
            raise HTTPException(409, "Plan expired")
        a.status = "approved" if body.approve else "rejected"
        a.approved = db.now() if body.approve else None
        a.attempts = 0
        db.record_audit(s, tenant, "staging.action.decision", action_id=a.id, approve=body.approve, plan_hash=a.plan_hash)
        s.commit()
        return action_view(a)


@router.post("/connector/claim")
def claim(tenant: str = Depends(connector_scope), authorization: str = Header()):
    enabled()
    with db.Session() as s:
        workspace_active(s, tenant)
        target = binding(s, tenant, authorization)
        a = s.scalar(select(StagingAction).where(StagingAction.target_id == target.id,
                    StagingAction.status.in_(["dry_run_pending", "approved"]),
                    StagingAction.lease_until < db.now()).order_by(StagingAction.created).with_for_update())
        if not a:
            return {"job": None}
        if a.attempts >= 3 or (a.approved or a.created) < db.now() - 900:
            a.status = "uncertain" if a.approved and a.attempts else "expired"
            db.record_audit(s, tenant, "staging.action.expired", action_id=a.id, status=a.status)
            s.commit()
            return {"job": None}
        raw = secrets.token_urlsafe(32)
        a.lease_hash = safety.digest(raw)
        a.lease_until = db.now() + 180
        a.attempts += 1
        stage = "execute" if a.status == "approved" else "dry_run"
        db.record_audit(s, tenant, "staging.action.claimed", action_id=a.id, stage=stage, attempt=a.attempts)
        s.commit()
        return {"job": {"id": a.id, "stage": stage, "request": a.request,
                        "target": target_view(target), "plan": a.plan, "lease_token": raw}}


def plan_valid(a, t, p):
    before, after = p.before, p.proposed
    req = a.request
    if before.uid != after.uid or not all(t.policy["min_replicas"] <= v <= t.policy["max_replicas"]
                                        for v in (before.replicas, after.replicas)):
        return False
    return (after.applied_action == a.id and after.replicas == (req["replicas"] if req["action"] == "scale" else before.replicas)
            and after.image == (req["image"] if req["action"] == "rollback" else before.image)
            and before.replicas + before.surge <= 7 and after.replicas + after.surge <= 7
            and (req["action"] != "restart" or after.generation > before.generation))


@router.post("/connector/{action_id}/report")
def report(action_id: str, body: Report, tenant: str = Depends(connector_scope), authorization: str = Header()):
    enabled()
    with db.Session() as s:
        workspace_active(s, tenant)
        target = binding(s, tenant, authorization)
        a = s.scalar(select(StagingAction).where(StagingAction.id == action_id,
                     StagingAction.target_id == target.id, StagingAction.tenant == tenant).with_for_update())
        if not a:
            raise HTTPException(404, "Action not found")
        expected = "approved" if body.stage == "execute" else "dry_run_pending"
        if (a.status != expected or a.lease_until < db.now()
                or not hmac.compare_digest(a.lease_hash, safety.digest(body.lease_token))):
            raise HTTPException(409, "Stale or invalid claim")
        if body.outcome == "success":
            if body.stage == "dry_run":
                if not body.plan or not plan_valid(a, target, body.plan):
                    raise HTTPException(422, "Invalid dry run result")
                before = body.plan.before
                inverse = ({"action": "scale", "replicas": before.replicas} if a.request["action"] == "scale" else
                           {"action": "rollback", "image": before.image} if before.image in target.policy["allowed_images"]
                           and a.request["action"] == "rollback" else None)
                a.plan = {**body.plan.model_dump(), "blast_radius": {"deployments": 1, "max_desired_replicas":
                         max(before.replicas, body.plan.proposed.replicas), "max_pods_including_configured_surge":
                         max(before.replicas + before.surge, body.plan.proposed.replicas + body.plan.proposed.surge)},
                          "inverse_requires_new_approval": inverse}
                a.plan_hash = hashlib.sha256(json.dumps([a.id, a.request, a.plan], sort_keys=True).encode()).hexdigest()
                a.status = "awaiting_approval"
            else:
                snap = body.snapshot
                expected_snap = a.plan["proposed"]
                if (not snap or snap.uid != expected_snap["uid"] or snap.applied_action != a.id
                        or snap.replicas != expected_snap["replicas"] or snap.image != expected_snap["image"]
                        or snap.observed_generation < snap.generation or snap.ready != snap.replicas
                        or snap.available != snap.replicas or snap.updated != snap.replicas or snap.total != snap.replicas
                        or snap.unavailable != 0 or snap.surge != expected_snap["surge"]
                        or (a.request["action"] == "restart" and snap.generation <= a.plan["before"]["generation"])):
                    raise HTTPException(422, "Recovery verification failed")
                a.status = "recovered"
                a.result = {"snapshot": snap.model_dump(), "verification": "kubernetes_rollout",
                            "rollout_completed_at": db.now(), "application_verification": "pending"}
        else:
            a.status = body.outcome
            a.result = {"error": body.error or "invalid_response"}
        a.lease_hash = ""
        a.lease_until = 0
        db.record_audit(s, tenant, "staging.action.reported", action_id=a.id, stage=body.stage,
                        status=a.status, plan_hash=a.plan_hash, result=a.result)
        s.commit()
        return action_view(a)


@router.post("/actions/{action_id}/verify")
def verify_application(action_id: str, subject=Depends(safety.session_actor)):
    """Corroborate application health using independent post-rollout telemetry, never close an SLO alert."""
    enabled()
    tenant, role = subject
    if role not in ("operator", "approver"):
        raise HTTPException(403, "Operator or approver role required")
    with db.Session() as s:
        workspace_active(s, tenant)
        a = s.scalar(select(StagingAction).where(StagingAction.id == action_id,
                     StagingAction.tenant == tenant).with_for_update())
        if not a:
            raise HTTPException(404, "Action not found")
        if a.status != "recovered" or not a.request.get("incident_id") or "rollout_completed_at" not in a.result:
            raise HTTPException(409, "Linked incident and recovered rollout required")
        if isinstance(a.result.get("application_verification"), dict):
            return action_view(a)
        t = s.get(StagingTarget, a.target_id)
        if t is None:
            raise HTTPException(404, "Staging target not found")
        incident = s.scalar(select(db.Incident).where(db.Incident.id == a.request["incident_id"],
                   db.Incident.tenant == tenant, db.Incident.source == "external",
                   db.Incident.namespace == t.namespace, db.Incident.service == t.deployment).with_for_update())
        if not incident:
            raise HTTPException(404, "Matching external incident not found")
        completed = a.result["rollout_completed_at"]
        now = db.now()
        rows = list(s.scalars(select(db.ExternalSignal).where(db.ExternalSignal.tenant == tenant,
            db.ExternalSignal.namespace == incident.namespace, db.ExternalSignal.service == incident.service,
            db.ExternalSignal.observed > max(completed, now-300), db.ExternalSignal.observed <= now,
            db.ExternalSignal.received >= completed, db.ExternalSignal.received <= now,
            db.ExternalSignal.source.in_(["opentelemetry", "prometheus"]),
            db.ExternalSignal.kind.in_(["trace", "window"])).order_by(db.ExternalSignal.observed.desc()).limit(200)))
        evidence = []
        failures = []
        for row in rows:
            p = row.payload
            if row.kind == "trace" and row.source == "opentelemetry":
                code = p.get("http_status")
                if p.get("status") == "ERROR" or (type(code) is int and code >= 500):
                    failures.append(row.id)
                elif type(code) is int and 200 <= code < 400 and p.get("trace_id") and p.get("span_id"):
                    evidence.append(row)
            elif row.kind == "window" and row.source == "prometheus" and p.get("window") == "5m":
                # An aggregate must cover only time after rollout; historical burn is not reset.
                if row.observed - 300 >= completed and type(p.get("total")) in (int, float) and p["total"] > 0:
                    if p.get("errors") == 0:
                        evidence.append(row)
                    elif type(p.get("errors")) in (int, float) and p["errors"] > 0:
                        failures.append(row.id)
        if failures or not evidence:
            raise HTTPException(409, "No uncontradicted fresh successful application telemetry")
        verified = {"status": "verified", "at": now, "scope": "post_rollout_observations",
                    "signal_ids": [row.id for row in evidence[:12]],
                    "incident_status_unchanged": incident.status}
        a.result = {**a.result, "application_verification": verified}
        prior = dict(incident.postmortem or {})
        prior["staging_actions"] = {**prior.get("staging_actions", {}), a.id: {
            "verified": verified, "action": a.request["action"], "rollout_completed_at": completed}}
        incident.postmortem = prior
        incident.timeline = [*incident.timeline, {"stage": "staging_application_verified", "at": now,
            "detail": "Fresh application success observed after approved staging rollout; SLO status unchanged.",
            "action_id": a.id, "signal_ids": verified["signal_ids"]}]
        db.record_audit(s, tenant, "staging.application.verified", action_id=a.id,
                        incident_id=incident.id, signal_ids=verified["signal_ids"])
        s.commit()
        return action_view(a)
