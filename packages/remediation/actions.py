"""Signed-off, tenant-scoped sandbox restoration; never an arbitrary command."""

from __future__ import annotations
from sqlalchemy import select
import asyncio
from argus.queue import process_jobs
from argus.knowledge import embed
from fastapi import HTTPException
from argus import db, recovery_evidence
from argus.demo import generate_traffic
from argus.safety import SERVICES


async def decide(tenant, approval_id, decision):
    if decision not in ("approve", "reject", "cancel"):
        raise HTTPException(422, "Invalid decision")
    with db.Session() as s:
        approval = s.scalar(
            select(db.Approval).where(db.Approval.tenant == tenant, db.Approval.id == approval_id).with_for_update()
        )
        if approval is None:
            raise HTTPException(404, "Approval not found")
        if approval.status != "pending":
            raise HTTPException(409, "Approval already decided")
        incident = s.get(db.Incident, approval.incident_id)
        if decision != "approve":
            approval.status = decision + "ed" if decision == "reject" else "cancelled"
            approval.decided = db.now()
            incident.status = "cancelled"
            s.commit()
            return {"status": approval.status}
        if s.get(db.Workspace, tenant).emergency:
            raise HTTPException(409, "Emergency stop is active")
        proposal = approval.proposal
        if proposal.get("action") != "restore_demo_service" or proposal.get("target") not in SERVICES:
            raise HTTPException(403, "Prohibited remediation")
        service = proposal["target"]
        faults = list(
            s.scalars(
                select(db.Fault)
                .where(
                    db.Fault.tenant == tenant,
                    db.Fault.service == service,
                    db.Fault.active.is_(True),
                    db.Fault.expires > db.now(),
                )
                .with_for_update()
            )
        )
        recovery_scope = recovery_evidence.capture_scope(s, tenant, approval, incident, faults)
        approval.status = "approved"
        approval.decided = db.now()
        for fault in faults:
            fault.active = False
        if any(fault.kind in ("faulty_deployment", "misconfigured_env") for fault in faults):
            s.add(
                db.Deployment(
                    tenant=tenant, service=service, version="demo-stable", event="Approved controlled rollback"
                )
            )
        execution = db.Remediation(
            tenant=tenant,
            approval_id=approval.id,
            status="verifying",
            lease_until=db.now() + 90,
            result={"cleared_faults": len(faults), **({"recovery_scope": recovery_scope} if recovery_scope else {})},
        )
        s.add(execution)
        s.flush()
        eid = execution.id
        incident_id = incident.id
        incident.status = "verifying"
        incident.timeline = list(incident.timeline) + [
            {"stage": "remediation_approved", "at": db.now(), "target": service}
        ]
        db.record_audit(s, tenant, "remediation.approved", incident=incident_id, service=service)
        s.commit()
    return await verify_recovery(tenant, incident_id, eid, claimed=True)


async def verify_recovery(tenant, incident_id, execution_id=None, claimed=False):
    with db.Session() as s:
        incident = s.scalar(
            select(db.Incident).where(db.Incident.id == incident_id, db.Incident.tenant == tenant).with_for_update()
        )
        if incident is None:
            raise HTTPException(404, "Incident not found")
        approval = s.scalar(
            select(db.Approval).where(
                db.Approval.incident_id == incident_id, db.Approval.tenant == tenant, db.Approval.status == "approved"
            )
        )
        if not approval:
            raise HTTPException(409, "No approved remediation")
        execution = s.scalar(
            select(db.Remediation)
            .where(db.Remediation.tenant == tenant, db.Remediation.approval_id == approval.id)
            .with_for_update()
        )
        if not execution or (execution_id and execution.id != execution_id):
            raise HTTPException(404, "Remediation not found")
        if execution.status == "verified":
            return {"status": "approved", "incident_status": "resolved", "recovered": True}
        if not claimed and execution.status == "verifying" and execution.lease_until > db.now():
            raise HTTPException(409, "Verification already running")
        if s.get(db.Workspace, tenant).emergency:
            raise HTTPException(409, "Emergency stop is active")
        execution.status = "verifying"
        # Whole-second deadlines round-trip exactly across PostgreSQL drivers.
        # A new claim waits for expiry, so the deadline remains a fencing value.
        execution.lease_until = float(int(db.now() + 90))
        lease = execution.lease_until
        s.commit()
        eid = execution.id
        proposal = approval.proposal
        service = proposal["target"]
    verification_started = db.now()
    try:
        traffic = await asyncio.wait_for(generate_traffic(tenant, 3), timeout=45)
    except Exception as exc:
        with db.Session() as s:
            incident = s.get(db.Incident, incident_id)
            execution = s.scalar(select(db.Remediation).where(db.Remediation.id == eid).with_for_update())
            if execution.lease_until != lease:
                return {"status": "approved", "incident_status": incident.status, "recovered": False}
            execution.status = "verification_failed"
            execution.lease_until = 0
            incident.status = "verification_failed"
            recovery_evidence.record_outcome(s, tenant, execution, incident, [], verification_started, False)
            db.record_audit(s, tenant, "verification.failed", incident=incident_id, error=type(exc).__name__)
            s.commit()
        return {"status": "approved", "incident_status": "verification_failed", "recovered": False}

    with db.Session() as s:
        recovered, recent = recovery_evidence.verify_probe_spans(s, tenant, service, traffic, verification_started)
    if service == "notifications":
        process_jobs(limit=100, tenant=tenant)
        with db.Session() as s:
            recovered = recovered and not s.scalar(
                select(db.Job.id).where(db.Job.tenant == tenant, db.Job.status == "queued").limit(1)
            )
    with db.Session() as s:
        incident = s.get(db.Incident, incident_id)
        execution = s.scalar(select(db.Remediation).where(db.Remediation.id == eid).with_for_update())
        if execution.lease_until != lease:
            return {
                "status": "approved",
                "incident_status": incident.status,
                "recovered": execution.status == "verified",
            }
        execution.status = "verified" if recovered else "verification_failed"
        execution.lease_until = 0
        execution.result = {
            **execution.result,
            "fresh_requests": traffic,
            "recovered": recovered,
            "checked_span_ids": [r.id for r in recent],
        }
        incident.status = "resolved" if recovered else "verification_failed"
        if recovered:
            incident.recovered = db.now()
        incident.timeline = list(incident.timeline) + [
            {"stage": "recovery_verified" if recovered else "recovery_failed", "at": db.now()}
        ]
        incident.postmortem = {
            "title": incident.title,
            "severity": incident.severity,
            "root_cause": incident.root_cause,
            "evidence_ids": [e["id"] for e in incident.evidence],
            "remediation": proposal,
            "recovery_verified": recovered,
            "fresh_probes": [{"trace_id": r["trace_id"], "ok": r["ok"]} for r in traffic],
            "follow_up": ["Review the cited telemetry and update verified runbooks only after operator review."],
            "detected": incident.detected,
            "investigated": incident.investigated,
            "recovered": incident.recovered,
        }
        post = s.get(db.Postmortem, incident_id)
        if post:
            post.content = incident.postmortem
            post.updated = db.now()
        else:
            s.add(db.Postmortem(incident_id=incident_id, tenant=tenant, content=incident.postmortem))
        if recovered and not s.get(db.IncidentMemory, incident_id):
            content = f"Observed incident {incident.title}; root component {service}; approved restore; verified fresh traffic. Evidence count {len(incident.evidence)}."
            s.add(
                db.IncidentMemory(
                    incident_id=incident_id,
                    tenant=tenant,
                    service=service,
                    content=content,
                    embedding=embed(content),
                    reviewed=False,
                )
            )
        recovery_evidence.record_outcome(s, tenant, execution, incident, traffic, verification_started, recovered)
        db.record_audit(s, tenant, "remediation.verified", incident=incident_id, recovered=recovered)
        s.commit()
    return {"status": "approved", "incident_status": incident.status, "recovered": recovered}


def emergency_stop(tenant):
    with db.Session() as s:
        ws = s.get(db.Workspace, tenant)
        ws.emergency = True
        for f in s.scalars(select(db.Fault).where(db.Fault.tenant == tenant, db.Fault.active.is_(True))):
            f.active = False
        for a in s.scalars(select(db.Approval).where(db.Approval.tenant == tenant, db.Approval.status == "pending")):
            a.status = "cancelled"
        db.record_audit(s, tenant, "emergency.stop")
        s.commit()
