"""Signed-off, tenant-scoped sandbox restoration; never an arbitrary command."""

from __future__ import annotations
from sqlalchemy import select
from fastapi import HTTPException
from argus import db
from argus.demo import generate_traffic
from argus.safety import SERVICES
from packages.telemetry.collect import spans
from packages.telemetry.detection import anomalous_span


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
            tenant=tenant, approval_id=approval.id, status="verifying", result={"cleared_faults": len(faults)}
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
    verification_started = db.now()
    traffic = await generate_traffic(tenant, 3)
    recent = [
        row
        for row in spans(tenant, 100, since=verification_started)
        if row.trace_id in {t["trace_id"] for t in traffic}
    ]
    recovered = all(t["ok"] for t in traffic) and not any(
        r.service == service and (r.origin_error or anomalous_span(r)) for r in recent
    )
    with db.Session() as s:
        incident = s.get(db.Incident, incident_id)
        execution = s.get(db.Remediation, eid)
        execution.status = "verified" if recovered else "verification_failed"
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
