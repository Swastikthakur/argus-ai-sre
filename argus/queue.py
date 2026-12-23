"""The durable queue is authoritative; Redis provides optional wake-up hints."""

import os
import asyncio
from pathlib import Path
import time
from sqlalchemy import select
from argus import db
from argus.safety import active_fault


def notify():
    url = os.getenv("ARGUS_REDIS_URL")
    if url:
        try:
            from redis import Redis

            with Redis.from_url(url, socket_timeout=0.5, socket_connect_timeout=0.5) as client:
                client.publish("argus:notifications", "ready")
        except Exception:
            pass


def process_jobs(limit=20, tenant=None):
    processed = 0
    with db.Session() as s:
        q = select(db.Job).where(db.Job.status == "queued")
        if tenant is not None:
            q = q.where(db.Job.tenant == tenant)
        q = q.order_by(db.Job.created).limit(limit)
        if db.engine.dialect.name == "postgresql":
            q = q.with_for_update(skip_locked=True)
        for item in s.scalars(q):
            fault = active_fault(item.tenant, "notifications")
            if fault and fault.kind == "queue_backlog":
                continue
            item.status = "completed"
            processed += 1
        s.commit()
    return processed


def recover_stale(limit=5):
    """Recover abandoned demo investigations and reverify authorized actions only."""
    from packages.agents.investigate import investigate
    from packages.remediation.actions import verify_recovery
    from fastapi import HTTPException

    with db.Session() as s:
        investigations = list(
            s.execute(
                select(db.Investigation.tenant, db.Investigation.incident_id)
                .join(db.Incident, db.Incident.id == db.Investigation.incident_id)
                .join(db.Workspace, db.Workspace.id == db.Investigation.tenant)
                .where(
                    db.Investigation.ended.is_(None),
                    db.Investigation.lease_until < db.now(),
                    db.Incident.status == "investigating",
                    db.Incident.source == "demo",
                    db.Workspace.emergency.is_(False),
                )
                .limit(limit)
            )
        )
        remediations = list(
            s.execute(
                select(db.Remediation.tenant, db.Approval.incident_id)
                .join(db.Approval, db.Approval.id == db.Remediation.approval_id)
                .join(db.Workspace, db.Workspace.id == db.Remediation.tenant)
                .where(
                    db.Remediation.status == "verifying",
                    db.Remediation.lease_until < db.now(),
                    db.Approval.status == "approved",
                    db.Workspace.emergency.is_(False),
                )
                .limit(limit)
            )
        )
    for tenant, incident_id in investigations:
        investigate(tenant, incident_id)
    for tenant, incident_id in remediations:
        try:
            asyncio.run(verify_recovery(tenant, incident_id))
        except HTTPException as exc:
            if exc.status_code != 409:
                raise
    return len(investigations) + len(remediations)


def worker():
    db.init_db()
    from argus.restricted_metrics import assert_clean

    assert_clean()
    delay = 3
    last_housekeeping = 0.0
    while True:
        try:
            process_jobs()
            recover_stale()
            if not os.getenv("ARGUS_PUBLIC_DEMO") == "1":
                from argus.production import sweep

                sweep()
                from argus.investigation_worker import dispatch_external_investigations

                dispatch_external_investigations()
            if time.monotonic() - last_housekeeping > 60:
                from argus.security_controls import enforce_retention, reap_rate_buckets
                from argus.audit_anchor import publish_audit_heads

                reap_rate_buckets()
                enforce_retention()
                publish_audit_heads()
                last_housekeeping = time.monotonic()
            Path("/tmp/argus-worker-heartbeat").touch()
            delay = 3
        except Exception as exc:
            # Avoid silent worker death on transient dependency issues; no secret values in logs.
            print({"worker_error": type(exc).__name__, "retry_seconds": delay}, flush=True)
            delay = min(60, delay * 2)
        time.sleep(delay)
