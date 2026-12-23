"""Durable external incident dispatch independent of request/worker lifetime."""

from sqlalchemy import and_, func, or_, select
from argus import db
from argus.external_investigation import investigate_external, REFRESH_SECONDS


def dispatch_external_investigations(limit=5, tenant=None):
    """Dispatch newly detected incidents and reclaim expired checkpoints.

    PostgreSQL lease fencing in the investigator arbitrates competing workers.
    A bounded poll also catches events missed by optional Redis wake-up hints.
    """
    with db.Session() as s:
        running = select(db.Investigation.incident_id).where(
            db.Investigation.ended.is_(None), db.Investigation.lease_until > db.now()
        )
        query = (
            select(db.Incident.tenant, db.Incident.id)
            .join(db.Workspace)
            .where(
                db.Incident.source == "external",
                db.Workspace.emergency.is_(False),
                or_(
                    db.Incident.status.in_(("open", "investigating")),
                    and_(
                        db.Incident.status == "uncertain",
                        db.Incident.investigated < db.now() - REFRESH_SECONDS,
                        select(db.ExternalSignal.id)
                        .where(
                            db.ExternalSignal.tenant == db.Incident.tenant,
                            db.ExternalSignal.namespace == db.Incident.namespace,
                            db.ExternalSignal.service == db.Incident.service,
                            db.ExternalSignal.received
                            > func.coalesce(db.Incident.usage["snapshot_at"].as_float(), db.Incident.investigated),
                            db.ExternalSignal.kind.in_(("trace", "log", "deployment", "alert", "window")),
                        )
                        .exists(),
                    ),
                ),
                db.Incident.id.not_in(running),
            )
        )
        if tenant is not None:
            query = query.where(db.Incident.tenant == tenant)
        jobs = list(s.execute(query.order_by(db.Incident.detected).limit(max(0, min(limit, 20)))))
    processed = 0
    for tenant_id, incident_id in jobs:
        try:
            investigate_external(tenant_id, incident_id, automatic=True)
            processed += 1
        except (KeyError, ValueError):
            # Workspace emergency or incident deletion raced with selection.
            continue
        except Exception as exc:
            # Never expose telemetry/provider content; expired leases will retry.
            print({"external_investigation_error": type(exc).__name__}, flush=True)
    return processed
