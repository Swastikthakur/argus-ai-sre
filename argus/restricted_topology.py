"""Read-only anonymous resource evidence; numeric observations cannot prove dependencies."""
from sqlalchemy import func, select

from argus import db, restricted_metrics as rm
from argus.production import Signal
from argus.restricted_dependency_manifest import load_manifest

LOOKBACK_SECONDS = 86400


def numeric_snapshot(tenant):
    now = db.now()
    nodes = {}
    edges = []
    manifest_status = "not-configured"
    manifest_valid_until = None
    with db.Session() as session:
        since = max(now - LOOKBACK_SECONDS, rm.cutoff(session, tenant, now))
        if not rm.disconnected(session, tenant):
            # The profile permits these aliases and only these two kinds. Return at
            # most one recent row per alias/kind, even for a high-volume connector.
            aliases = rm.RESOURCE_ALIASES
            signals = db.ExternalSignal
            latest = (
                select(
                    signals.id.label("rid"),
                    func.row_number().over(
                        partition_by=(signals.service, signals.kind),
                        order_by=(signals.observed.desc(), signals.id.desc()),
                    ).label("rn"),
                )
                .where(
                    signals.tenant == tenant,
                    signals.namespace == rm.NAMESPACE,
                    signals.source == "cloudwatch",
                    signals.kind.in_(("inventory", "window")),
                    signals.service.in_(aliases),
                    signals.observed >= since,
                    signals.observed <= now,
                )
                .subquery()
            )
            rows = session.scalars(
                select(signals).join(latest, signals.id == latest.c.rid)
                .where(latest.c.rn == 1, signals.tenant == tenant)
                .order_by(signals.service, signals.kind)
                .limit(len(aliases) * 2)
            )
            for row in rows:
                # Defense in depth: malformed historical rows are never displayed.
                try:
                    Signal.model_validate({
                        "source": row.source, "kind": row.kind, "namespace": row.namespace,
                        "service": row.service, "external_id": row.external_id,
                        "observed": row.observed, "payload": row.payload,
                    })
                except ValueError:
                    continue
                if not rm.RESOURCE.fullmatch(row.service) or not rm.DIGEST.fullmatch(row.external_id):
                    continue
                node = nodes.setdefault(row.service, {
                    "namespace": rm.NAMESPACE, "service": row.service,
                    "last_seen": row.observed, "resource_type": None, "evidence": [],
                })
                node["last_seen"] = max(node["last_seen"], row.observed)
                node["evidence"].append({"source": "cloudwatch", "kind": row.kind, "last_seen": row.observed})
                if row.kind == "inventory":
                    node["resource_type"] = row.payload["resource_type"]
            workspace = session.get(db.Workspace, tenant)
            if workspace is not None and not workspace.emergency:
                manifest, manifest_status = load_manifest(tenant, now, rm.cutoff(session, tenant, now))
                if manifest:
                    permitted = {r.alias: r.resource_type for r in manifest.resources}
                    # An observed alias/type mismatch invalidates the entire architecture manifest.
                    if any(
                        alias not in permitted
                        or (n["resource_type"] is not None and n["resource_type"] != permitted[alias])
                        or (any(e["kind"] == "window" for e in n["evidence"]) and permitted[alias] != "alb")
                        for alias, n in nodes.items()
                    ):
                        manifest_status = "unavailable"
                    else:
                        manifest_valid_until = min(manifest.expires_at, manifest.approved_at + rm.days_for(session, tenant) * 86400)
                        for alias, kind in permitted.items():
                            node = nodes.setdefault(alias, {
                                "namespace": rm.NAMESPACE, "service": alias, "last_seen": None,
                                "resource_type": None, "evidence": [],
                            })
                            node["configured_resource_type"] = kind
                            node["configuration_approved_at"] = manifest.approved_at
                        edges = [{
                            "source": rm.NAMESPACE + "/" + e.source, "target": rm.NAMESPACE + "/" + e.target,
                            "relation": e.relation, "provenance": e.provenance,
                            "approved_at": manifest.approved_at, "expires_at": manifest_valid_until,
                        } for e in manifest.edges]
    return {
        "provenance": "restricted-numeric-observations",
        "as_of": now, "since": since, "nodes": list(nodes.values()),
        "edges": edges, "dependencies": "owner-supplied" if edges else "unknown",
        "manifest_status": manifest_status, "manifest_valid_until": manifest_valid_until,
    }
