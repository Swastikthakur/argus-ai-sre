"""Operator-declared dependency map, separate from observed runtime evidence."""

import re
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from sqlalchemy import func, select, tuple_
from pydantic import BaseModel, ConfigDict, Field, model_validator
from argus import business_context, db, restricted_metrics
from argus.restricted_topology import numeric_snapshot
from argus.declared_topology_models import DeclaredTopology
from argus.production import NAME, ensure_configured
from argus.safety import actor, operator

router = APIRouter(prefix="/v1/monitor/topology", dependencies=[Depends(ensure_configured)])


class Node(BaseModel):
    model_config = ConfigDict(extra="forbid")
    namespace: str = Field(pattern=NAME.pattern)
    service: str = Field(pattern=NAME.pattern)
    kind: Literal[
        "application", "worker", "database", "queue", "load-balancer", "cache", "storage", "vendor", "other"
    ] = "other"

    def key(self):
        return self.namespace + "/" + self.service


class Edge(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: str = Field(max_length=127)
    target: str = Field(max_length=127)
    relation: Literal["calls", "stores", "routes", "publishes", "consumes", "depends-on"]


class Graph(BaseModel):
    model_config = ConfigDict(extra="forbid")
    nodes: list[Node] = Field(max_length=150)
    edges: list[Edge] = Field(max_length=400)

    @model_validator(mode="after")
    def validate_graph(self):
        keys = {n.key() for n in self.nodes}
        if len(keys) != len(self.nodes):
            raise ValueError("Duplicate node identities")
        found = set()
        for edge in self.edges:
            if edge.source not in keys or edge.target not in keys or edge.source == edge.target:
                raise ValueError("Each edge requires distinct declared endpoints")
            key = (edge.source, edge.target)
            if key in found:
                raise ValueError("Duplicate dependency edge")
            found.add(key)
        return self


@router.get("/declared")
def show(tenant=Depends(actor)):
    if restricted_metrics.enabled():
        raise HTTPException(403, "Declared topology unavailable in restricted metrics mode")
    with db.Session() as session:
        row = session.get(DeclaredTopology, tenant)
        return {
            "provenance": "operator-declared",
            "updated": row.updated if row else None,
            **(row.graph if row else {"nodes": [], "edges": []}),
        }


@router.post("/declared")
def replace_graph(data: Graph, tenant=Depends(operator)):
    if restricted_metrics.enabled():
        raise HTTPException(403, "Declared topology unavailable in restricted metrics mode")
    with db.Session() as session:
        # Lock workspace so simultaneous imports cannot race or cross tenant boundaries.
        session.get(db.Workspace, tenant, with_for_update=True)
        row = session.get(DeclaredTopology, tenant)
        if row is None:
            row = DeclaredTopology(tenant=tenant, graph=data.model_dump(), updated=db.now())
            session.add(row)
        else:
            row.graph = data.model_dump()
            row.updated = db.now()
        db.record_audit(session, tenant, "topology.declared_updated", nodes=len(data.nodes), edges=len(data.edges))
        session.commit()
        return {"provenance": "operator-declared", "updated": row.updated, **row.graph}


# Bound the read independently from the general signal feed: busy metrics must
# not crowd out trace relationships. No discovery calls leave ARGUS.
TRACE_LOOKBACK_SECONDS = 86400
TRACE_LIMIT = 1000
NODE_LIMIT = 500
TRACE_ID = re.compile(r"[0-9a-fA-F]{32}")
SPAN_ID = re.compile(r"[0-9a-fA-F]{16}")


def span_id(value, pattern):
    return value.lower() if isinstance(value, str) and pattern.fullmatch(value) else None


def error_span(row):
    status = row.payload.get("http_status")
    return row.payload.get("status") == "ERROR" or (
        isinstance(status, (int, float)) and not isinstance(status, bool) and status >= 500
    )


@router.get("/observed")
def observed(tenant=Depends(actor)):
    """Return bounded topology evidence without raw signal payloads."""
    if restricted_metrics.enabled():
        return JSONResponse(numeric_snapshot(tenant), headers={"Cache-Control": "no-store"})
    now = db.now()
    since = now - TRACE_LOOKBACK_SECONDS
    with db.Session() as session:
        inventory = list(
            session.scalars(
                select(db.MonitoredService)
                .where(db.MonitoredService.tenant == tenant)
                .order_by(db.MonitoredService.last_seen.desc(), db.MonitoredService.id)
                .limit(NODE_LIMIT + 1)
            )
        )
        nodes = {
            (row.namespace, row.name): {
                "namespace": row.namespace,
                "service": row.name,
                "last_seen": row.last_seen,
                "evidence": [],
                "trace_count": 0,
                "error_count": 0,
            }
            for row in inventory[:NODE_LIMIT]
        }
        signals = db.ExternalSignal
        if nodes:
            evidence = session.execute(
                select(signals.namespace, signals.service, signals.source, signals.kind, func.max(signals.observed))
                .where(
                    signals.tenant == tenant,
                    signals.observed >= since,
                    tuple_(signals.namespace, signals.service).in_(list(nodes)),
                )
                .group_by(signals.namespace, signals.service, signals.source, signals.kind)
                .order_by(signals.namespace, signals.service, signals.source, signals.kind)
            )
            for namespace, service, source, kind, stamp in evidence:
                nodes[(namespace, service)]["evidence"].append({"source": source, "kind": kind, "last_seen": stamp})
        traces = list(
            session.scalars(
                select(signals)
                .where(
                    signals.tenant == tenant,
                    signals.observed >= since,
                    signals.source == "opentelemetry",
                    signals.kind == "trace",
                )
                .order_by(signals.observed.desc(), signals.id)
                .limit(TRACE_LIMIT + 1)
            )
        )
        indexed = {}
        ambiguous = set()
        accepted = []
        invalid = 0
        for row in traces[:TRACE_LIMIT]:
            trace = span_id(row.payload.get("trace_id"), TRACE_ID)
            span = span_id(row.payload.get("span_id"), SPAN_ID)
            if not trace or not span:
                invalid += 1
                continue
            ident = (trace, span)
            if ident in indexed:
                ambiguous.add(ident)
            indexed[ident] = row
            service = (row.namespace, row.service)
            if service in nodes:
                nodes[service]["trace_count"] += 1
                nodes[service]["error_count"] += int(error_span(row))
            accepted.append((row, ident))
        edges = {}
        unmatched = 0
        for row, ident in accepted:
            parent_raw = row.payload.get("parent_span_id")
            if parent_raw in (None, "", "0000000000000000"):
                continue
            parent_id = (ident[0], span_id(parent_raw, SPAN_ID))
            parent = indexed.get(parent_id)
            if not parent or parent_id in ambiguous or ident in ambiguous or parent_id == ident:
                unmatched += 1
                continue
            source = (parent.namespace, parent.service)
            target = (row.namespace, row.service)
            if source == target:
                continue
            if source not in nodes or target not in nodes:
                unmatched += 1
                continue
            key = (source, target)
            edge = edges.setdefault(
                key,
                {
                    "source": "/".join(source),
                    "target": "/".join(target),
                    "last_seen": row.observed,
                    "linked_spans": 0,
                    "error_links": 0,
                },
            )
            edge["last_seen"] = max(edge["last_seen"], row.observed)
            edge["linked_spans"] += 1
            edge["error_links"] += int(error_span(parent) or error_span(row))
        context = business_context.annotate_topology(session, tenant, nodes)
        return {
            "as_of": now,
            "since": since,
            "nodes": list(nodes.values()),
            "business_context": context,
            "edges": list(edges.values()),
            "trace_count": len(traces[:TRACE_LIMIT]),
            "unmatched_parents": unmatched,
            "invalid_spans": invalid,
            "ambiguous_span_ids": len(ambiguous),
            "nodes_truncated": len(inventory) > NODE_LIMIT,
            "traces_truncated": len(traces) > TRACE_LIMIT,
        }
