"""Operator-declared dependency map, separate from observed runtime evidence."""

from typing import Literal
from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field, model_validator
from argus import db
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
    with db.Session() as session:
        row = session.get(DeclaredTopology, tenant)
        return {
            "provenance": "operator-declared",
            "updated": row.updated if row else None,
            **(row.graph if row else {"nodes": [], "edges": []}),
        }


@router.post("/declared")
def replace_graph(data: Graph, tenant=Depends(operator)):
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
