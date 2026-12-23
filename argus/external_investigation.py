"""Read-only investigation of externally collected signals.

An external incident cannot trigger demo restoration or a production write.
"""

from __future__ import annotations
from typing import TypedDict
from sqlalchemy import select
from langgraph.graph import StateGraph, START, END
from langgraph.checkpoint.memory import InMemorySaver
from argus import db
from argus.production import signal_list


class State(TypedDict, total=False):
    tenant: str
    incident_id: str
    namespace: str
    service: str
    evidence: list[dict]
    hypotheses: list[dict]


def observe(state):
    # Start with the affected service, then expand to other namespace services
    # to distinguish downstream symptom clusters from the triggering alert.
    target = signal_list(state["tenant"], state["namespace"], state["service"])
    broader = signal_list(state["tenant"], state["namespace"])
    unique = {r["id"]: r for r in target + broader}
    evidence = list(unique.values())[:150]
    return {**state, "evidence": evidence}


def correlate(state):
    stats = {}
    for row in state["evidence"]:
        service = row["service"]
        entry = stats.setdefault(service, {"signals": [], "supporting": [], "contradictory": [], "deployment": []})
        entry["signals"].append(row)
        p = row["payload"]
        if row["kind"] == "window":
            if p.get("errors", 0) > 0 and p.get("total", 0) > 0:
                entry["supporting"].append(row["id"])
            elif p.get("total", 0) > 0:
                entry["contradictory"].append(row["id"])
        elif row["kind"] == "trace" and (
            p.get("status") == "ERROR" or isinstance(p.get("http_status"), int) and p["http_status"] >= 500
        ):
            entry["supporting"].append(row["id"])
        elif row["kind"] == "alert" and p.get("status") == "firing":
            entry["supporting"].append(row["id"])
        elif row["kind"] == "deployment":
            entry["deployment"].append(row["id"])
        elif row["kind"] == "log" and p.get("severity") in ("error", "fatal"):
            entry["supporting"].append(row["id"])
    candidates = []
    for service, entry in stats.items():
        if not entry["supporting"]:
            continue
        score = len(entry["supporting"]) * 2 + (1 if entry["deployment"] else 0)
        candidates.append(
            (
                score,
                {
                    "service": service,
                    "cause": "observed degradation; causal mechanism unproven",
                    "confidence": "tentative",
                    "supporting_evidence": entry["supporting"][:12] + entry["deployment"][:3],
                    "contradictory_evidence": entry["contradictory"][:12],
                    "next_action": "Operator should inspect correlated trace origins, deployment diffs and dependency ownership before remediation.",
                },
            )
        )
    return {**state, "hypotheses": [c[1] for c in sorted(candidates, key=lambda c: c[0], reverse=True)[:3]]}


def investigate_external(tenant, incident_id):
    with db.Session() as s:
        incident = s.scalar(
            select(db.Incident)
            .where(db.Incident.tenant == tenant, db.Incident.id == incident_id, db.Incident.source == "external")
            .with_for_update()
        )
        if incident is None:
            raise KeyError(incident_id)
        if s.get(db.Workspace, tenant).emergency:
            raise ValueError("Emergency stop is active")
        namespace = incident.namespace
        service = incident.service
        incident.status = "investigating"
        s.commit()
    flow = StateGraph(State)
    flow.add_node("collect", observe)
    flow.add_node("correlate", correlate)
    flow.add_edge(START, "collect")
    flow.add_edge("collect", "correlate")
    flow.add_edge("correlate", END)
    graph = flow.compile(checkpointer=InMemorySaver())
    state = graph.invoke(
        {"tenant": tenant, "incident_id": incident_id, "namespace": namespace, "service": service},
        config={"configurable": {"thread_id": incident_id}, "recursion_limit": 6},
    )
    with db.Session() as s:
        incident = s.get(db.Incident, incident_id)
        incident.evidence = state["evidence"]
        incident.hypotheses = state["hypotheses"]
        incident.root_cause = None
        incident.status = "uncertain"
        incident.investigated = db.now()
        incident.usage = {"provider": "deterministic_read_only", "tokens": 0}
        incident.timeline = list(incident.timeline) + [
            {"stage": "external_evidence_collected", "at": db.now()},
            {
                "stage": "operator_escalation",
                "at": db.now(),
                "detail": "No causal claim or production remediation without verified evidence and explicit connector authorization.",
            },
        ]
        db.record_audit(
            s, tenant, "external.investigation_finished", incident=incident_id, evidence_count=len(state["evidence"])
        )
        s.commit()
        return incident
