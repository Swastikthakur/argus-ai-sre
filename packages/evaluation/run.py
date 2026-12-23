"""Reproducible evaluation: each case executes real isolated ASGI service requests."""

from __future__ import annotations
import argparse
import asyncio
import json
import os
import statistics
import tempfile
import time
from pathlib import Path
from argus import db
from argus.safety import FAULTS, SERVICES, create_workspace, inject
from argus.knowledge import seed
from argus.demo import generate_traffic
from packages.telemetry.collect import spans
from packages.telemetry.detection import detect, anomalous_span
from packages.agents.investigate import investigate
from packages.remediation.actions import decide
from sqlalchemy import select


async def case(kind, variant):
    service = "notifications" if kind == "queue_backlog" else SERVICES[variant % len(SERVICES)]
    tenant, _ = create_workspace()
    seed(tenant)
    healthy = await generate_traffic(tenant, 1)
    false_alert = bool(detect(tenant))
    start = time.perf_counter()
    inject(tenant, service, kind, 300, 1 + variant % 3)
    traffic = await generate_traffic(tenant, 3)
    ids = detect(tenant)
    if not ids:
        return {
            "kind": kind,
            "variant": variant,
            "ground_truth": service,
            "detected": False,
            "false_positive": false_alert,
            "rule_correct": False,
            "single_component_correct": False,
            "top1": False,
            "top3": False,
            "grounded": False,
            "recovered": False,
            "latency_seconds": time.perf_counter() - start,
        }
    detect_time = time.perf_counter() - start
    trace_set = {x["trace_id"] for x in traffic}
    observations = [x for x in spans(tenant, 200) if x.trace_id in trace_set]
    anomalous = [row for row in observations if anomalous_span(row)]
    rule = (
        "gateway" if any(row.service == "gateway" for row in anomalous) else (anomalous[0].service if anomalous else "")
    )
    single = max(anomalous, key=lambda row: row.duration_ms).service if anomalous else ""
    t = time.perf_counter()
    incident = investigate(tenant, ids[0])
    investigation_time = time.perf_counter() - t
    evidence_set = {r["id"] for r in incident.evidence}
    grounded = bool(incident.hypotheses) and all(
        set(h["supporting_evidence"]) <= evidence_set for h in incident.hypotheses
    )
    with db.Session() as s:
        approval = s.scalar(
            select(db.Approval).where(db.Approval.tenant == tenant, db.Approval.incident_id == incident.id)
        )
    recovery = False
    recovery_time = None
    if approval and incident.root_cause == service:
        t = time.perf_counter()
        result = await decide(tenant, approval.id, "approve")
        recovery = result["recovered"]
        recovery_time = time.perf_counter() - t
    return {
        "kind": kind,
        "variant": variant,
        "ground_truth": service,
        "expected_symptoms": "originating error or bounded latency in target; downstream trace where applicable",
        "expected_remediation": "restore_demo_service only with approval",
        "detected": True,
        "healthy_probe": healthy[0]["ok"],
        "false_positive": false_alert,
        "rule_correct": rule == service,
        "single_component_correct": single == service,
        "top1": incident.root_cause == service,
        "top3": service in {h["service"] for h in incident.hypotheses},
        "grounded": grounded,
        "recovered": recovery,
        "detection_seconds": round(detect_time, 4),
        "investigation_seconds": round(investigation_time, 4),
        "recovery_seconds": round(recovery_time, 4) if recovery_time is not None else None,
    }


async def run(variants=7):
    rows = []
    for kind in FAULTS:
        for variant in range(variants):
            rows.append(await case(kind, variant))
    n = len(rows)
    metrics = {
        k: round(sum(bool(r.get(k)) for r in rows) / n, 4)
        for k in (
            "detected",
            "false_positive",
            "rule_correct",
            "single_component_correct",
            "top1",
            "top3",
            "grounded",
            "recovered",
        )
    }
    for key in ("detection_seconds", "investigation_seconds", "recovery_seconds"):
        vals = [r[key] for r in rows if r.get(key) is not None]
        metrics["median_" + key] = round(statistics.median(vals), 4) if vals else None
    return {
        "method": "Actual ASGI service calls, deterministic investigation graph, controlled synthetic faults; seven variations over each failure kind. Rule baseline selects gateway when degraded; single-component baseline selects slowest anomalous span. No live LLM baseline claimed.",
        "case_count": n,
        "metrics": metrics,
        "cases": rows,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--variants", type=int, default=7)
    parser.add_argument("--output", default="docs/evaluation-results.json")
    args = parser.parse_args()
    os.environ["ARGUS_PROVIDER"] = "deterministic"
    os.environ["ARGUS_DEMO_MODE"] = "embedded"
    with tempfile.TemporaryDirectory() as directory:
        db.configure("sqlite:///" + directory + "/evaluation.db")
        db.init_db()
        report = asyncio.run(run(args.variants))
    path = Path(args.output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({k: v for k, v in report.items() if k != "cases"}, indent=2))


if __name__ == "__main__":
    main()
