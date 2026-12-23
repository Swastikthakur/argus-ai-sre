#!/usr/bin/env python3
"""Replay realistic unlabeled-in-prompt telemetry and report actual provider grounding.

Run deterministic baseline normally; use --live to require enabled provider and
credentials. The live run reports fallback separately and never substitutes it
for AI results. Telemetry is fabricated, not customer data; expectations exist
only in the scorer, not supplied to the model.
"""

from __future__ import annotations

import argparse
import json
import os
from argus.external_investigation import correlate, rank


def cases():
    def row(i, service, kind, at, **payload):
        return {
            "id": i,
            "namespace": "sandbox",
            "service": service,
            "source": {
                "trace": "opentelemetry",
                "log": "loki",
                "window": "prometheus",
                "deployment": "github",
                "alert": "alertmanager",
            }[kind],
            "kind": kind,
            "observed": at,
            "payload": payload,
        }

    def trace(i, service, at, tid, sid, parent, status, duration):
        return row(
            i,
            service,
            "trace",
            at,
            trace_id=tid,
            span_id=sid,
            parent_span_id=parent,
            http_status=status,
            duration_ms=duration,
            status="ERROR" if status >= 500 else "OK",
        )

    # Different topologies and evidence types; no synthetic origin-error or root labels.
    return [
        (
            "dependency_timeout",
            "checkout",
            "inventory",
            [
                trace("t1", "checkout", 1001, "a", "a1", None, 503, 2300),
                trace("t2", "inventory", 1002, "a", "a2", "a1", 504, 2200),
                trace("t3", "checkout", 1005, "b", "b1", None, 503, 2400),
                trace("t4", "inventory", 1006, "b", "b2", "b1", 504, 2300),
                row("l1", "inventory", "log", 1003, severity="error", message="connection pool acquisition timed out"),
                row("w1", "checkout", "window", 1000, window="5m", total=1300, errors=125),
                row("w2", "inventory", "window", 950, window="5m", total=1200, errors=0),
            ],
        ),
        (
            "deployment_precedes_regression",
            "gateway",
            "identity",
            [
                row("d1", "identity", "deployment", 900, revision="c31f1a", event="successful deployment"),
                trace("t1", "gateway", 1001, "c", "c1", None, 503, 40),
                trace("t2", "identity", 1002, "c", "c2", "c1", 500, 12),
                row(
                    "l1",
                    "identity",
                    "log",
                    1002,
                    severity="error",
                    message="failed to load signing key from configured path",
                ),
                row("w1", "identity", "window", 850, window="5m", total=400, errors=0),
                row("w2", "identity", "window", 1010, window="5m", total=390, errors=180),
                row("d2", "gateway", "deployment", 1020, revision="9fa2e7", event="successful deployment"),
            ],
        ),
        (
            "competing_saturation",
            "orders",
            "database",
            [
                trace("t1", "orders", 1000, "d", "d1", None, 503, 3100),
                trace("t2", "database", 1001, "d", "d2", "d1", 504, 3000),
                trace("t3", "orders", 1003, "e", "e1", None, 503, 2900),
                trace("t4", "database", 1004, "e", "e2", "e1", 504, 2800),
                row("l1", "database", "log", 1000, severity="error", message="too many concurrent sessions"),
                row("l2", "cache", "log", 990, severity="error", message="evictions elevated"),
                trace("t5", "cache", 1004, "f", "f1", None, 200, 5),
                row("w1", "database", "window", 1005, window="5m", total=510, errors=210),
            ],
        ),
        (
            "single_alert_ambiguous",
            "edge",
            None,
            [
                row(
                    "a1",
                    "edge",
                    "alert",
                    1000,
                    status="firing",
                    alertname="IncreasedLatency",
                    summary="p95 over budget",
                ),
                row("w1", "edge", "window", 1002, window="5m", total=2000, errors=0),
            ],
        ),
        (
            "post_failure_release",
            "payments",
            "payments",
            [
                row("l1", "payments", "log", 980, severity="error", message="upstream TLS handshake expired"),
                row("d1", "payments", "deployment", 1020, revision="ee2a94", event="successful deployment"),
                row("w1", "payments", "window", 1000, window="5m", total=830, errors=140),
                row("w2", "payments", "window", 940, window="5m", total=850, errors=0),
                trace("t1", "payments", 985, "g", "g1", None, 502, 1100),
            ],
        ),
    ]


def evaluate():
    results = []
    for name, target, expected, evidence in cases():
        state = rank(correlate({"service": target, "detected": 1000, "evidence": evidence}))
        hypotheses = state["hypotheses"]
        ids = {row["id"] for row in evidence}
        results.append(
            {
                "case": name,
                "provider": state["usage"]["provider"],
                "live_hypotheses": state["usage"]["live_hypotheses"],
                "tokens": state["usage"]["tokens"],
                "error": state["usage"].get("error"),
                "rejections": state["usage"].get("rejections", {}),
                "raw_model_first_service": state["usage"].get("raw_model_first_service"),
                "raw_model_first_matches": state["usage"].get("raw_model_first_service") == expected if expected and state["usage"].get("raw_model_first_service") else None,
                "rank_strategy": state["usage"].get("rank_strategy"),
                "top_service": hypotheses[0]["service"] if hypotheses else None,
                "expected_service": expected,
                "causal_assessment": state["causal_assessment"],
                "leading_candidate_matches": state["causal_assessment"]["service"] == expected if expected else None,
                "ambiguous_case_abstained": (
                    state["causal_assessment"]["status"] == "insufficient_evidence"
                    and state["causal_assessment"]["service"] is None
                    and all(h["confidence"] == "insufficient evidence" for h in hypotheses)
                    if expected is None else None
                ),
                "top_service_matches": (hypotheses[0]["service"] == expected) if expected and hypotheses else None,
                "all_citations_resolve": all(
                    set(h["supporting_evidence"] + h["contradictory_evidence"]) <= ids for h in hypotheses
                ),
                "uncertainty_preserved": all(
                    h["confidence"] in ("tentative", "insufficient evidence") for h in hypotheses
                ),
                "late_deployment_excluded": all(
                    d["id"] not in h["supporting_evidence"]
                    for h in hypotheses
                    for d in state["deployments"]
                    if not d["plausible_precedent"]
                ),
                "hypotheses": hypotheses,
            }
        )
    return results


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--live", action="store_true", help="Use the configured actual provider and credentials")
    args = p.parse_args()
    if args.live:
        if os.getenv("ARGUS_PROVIDER", "deterministic") == "deterministic" or not os.getenv("ARGUS_LLM_API_KEY"):
            p.error("--live requires ARGUS_PROVIDER and ARGUS_LLM_API_KEY")
    else:
        os.environ["ARGUS_PROVIDER"] = "deterministic"
    results = evaluate()
    print(json.dumps({"cases": results, "actual_live_cases": sum(r["live_hypotheses"] > 0 for r in results)}, indent=2))
    if not all(
        r["all_citations_resolve"] and r["uncertainty_preserved"] and r["late_deployment_excluded"]
        and (r["leading_candidate_matches"] if r["expected_service"] else r["ambiguous_case_abstained"])
        for r in results
    ):
        raise SystemExit(1)
    if args.live and not all(r["live_hypotheses"] > 0 for r in results):
        raise SystemExit(2)
