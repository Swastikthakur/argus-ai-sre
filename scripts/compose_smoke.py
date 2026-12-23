"""Run the actual distributed deployment end-to-end via HTTP."""

import json
import time
import urllib.request
import urllib.parse

BASE = "http://127.0.0.1:8000"


def call(path, token=None, body=None, post=False):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(
        BASE + path,
        method="POST" if post or body is not None else "GET",
        headers=headers,
        data=json.dumps(body or {}).encode() if post or body is not None else None,
    )
    with urllib.request.urlopen(req, timeout=90) as res:
        return json.load(res)


def main():
    for _ in range(60):
        try:
            if call("/ready")["status"] == "ready":
                break
        except Exception:
            time.sleep(2)
    else:
        raise RuntimeError("API failed readiness")
    assert call("/v1/config")["mode"] == "distributed"
    token = call("/v1/auth/demo", post=True)["token"]
    healthy = call("/v1/traffic", token, {"count": 2})
    assert all(x["ok"] for x in healthy["requests"]), healthy
    call("/v1/faults", token, {"service": "payments", "kind": "elevated_error_rate", "duration": 120})
    failed = call("/v1/traffic", token, {"count": 2})
    assert not any(x["ok"] for x in failed["requests"]), failed
    iid = failed["incidents"][0]
    incident = call(f"/v1/incidents/{iid}/investigate", token, post=True)
    assert incident["root_cause"] == "payments", incident
    approval = call("/v1/approvals", token)[0]
    result = call("/v1/approvals/" + approval["id"], token, {"action": "approve"})
    assert result["recovered"], result
    assert call(f"/v1/incidents/{iid}", token)["status"] == "resolved"
    traces = call("/v1/traces", token)
    assert any(len(t["spans"]) >= 6 for t in traces)
    assert call("/v1/postmortems", token)[0]["recovery_verified"]
    print(
        json.dumps(
            {
                "distributed": True,
                "root": incident["root_cause"],
                "recovered": result["recovered"],
                "trace_count": len(traces),
                "diagnostics": call("/v1/diagnostics", token),
            },
            indent=2,
        )
    )
    # Verify the independent observability backends received actual data.
    # Jaeger batch-export and Loki indexing need a few seconds.
    trace_id = failed["requests"][0]["trace_id"]
    for _ in range(12):
        try:
            jaeger = json.load(urllib.request.urlopen("http://127.0.0.1:16686/api/traces/" + trace_id, timeout=5))
            loki = json.load(
                urllib.request.urlopen(
                    "http://127.0.0.1:3100/loki/api/v1/query_range?"
                    + urllib.parse.urlencode({"query": '{app="argus-demo",service="payments"}', "limit": 20}),
                    timeout=5,
                )
            )
            if jaeger.get("data") and loki.get("data", {}).get("result"):
                print("Jaeger trace and Loki log query verified")
                break
        except Exception:
            pass
        time.sleep(3)
    else:
        raise RuntimeError("Jaeger/Loki telemetry not verified")
    # Prometheus is a real independent scraper; allow its 5-second interval.
    for _ in range(10):
        d = call("/v1/diagnostics", token)
        if (
            d["postgres" if "postgres" in d else "database"]["available"]
            and d["redis"]["available"]
            and d["prometheus"]["available"]
            and d["prometheus"]["result"]["data"]["result"]
        ):
            return
        time.sleep(3)
    raise RuntimeError("Prometheus/Redis diagnostics not verified")


if __name__ == "__main__":
    main()
