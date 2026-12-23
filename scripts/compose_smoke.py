"""Run the actual distributed deployment end-to-end via HTTP."""
import json
import time
import urllib.request

BASE="http://127.0.0.1:8000"

def call(path,token=None,body=None,post=False):
    headers={"Content-Type":"application/json"}
    if token:headers["Authorization"]="Bearer "+token
    req=urllib.request.Request(BASE+path,method="POST" if post or body is not None else "GET",headers=headers,data=json.dumps(body or {}).encode() if post or body is not None else None)
    with urllib.request.urlopen(req,timeout=90) as res:return json.load(res)

def main():
    for _ in range(60):
        try:
            if call("/ready")["status"]=="ready":break
        except Exception:time.sleep(2)
    else:raise RuntimeError("API failed readiness")
    assert call("/v1/config")["mode"]=="distributed"
    token=call("/v1/auth/demo",post=True)["token"]
    healthy=call("/v1/traffic",token,{"count":2})
    assert all(x["ok"] for x in healthy["requests"]),healthy
    call("/v1/faults",token,{"service":"payments","kind":"elevated_error_rate","duration":120})
    failed=call("/v1/traffic",token,{"count":2})
    assert not any(x["ok"] for x in failed["requests"]),failed
    iid=failed["incidents"][0]
    incident=call(f"/v1/incidents/{iid}/investigate",token,post=True)
    assert incident["root_cause"]=="payments",incident
    approval=call("/v1/approvals",token)[0]
    result=call("/v1/approvals/"+approval["id"],token,{"action":"approve"})
    assert result["recovered"],result
    assert call(f"/v1/incidents/{iid}",token)["status"]=="resolved"
    traces=call("/v1/traces",token)
    assert any(len(t["spans"])>=6 for t in traces)
    assert call("/v1/postmortems",token)[0]["recovery_verified"]
    print(json.dumps({"distributed":True,"root":incident["root_cause"],"recovered":result["recovered"],"trace_count":len(traces),"diagnostics":call("/v1/diagnostics",token)},indent=2))
    # Prometheus is a real independent scraper; allow its 5-second interval.
    for _ in range(10):
        d=call("/v1/diagnostics",token)
        if d["postgres" if "postgres" in d else "database"]["available"] and d["redis"]["available"] and d["prometheus"]["available"] and d["prometheus"]["result"]["data"]["result"]:return
        time.sleep(3)
    raise RuntimeError("Prometheus/Redis diagnostics not verified")
if __name__=="__main__":main()
