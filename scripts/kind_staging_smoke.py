"""Actual disposable Kind staging lifecycle. Never install into an existing cluster."""
import json
import os
import pathlib
import secrets
import subprocess
import time
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

API = "http://127.0.0.1:8000"
WORK = "http://127.0.0.1:8085"
CONTROL = "http://argus-api.argus.svc.cluster.local:8000"


def run(*args, capture=False):
    return subprocess.run(args, check=True, text=True, capture_output=capture).stdout


def mask(value):
    if os.getenv("GITHUB_ACTIONS") == "true":
        print("::add-mask::" + value, flush=True)
    return value


def secret(name, values):
    run("kubectl", "-n", "argus", "create", "secret", "generic", name,
        *[f"--from-literal={key}={value}" for key, value in values.items()])


def request(url, method="GET", body=None, token=None, expected=200):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = Request(url, data=json.dumps(body).encode() if body is not None else None,
                  headers=headers, method=method)
    try:
        response = urlopen(req, timeout=20)
    except HTTPError as err:
        response = err
    with response:
        raw = response.read()
        if response.status != expected:
            raise AssertionError(f"{method} {url}: expected {expected}, got {response.status}")
        return (json.loads(raw) if raw and response.headers.get("Content-Type", "").startswith("application/json") else raw,
                response.headers)


def api(path, method="GET", body=None, token=None, expected=200):
    return request(API + path, method, body, token, expected)[0]


def wait(label, check, timeout=240):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        try:
            value = check()
            if value:
                print(label, flush=True)
                return value
        except (URLError, TimeoutError, ConnectionError, AssertionError):
            pass
        time.sleep(3)
    raise AssertionError("Timed out: " + label)


def forward(namespace, service, ports):
    return subprocess.Popen(["kubectl", "-n", namespace, "port-forward", "svc/" + service, ports],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def traffic(count, status):
    spans = []
    for _ in range(count):
        _, headers = request(WORK + "/work", expected=status)
        spans.append({"traceId": headers["X-Trace-ID"], "spanId": headers["X-Span-ID"],
                      "name": "GET /work", "startTimeUnixNano": headers["X-Started-Ns"],
                      "endTimeUnixNano": headers["X-Ended-Ns"], "status": {"code": 2 if status >= 500 else 1},
                      "attributes": [{"key": "http.response.status_code", "value": {"intValue": status}}]})
    return {"resourceSpans": [{"resource": {"attributes": [
        {"key": "service.name", "value": {"stringValue": "checkout"}}]},
        "scopeSpans": [{"spans": spans}]}]}


def main():
    assert run("kubectl", "config", "current-context", capture=True).strip() == "kind-argus-staging"
    password = mask(secrets.token_urlsafe(24))
    run("kubectl", "create", "namespace", "argus")
    secret("argus-db", {"password": password})
    runtime = {
        "ARGUS_DATABASE_URL": mask(f"postgresql+psycopg://argus:{password}@postgres:5432/argus"),
        "ARGUS_REDIS_URL": "redis://redis:6379/0",
        "ARGUS_INTERNAL_KEY": mask(secrets.token_urlsafe(36)), "ARGUS_AUDIT_KEY": mask(secrets.token_urlsafe(36)),
        "ARGUS_PROVIDER": "deterministic",
    }
    # Live model is optional and must be explicitly configured as an encrypted CI secret.
    if os.getenv("ARGUS_STAGING_LLM_KEY"):
        runtime.update(ARGUS_PROVIDER="groq", ARGUS_LLM_API_KEY=mask(os.environ["ARGUS_STAGING_LLM_KEY"]),
                       ARGUS_LLM_MODEL="openai/gpt-oss-120b", ARGUS_DAILY_AI_CALLS="2")
    secret("argus-runtime", runtime)
    run("kubectl", "apply", "-f", "infrastructure/staging/datastores.yaml")
    run("kubectl", "apply", "-f", "infrastructure/staging/workload.yaml")
    for ns, deployment in [("argus", "postgres"), ("argus", "redis"), ("staging", "checkout"), ("staging", "prometheus")]:
        run("kubectl", "-n", ns, "rollout", "status", "deployment/" + deployment, "--timeout=300s")
    run("helm", "upgrade", "--install", "argus", "infrastructure/helm/argus", "-n", "argus",
        "--set", "production=false", "--set", "dashboard.enabled=false", "--set", "stagingRemediation=true",
        "--wait", "--timeout", "5m")
    p_api = forward("argus", "argus-api", "8000:8000")
    p_work = forward("staging", "checkout", "8085:8080")
    try:
        wait("Control plane and checkout ready", lambda: api("/ready") and request(WORK + "/health"))
        ws = api("/v1/auth/demo", "POST", {}, expected=201)
        operator = mask(ws["token"])
        approver = mask(run("kubectl", "-n", "argus", "exec", "deploy/argus-api", "--", "python", "-c",
                           "import sys; from argus.safety import scoped_token; print(scoped_token(sys.argv[1],'approver'))",
                           ws["workspace_id"], capture=True).strip())
        obs = api("/v1/infrastructure/connectors", "POST", {"name": "staging", "environment": "staging"},
                  operator, 201)
        target = api("/v1/staging/targets", "POST", {"namespace": "staging", "deployment": "checkout",
                     "container": "checkout", "min_replicas": 1, "max_replicas": 3}, operator, 201)
        observer = mask(obs["token"])
        secret("argus-connector", {"token": observer, "control-url": CONTROL})
        secret("argus-actions", {"token": mask(target["connector_token"]), "control-url": CONTROL})
        run("helm", "upgrade", "--install", "observer", "infrastructure/helm/argus-connector", "-n", "argus",
            "--set", "monitorNamespace=staging", "--set", "allowLocalHttp=true",
            "--set", "prometheusURL=http://prometheus.staging.svc.cluster.local:9090",
            "--set", "actions.enabled=true", "--set", "actions.existingSecret=argus-actions",
            "--set", "actions.workspaceID=" + ws["workspace_id"], "--set", "actions.deployment=checkout",
            "--wait", "--timeout", "5m")
        api("/v1/monitor/policy", "POST", {"namespace": "staging", "service": "checkout", "objective": .99,
            "minimum_requests": 4, "missing_after": 180}, operator, 201)

        def discovered():
            status = api(f"/v1/infrastructure/connectors/{obs['id']}/test", token=operator)
            return status if status["discovered_services"] >= 1 and status["integrations"].get("prometheus") == "healthy" else None

        connection = wait("Authentic Kubernetes and Prometheus discovery", discovered)
        time.sleep(6)
        traffic(35, 200)
        time.sleep(8)
        request(WORK + "/__lab/controlled-failure", "POST", {}, expected=204)
        failures = traffic(70, 503)
        assert api("/v1/otlp/traces?namespace=staging", "POST", failures, observer)["accepted"] == 70
        time.sleep(6)

        def investigate():
            for incident in api("/v1/incidents", token=operator):
                if incident["source"] == "external" and incident["service"] == "checkout" and incident["hypotheses"]:
                    return incident
            return None

        incident = wait("Automatic external incident investigation", investigate)
        assert incident["hypotheses"][0]["supporting_evidence"]
        assert incident["usage"].get("provider")
        if runtime["ARGUS_PROVIDER"] == "groq":
            assert incident["usage"]["provider"] == "groq" and incident["usage"]["live_hypotheses"] >= 1
        action = api("/v1/staging/actions", "POST", {"target_id": target["id"], "incident_id": incident["id"],
                     "idempotency_key": "staging-restart-" + secrets.token_hex(8), "action": "restart"}, operator, 201)

        def action_state(status):
            for row in api("/v1/staging/actions", token=operator):
                if row["id"] == action["id"]:
                    if row["status"] in ("failed", "uncertain", "rejected"):
                        raise RuntimeError(f"Staging action failed: {row['status']}")
                    if row["status"] == status:
                        return row
            return None

        plan = wait("Real Kubernetes dry-run and approval gate", lambda: action_state("awaiting_approval"))
        approval = {"plan_hash": plan["plan_hash"], "approve": True}
        api(f"/v1/staging/actions/{action['id']}/approve", "POST", approval, operator, 403)
        api(f"/v1/staging/actions/{action['id']}/approve", "POST", approval, approver)
        recovered = wait("Actual deployment rollout converged", lambda: action_state("recovered"))
        p_work.terminate()
        p_work.wait(timeout=10)
        p_work = forward("staging", "checkout", "8085:8080")
        wait("Fresh checkout HTTP 200 after rollout", lambda: request(WORK + "/work"))
        fresh = traffic(12, 200)
        assert api("/v1/otlp/traces?namespace=staging", "POST", fresh, observer)["accepted"] == 12
        verified = api(f"/v1/staging/actions/{action['id']}/verify", "POST", token=operator)
        assert verified["result"]["application_verification"]["status"] == "verified"
        after = api(f"/v1/incidents/{incident['id']}", token=operator)
        audit = api("/v1/audit/verify", token=operator)
        assert audit["valid"]
        evidence = {"environment": "disposable Kind cluster", "connection": connection,
                    "failed_http_requests": 70, "fresh_recovered_http_requests": 12,
                    "incident": after, "rollout": recovered, "application_verification": verified, "audit": audit}
        pathlib.Path("staging-actual-results.json").write_text(json.dumps(evidence, indent=2))
        print("Staging lifecycle complete; evidence saved", flush=True)
    finally:
        for p in (p_work, p_api):
            p.terminate()
            p.wait(timeout=10)


if __name__ == "__main__":
    main()
