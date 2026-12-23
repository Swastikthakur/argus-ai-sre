"""Opt-in outbound staging action controller. Kubernetes API only, no subprocesses."""
from __future__ import annotations

import os
import math
import re
import time
from pathlib import Path
import httpx

LABEL = "argus.io/environment"
MARKER = "argus.io/applied-action"
RESTART = "argus.io/restart-action"
TOKEN_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
CA_PATH = TOKEN_PATH.with_name("ca.crt")
NAME = re.compile(r"^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$")
DIGEST = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,400}@sha256:[0-9a-f]{64}$")


class Rejected(Exception):
    def __init__(self, code):
        self.code = code


def potential_surge(spec):
    strategy = spec.get("strategy", {})
    if strategy.get("type") == "Recreate":
        return 0
    value = strategy.get("rollingUpdate", {}).get("maxSurge", "25%")
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,3}%", value):
        return math.ceil(spec.get("replicas", 1) * int(value[:-1]) / 100)
    if isinstance(value, int) and value >= 0:
        return value
    raise Rejected("policy")


def snapshot(payload, container):
    try:
        meta, spec, status = payload["metadata"], payload["spec"], payload.get("status", {})
        if meta.get("labels", {}).get(LABEL) != "staging":
            raise Rejected("policy")
        if spec.get("paused", False):
            raise Rejected("policy")
        image = next(c["image"] for c in spec["template"]["spec"]["containers"] if c["name"] == container)
        return dict(uid=meta["uid"], resource_version=meta["resourceVersion"], generation=meta["generation"],
                    replicas=spec.get("replicas", 1), surge=potential_surge(spec), image=image, ready=status.get("readyReplicas", 0),
                    available=status.get("availableReplicas", 0), updated=status.get("updatedReplicas", 0),
                    observed_generation=status.get("observedGeneration", 0), unavailable=status.get("unavailableReplicas", 0),
                    total=status.get("replicas", 0), applied_action=meta.get("annotations", {}).get(MARKER, ""),
                    environment="staging")
    except (KeyError, TypeError, StopIteration):
        raise Rejected("invalid_response") from None


def patch_for(job, current):
    req = job["request"]
    patch = {"metadata": {"resourceVersion": current["resource_version"], "annotations": {MARKER: job["id"]}}}
    if req["action"] == "restart":
        patch["spec"] = {"template": {"metadata": {"annotations": {RESTART: job["id"]}}}}
    elif req["action"] == "scale":
        patch["spec"] = {"replicas": req["replicas"]}
    elif req["action"] == "rollback":
        patch["spec"] = {"template": {"spec": {"containers": [
            {"name": job["target"]["container"], "image": req["image"]}]}}}
    else:
        raise Rejected("policy")
    return patch


def validate(job, namespace, deployment, local_images):
    target, req = job["target"], job["request"]
    if (target["namespace"] != namespace or target["deployment"] != deployment or not target["enabled"]
            or not all(NAME.fullmatch(x) for x in (namespace, deployment, target["container"]))
            or req["action"] not in ("restart", "rollback", "scale")
            or not re.fullmatch(r"[0-9a-f-]{36}", job["id"])):
        raise Rejected("policy")
    policy = target["policy"]
    if not 1 <= policy["min_replicas"] <= policy["max_replicas"] <= 5:
        raise Rejected("policy")
    if req["action"] == "scale" and not policy["min_replicas"] <= req["replicas"] <= policy["max_replicas"]:
        raise Rejected("policy")
    if req["action"] == "rollback" and (req["image"] not in policy["allowed_images"]
            or req["image"] not in local_images or not DIGEST.fullmatch(req["image"])):
        raise Rejected("policy")


def ready(snap):
    return (snap["observed_generation"] >= snap["generation"] and snap["ready"] == snap["replicas"]
            and snap["available"] == snap["replicas"] and snap["updated"] == snap["replicas"]
            and snap["total"] == snap["replicas"] and not snap["unavailable"])


def perform(client, job, namespace, deployment, local_images=(), timeout=100, interval=2):
    result = {"stage": job["stage"], "lease_token": job["lease_token"]}
    potentially_mutated = False
    try:
        validate(job, namespace, deployment, local_images)
        url = f"/apis/apps/v1/namespaces/{namespace}/deployments/{deployment}"
        target = job["target"]
        def read():
            response = client.get(url)
            response.raise_for_status()
            return snapshot(response.json(), target["container"])

        def apply(current, dry_run):
            response = client.patch(url, params={"dryRun": "All"} if dry_run else {},
                                    json=patch_for(job, current),
                                    headers={"Content-Type": "application/strategic-merge-patch+json"})
            response.raise_for_status()
            return snapshot(response.json(), target["container"])

        before = read()
        policy = target["policy"]
        if (not policy["min_replicas"] <= before["replicas"] <= policy["max_replicas"]
                or before["replicas"]+before["surge"] > 7):
            raise Rejected("policy")
        if job["stage"] == "dry_run":
            after = apply(before, True)
            if after["replicas"]+after["surge"] > 7:
                raise Rejected("policy")
            return {**result, "outcome": "success", "plan": {"before": before, "proposed": after}}
        if job["stage"] != "execute":
            raise Rejected("policy")
        expected = job["plan"]["before"]
        desired = job["plan"]["proposed"]
        if before["uid"] != expected["uid"]:
            raise Rejected("precondition")
        if before["applied_action"] != job["id"]:
            if any(before[k] != expected[k] for k in ("generation", "resource_version", "replicas", "image")):
                raise Rejected("precondition")
            # Revalidate admission immediately before committing; the second PATCH is CAS-protected.
            preview = apply(before, True)
            if any(preview[k] != desired[k] for k in ("uid", "replicas", "image", "applied_action", "surge")):
                raise Rejected("precondition")
            potentially_mutated = True
            after = apply(before, False)
        else:
            potentially_mutated = True
            after = before
        end = time.monotonic() + timeout
        while True:
            if (after["uid"] != expected["uid"] or after["applied_action"] != job["id"]
                    or after["replicas"] != desired["replicas"] or after["image"] != desired["image"]):
                raise Rejected("precondition")
            if ready(after) and (job["request"]["action"] != "restart" or after["generation"] > expected["generation"]):
                return {**result, "outcome": "success", "snapshot": after}
            if time.monotonic() >= end:
                raise Rejected("recovery_timeout")
            time.sleep(interval)
            after = read()
    except Rejected as exc:
        return {**result, "outcome": "uncertain" if potentially_mutated else "failed", "error": exc.code}
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code in (400, 401, 403, 404, 409, 422) and (not potentially_mutated or exc.request.method == "PATCH"):
            return {**result, "outcome": "failed", "error": "precondition" if exc.response.status_code == 409 else "api_rejected"}
        return {**result, "outcome": "uncertain" if potentially_mutated else "failed", "error": "api_unavailable"}
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        return {**result, "outcome": "uncertain" if potentially_mutated else "failed", "error": "invalid_response"}


def run_once(control, kubernetes, namespace, deployment, local_images=()):
    response = control.post("/v1/staging/connector/claim")
    response.raise_for_status()
    job = response.json()["job"]
    if not job:
        return None
    result = perform(kubernetes, job, namespace, deployment, local_images)
    response = control.post(f"/v1/staging/connector/{job['id']}/report", json=result)
    response.raise_for_status()
    return response.json()


def main():
    if os.getenv("ARGUS_STAGING_REMEDIATION") != "1" or os.getenv("ARGUS_PUBLIC_DEMO") == "1":
        raise SystemExit("Staging actions disabled")
    namespace, deployment = os.environ["ARGUS_STAGING_NAMESPACE"], os.environ["ARGUS_STAGING_DEPLOYMENT"]
    if not NAME.fullmatch(namespace) or not NAME.fullmatch(deployment):
        raise SystemExit("Invalid staging deployment")
    local_images = [v.strip() for v in os.getenv("ARGUS_STAGING_ALLOWED_IMAGES", "").split(",") if v.strip()]
    api = os.environ["ARGUS_API_URL"]
    if not api.startswith("https://") and os.getenv("ARGUS_DISPOSABLE_KIND_HTTP") != "1":
        raise SystemExit("Control API must use HTTPS")
    headers = {"Authorization": "Bearer " + os.environ["ARGUS_CONNECTOR_TOKEN"],
               "X-Argus-Workspace": os.environ["ARGUS_WORKSPACE_ID"]}
    with httpx.Client(base_url=api, headers=headers, timeout=10, follow_redirects=False, trust_env=False) as control:
        while True:
            try:
                # Re-read projected service account credentials, which rotate automatically.
                with httpx.Client(base_url="https://kubernetes.default.svc",
                        headers={"Authorization": "Bearer " + TOKEN_PATH.read_text().strip()},
                        verify=str(CA_PATH), timeout=10, follow_redirects=False, trust_env=False) as kubernetes:
                    run_once(control, kubernetes, namespace, deployment, local_images)
            except (httpx.HTTPError, OSError, ValueError, KeyError):
                # Never log request headers, body or raw credentials.
                print("Staging connector temporarily unavailable", flush=True)
            time.sleep(3)


if __name__ == "__main__":
    main()
