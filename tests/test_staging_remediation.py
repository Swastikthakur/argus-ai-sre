from copy import deepcopy
import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from argus import db, safety
from argus.staging_remediation import router
from connectors.kubernetes_actions import perform, MARKER, RESTART


@pytest.fixture
def setup(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_DATABASE_URL", f"sqlite:///{tmp_path / 'staging.db'}")
    monkeypatch.setenv("ARGUS_STAGING_REMEDIATION", "1")
    monkeypatch.delenv("ARGUS_PUBLIC_DEMO", raising=False)
    monkeypatch.delenv("ARGUS_PRODUCTION", raising=False)
    db.configure(f"sqlite:///{tmp_path / 'staging.db'}")
    db.init_db()
    tenant, raw = safety.create_workspace()
    other_tenant, other_raw = safety.create_workspace()
    approver = safety.scoped_token(tenant, "approver")
    api = FastAPI()
    api.include_router(router)
    return TestClient(api), raw, approver, other_raw, other_tenant


def auth(raw):
    return {"Authorization": "Bearer " + raw}


OLD = "example.test/demo@sha256:" + "1"*64
NEW = "example.test/demo@sha256:" + "2"*64


def enrolled(client, op):
    r = client.post("/v1/staging/targets", headers=auth(op), json=dict(namespace="staging", deployment="checkout",
                    container="app", allowed_images=[OLD, NEW], min_replicas=1, max_replicas=3))
    assert r.status_code == 201, r.text
    return r.json()


class FakeKube:
    def __init__(self):
        self.obj = dict(metadata=dict(uid="stable-uid", resourceVersion="10", generation=1,
                        labels={"argus.io/environment": "staging"}),
                        spec=dict(replicas=1, template=dict(metadata={}, spec=dict(containers=[
                            dict(name="app", image=OLD), dict(name="sidecar", image="sidecar:v1")]))),
                        status=dict(readyReplicas=1, availableReplicas=1, updatedReplicas=1, observedGeneration=1,
                                    unavailableReplicas=0, replicas=1))
        self.patches = []
        self.fail_readiness = False

    def handle(self, request):
        import json
        assert request.url.path == "/apis/apps/v1/namespaces/staging/deployments/checkout"
        if request.method == "GET":
            return httpx.Response(200, json=self.obj)
        patch = json.loads(request.content)
        assert request.method == "PATCH"
        if patch["metadata"]["resourceVersion"] != self.obj["metadata"]["resourceVersion"]:
            return httpx.Response(409)
        new = deepcopy(self.obj)
        new["metadata"].setdefault("annotations", {}).update(patch["metadata"]["annotations"])
        if "replicas" in patch["spec"]:
            new["spec"]["replicas"] = patch["spec"]["replicas"]
        elif "metadata" in patch["spec"]["template"]:
            new["spec"]["template"].setdefault("metadata", {}).update(patch["spec"]["template"]["metadata"])
        else:
            new["spec"]["template"]["spec"]["containers"][0]["image"] = patch["spec"]["template"]["spec"]["containers"][0]["image"]
        new["metadata"]["generation"] += 1
        if request.url.params.get("dryRun") != "All":
            new["metadata"]["resourceVersion"] = str(int(new["metadata"]["resourceVersion"])+1)
            if not self.fail_readiness:
                count = new["spec"]["replicas"]
                new["status"].update(readyReplicas=count, availableReplicas=count, updatedReplicas=count,
                                     replicas=count, observedGeneration=new["metadata"]["generation"])
            self.obj = new
            self.patches.append(patch)
        return httpx.Response(200, json=new)


def get_job(client, target):
    r = client.post("/v1/staging/connector/claim", headers=auth(target["connector_token"]))
    assert r.status_code == 200, r.text
    return r.json()["job"]


def report(client, target, job, kube):
    with httpx.Client(base_url="https://kubernetes.default.svc", transport=httpx.MockTransport(kube.handle)) as kc:
        result = perform(kc, job, "staging", "checkout", [OLD, NEW], timeout=0)
    r = client.post("/v1/staging/connector/"+job["id"]+"/report", headers=auth(target["connector_token"]), json=result)
    assert r.status_code == 200, r.text
    return r.json()


def create_action(client, op, target, **req):
    r = client.post("/v1/staging/actions", headers=auth(op),
                    json=dict(target_id=target["id"], idempotency_key="test-key-123", **req))
    assert r.status_code == 201, r.text
    return r.json()


@pytest.mark.parametrize("req", [{"action":"restart"},{"action":"scale","replicas":2},{"action":"rollback","image":NEW}])
def test_full_lifecycle(setup, req):
    client, op, approver, other, _ = setup
    target = enrolled(client, op)
    kube = FakeKube()
    a = create_action(client, op, target, **req)
    assert create_action(client, op, target, **req)["id"] == a["id"]
    assert client.get("/v1/staging/actions", headers=auth(other)).json() == []
    job = get_job(client, target)
    assert job["stage"] == "dry_run"
    assert get_job(client, target) is None
    a = report(client, target, job, kube)
    assert a["status"] == "awaiting_approval"
    assert kube.patches == []
    assert a["plan"]["blast_radius"]["deployments"] == 1
    decision = dict(plan_hash=a["plan_hash"], approve=True)
    approve_url = "/v1/staging/actions/"+a["id"]+"/approve"
    assert client.post(approve_url, headers=auth(op), json=decision).status_code == 403
    assert client.post(approve_url, headers=auth(approver), json={**decision,"plan_hash":"0"*64}).status_code == 409
    assert client.post(approve_url, headers=auth(approver), json=decision).status_code == 200
    job = get_job(client, target)
    a = report(client, target, job, kube)
    assert a["status"] == "recovered"
    assert len(kube.patches) == 1
    assert kube.obj["metadata"]["annotations"][MARKER] == a["id"]
    assert kube.obj["spec"]["template"]["spec"]["containers"][1]["image"] == "sidecar:v1"
    if req["action"] == "restart":
        assert kube.obj["spec"]["template"]["metadata"]["annotations"][RESTART] == a["id"]
    with httpx.Client(base_url="https://kubernetes.default.svc", transport=httpx.MockTransport(kube.handle)) as kc:
        assert perform(kc, job, "staging", "checkout", [OLD, NEW], timeout=0)["outcome"] == "success"
    assert len(kube.patches) == 1


@pytest.mark.parametrize("mode", ["stale", "timeout", "label"])
def test_fail_closed(setup, mode):
    client, op, approver, _, _ = setup
    target = enrolled(client, op)
    kube = FakeKube()
    a = create_action(client, op, target, action="restart")
    a = report(client, target, get_job(client, target), kube)
    assert client.post("/v1/staging/actions/"+a["id"]+"/approve", headers=auth(approver),
                       json=dict(approve=True, plan_hash=a["plan_hash"])).status_code == 200
    if mode == "stale":
        kube.obj["metadata"]["resourceVersion"] = "11"
    elif mode == "label":
        kube.obj["metadata"]["labels"] = {}
    else:
        kube.fail_readiness = True
    a = report(client, target, get_job(client, target), kube)
    assert a["status"] == ("uncertain" if mode == "timeout" else "failed")
    assert len(kube.patches) == (1 if mode == "timeout" else 0)


def test_policy_and_public_demo(setup, monkeypatch):
    client, op, _, _, _ = setup
    target = enrolled(client, op)
    bad = dict(target_id=target["id"], idempotency_key="test-key-123")
    for req in (dict(action="scale", replicas=4), dict(action="rollback", image="unknown:v1"),
                dict(action="restart", shell="echo hello")):
        assert client.post("/v1/staging/actions", headers=auth(op), json={**bad, **req}).status_code == 422
    monkeypatch.setenv("ARGUS_PUBLIC_DEMO","1")
    assert client.get("/v1/staging/actions", headers=auth(op)).status_code == 403


def test_action_token_is_distinct_and_revocable(setup):
    client, op, _, other, other_tenant = setup
    target = enrolled(client, op)
    raw = target["connector_token"]
    assert client.get("/v1/staging/actions", headers=auth(raw)).status_code == 401
    assert client.post("/v1/staging/connector/claim", headers={
        **auth(raw), "X-Argus-Workspace": other_tenant}).status_code == 403
    assert client.post("/v1/staging/connector/claim", headers=auth(safety.scoped_token(other_tenant,"connector"))).status_code == 403
    rotate_url = "/v1/staging/targets/"+target["id"]+"/rotate-token"
    assert client.post(rotate_url, headers=auth(other)).status_code == 404
    rotated = client.post(rotate_url, headers=auth(op))
    assert rotated.status_code == 200
    new_raw = rotated.json()["connector_token"]
    assert client.post("/v1/staging/connector/claim", headers=auth(raw)).status_code == 403
    assert client.post("/v1/staging/connector/claim", headers=auth(new_raw)).status_code == 200
    assert client.delete("/v1/staging/targets/"+target["id"], headers=auth(op)).status_code == 200
    assert client.post("/v1/staging/connector/claim", headers=auth(new_raw)).status_code == 403


def test_linked_application_verification_requires_fresh_telemetry(setup):
    from sqlalchemy import select
    client, op, approver, other, other_tenant = setup
    target = enrolled(client, op)
    tenant, _ = safety.session_actor("Bearer "+op, "")
    with db.Session() as s:
        incident = db.Incident(tenant=tenant, source="external", namespace="staging", service="checkout",
                               severity="P1", title="Checkout failing", status="open")
        s.add(incident)
        s.flush()
        alert = db.ExternalAlert(tenant=tenant, fingerprint="test", incident_id=incident.id, status="firing")
        s.add(alert)
        s.commit()
    kube = FakeKube()
    action = create_action(client, op, target, action="restart", incident_id=incident.id)
    action = report(client, target, get_job(client, target), kube)
    assert client.post("/v1/staging/actions/"+action["id"]+"/approve", headers=auth(approver),
                       json=dict(approve=True, plan_hash=action["plan_hash"])).status_code == 200
    action = report(client, target, get_job(client, target), kube)
    completed = action["result"]["rollout_completed_at"]
    endpoint = "/v1/staging/actions/"+action["id"]+"/verify"

    def emit(tenant_id, service, observed, code):
        with db.Session() as s:
            row = db.ExternalSignal(tenant=tenant_id, source="opentelemetry", kind="trace", namespace="staging",
                                    service=service, observed=observed, received=db.now(), external_id=db.uid(),
                                    payload={"trace_id": db.uid(), "span_id": db.uid(), "http_status": code})
            s.add(row)
            s.commit()
            return row.id

    emit(tenant, "checkout", completed-10, 200)
    emit(other_tenant, "checkout", db.now(), 200)
    emit(tenant, "billing", db.now(), 200)
    assert client.post(endpoint, headers=auth(op)).status_code == 409
    assert client.post(endpoint, headers=auth(other)).status_code == 404
    evidence_id = emit(tenant, "checkout", db.now(), 200)
    failure_id = emit(tenant, "checkout", db.now(), 503)
    assert client.post(endpoint, headers=auth(op)).status_code == 409
    with db.Session() as s:
        # Simulate the conflicting trace having occurred before rollout instead.
        s.get(db.ExternalSignal, failure_id).observed = completed-1
        s.commit()
    verified = client.post(endpoint, headers=auth(op))
    assert verified.status_code == 200, verified.text
    verification = verified.json()["result"]["application_verification"]
    assert verification["status"] == "verified" and verification["signal_ids"] == [evidence_id]
    assert client.post(endpoint, headers=auth(op)).json()["result"]["application_verification"] == verification
    with db.Session() as s:
        incident = s.get(db.Incident, incident.id)
        assert incident.status == "open" and incident.recovered is None
        assert incident.postmortem["staging_actions"][action["id"]]["verified"] == verification
        assert s.scalar(select(db.ExternalAlert).where(db.ExternalAlert.incident_id == incident.id)).status == "firing"
        assert sum(t["stage"] == "staging_application_verified" for t in incident.timeline) == 1


def test_rejects_mismatched_incident(setup):
    client, op, _, _, other_tenant = setup
    target = enrolled(client, op)
    with db.Session() as s:
        incident = db.Incident(tenant=other_tenant, source="external", namespace="staging", service="checkout",
                               severity="P1", title="Other tenant", status="open")
        s.add(incident)
        s.commit()
    assert client.post("/v1/staging/actions", headers=auth(op), json={
        "target_id":target["id"],"idempotency_key":"test-key-123","action":"restart",
        "incident_id":incident.id}).status_code == 404


def test_enterprise_staging_environment_required(setup, monkeypatch):
    from argus.enterprise_models import Organization, OrganizationWorkspace
    from argus.staging_remediation import workspace_active
    from fastapi import HTTPException
    _, _, _, _, tenant = setup
    monkeypatch.setenv("ARGUS_PRODUCTION", "1")
    with db.Session() as s:
        with pytest.raises(HTTPException) as exc:
            workspace_active(s, tenant)
        assert exc.value.status_code == 403
        org = Organization(name="Test org")
        s.add(org)
        s.flush()
        link = OrganizationWorkspace(organization_id=org.id, workspace_id=tenant, environment="production")
        s.add(link)
        s.flush()
        with pytest.raises(HTTPException) as exc:
            workspace_active(s, tenant)
        assert exc.value.status_code == 403
        link.environment = "staging"
        s.flush()
        workspace_active(s, tenant)
