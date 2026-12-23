"""Authenticated connector lifecycle and end-to-end ingest using a real ASGI control plane."""

import time

import httpx
import pytest
from fastapi.testclient import TestClient

from argus import db
from argus.api import app, limits
from argus.connector_models import ManagedConnector
from connectors.collector import Collector


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.delenv("ARGUS_PUBLIC_DEMO", raising=False)
    monkeypatch.delenv("ARGUS_PRODUCTION", raising=False)
    db.configure("sqlite:///" + str(tmp_path / "connectors.db"))
    limits.clear()
    with TestClient(app) as c:
        yield c


def bearer(raw):
    return {"Authorization": "Bearer " + raw}


def workspace(c):
    return bearer(c.post("/v1/auth/demo").json()["token"])


def register(c, headers):
    r = c.post("/v1/infrastructure/connectors", headers=headers, json={"name": "cluster", "environment": "staging"})
    assert r.status_code == 201, r.text
    assert r.headers["Cache-Control"] == "no-store"
    return r.json()


def test_lifecycle(api, monkeypatch):
    h = workspace(api)
    second = workspace(api)
    item = register(api, h)
    token = item["token"]
    path = "/v1/infrastructure/connectors/" + item["id"]
    heartbeat = "/v1/infrastructure/heartbeat"
    healthy = {"integrations": {"kubernetes": "healthy"}, "discovered_services": 3}
    assert item["status"] == "pending"
    assert api.post(heartbeat, headers=h, json=healthy).status_code == 403
    assert api.post(heartbeat, headers=bearer(token), json=healthy).json()["status"] == "online"
    status = api.get(path + "/test", headers=h).json()
    assert status["last_seen"] > 0 and status["discovered_services"] == 3
    assert "token" not in status and "token_digest" not in status
    assert api.get(path + "/test", headers=second).status_code == 404
    assert api.post(path + "/rotate", headers=second).status_code == 404
    assert api.get("/v1/infrastructure/connectors", headers=second).json() == []
    voice = api.post(
        heartbeat, headers=bearer(token), json={"integrations": {"kubernetes": "degraded"}, "discovered_services": 0}
    )
    assert voice.json()["status"] == "degraded"
    with db.Session() as s:
        row = s.get(ManagedConnector, item["id"])
        row.last_seen = time.time() - 200
        s.commit()
    assert api.get(path + "/test", headers=h).json()["status"] == "offline"
    rotated = api.post(path + "/rotate", headers=h).json()
    assert rotated["token"] != token and rotated["status"] == "pending"
    assert api.post(heartbeat, headers=bearer(token), json=healthy).status_code == 401
    assert api.post(heartbeat, headers=bearer(rotated["token"]), json=healthy).status_code == 200
    assert api.post(path + "/revoke", headers=h).json()["status"] == "revoked"
    assert api.post(heartbeat, headers=bearer(rotated["token"]), json=healthy).status_code == 401
    monkeypatch.setenv("ARGUS_PUBLIC_DEMO", "1")
    assert api.get("/v1/infrastructure/connectors", headers=h).status_code == 403


def test_collection_and_authenticated_delivery(api, monkeypatch, tmp_path):
    h = workspace(api)
    item = register(api, h)
    tokenfile = tmp_path / "token"
    tokenfile.write_text(item["token"])
    for name, value in {
        "ARGUS_CONTROL_URL": "https://control.example.test",
        "ARGUS_CONNECTOR_TOKEN_FILE": str(tokenfile),
        "ARGUS_MANAGED_CONNECTOR": "1",
        "ARGUS_MONITOR_NAMESPACE": "staging",
        "ARGUS_MONITOR_PROMETHEUS_URL": "http://prometheus",
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)

    def respond(req):
        if req.url.host == "prometheus":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "result": [
                            {
                                "metric": {"service": "checkout"},
                                "value": [time.time(), "2" if "status" in str(req.url) else "100"],
                            }
                        ]
                    }
                },
            )
        # Run actual control-plane routes behind a simulated HTTPS transport.
        response = api.request(req.method, req.url.path, headers=req.headers, content=req.content)
        return httpx.Response(response.status_code, content=response.content, headers=response.headers)

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        collector = Collector(client)
        observations, failures = collector.collect()
        assert not failures and len(observations) == 4
        assert collector.send(observations)[0]["accepted"] == 4
        assert collector.heartbeat()["status"] == "online"
        status = api.get("/v1/infrastructure/connectors", headers=h).json()[0]
        assert status["integrations"]["prometheus"] == "healthy"
        assert status["discovered_services"] == 1
        assert len(api.get("/v1/monitor/signals", headers=h).json()) == 4
        rotated = api.post("/v1/infrastructure/connectors/" + item["id"] + "/rotate", headers=h).json()
        tokenfile.write_text(rotated["token"])
        assert collector.heartbeat()["status"] == "online"


def test_outbound_https_enforced(monkeypatch):
    for value in ("http://company.example", "https://example.test@evil.test", "http://127.0.0.1:8080"):
        monkeypatch.setenv("ARGUS_CONTROL_URL", value)
        monkeypatch.delenv("ARGUS_ALLOW_LOCAL_HTTP", raising=False)
        with pytest.raises(ValueError):
            Collector()
    monkeypatch.setenv("ARGUS_ALLOW_LOCAL_HTTP", "1")
    monkeypatch.setenv("ARGUS_CONTROL_URL", "http://argus-api.argus.svc.cluster.local:8000")
    assert Collector().control.startswith("http://")


def test_alertmanager_and_github_deployments_are_source_scoped(monkeypatch):
    monkeypatch.setenv("ARGUS_CONTROL_URL", "https://control.example.test")
    monkeypatch.setenv("ARGUS_MONITOR_NAMESPACE", "staging")
    monkeypatch.setenv("ARGUS_MONITOR_SERVICES", "checkout")
    monkeypatch.setenv("ARGUS_MONITOR_ALERTMANAGER_URL", "http://alertmanager")
    monkeypatch.setenv("ARGUS_MONITOR_GITHUB_REPO", "owner/project")
    monkeypatch.setenv("ARGUS_GITHUB_READ_TOKEN", "local-test-token")
    monkeypatch.delenv("ARGUS_MONITOR_PROMETHEUS_URL", raising=False)
    monkeypatch.delenv("ARGUS_MONITOR_LOKI_URL", raising=False)
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)

    def respond(req):
        if req.url.host == "alertmanager":
            assert req.headers.get("Authorization") is None
            return httpx.Response(
                200,
                json=[
                    {
                        "fingerprint": "visible",
                        "labels": {
                            "namespace": "staging",
                            "service": "checkout",
                            "alertname": "ErrorsHigh",
                        },
                        "annotations": {"summary": "password=testing123"},
                    },
                    {
                        "fingerprint": "hidden",
                        "labels": {"namespace": "production", "service": "checkout", "alertname": "IgnoreMe"},
                    },
                ],
            )
        assert req.url.host == "api.github.com" and req.url.path == "/repos/owner/project/deployments"
        assert req.headers["Authorization"] == "Bearer local-test-token"
        return httpx.Response(200, json=[{"id": 34, "sha": "abc", "environment": "staging"}])

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        observations, failures = Collector(client).collect()
    assert not failures
    assert {row.source for row in observations} == {"alertmanager", "github"}
    alert = next(row for row in observations if row.source == "alertmanager")
    assert alert.payload["alertname"] == "ErrorsHigh"
    assert "testing123" not in alert.payload["summary"]
    deployment = next(row for row in observations if row.source == "github")
    assert deployment.payload["deployment_id"] == 34
