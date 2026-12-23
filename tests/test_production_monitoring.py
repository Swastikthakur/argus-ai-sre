import time
from datetime import datetime, timezone
import pytest
from fastapi.testclient import TestClient
from argus import db
from argus.api import app, limits


@pytest.fixture
def monitor(tmp_path, monkeypatch):
    monkeypatch.delenv("ARGUS_PUBLIC_DEMO", raising=False)
    db.configure("sqlite:///" + str(tmp_path / "monitor.db"))
    limits.clear()
    with TestClient(app) as c:
        h = {"Authorization": "Bearer " + c.post("/v1/auth/demo").json()["token"]}
        ch = {"Authorization": "Bearer " + c.post("/v1/auth/connector", headers=h).json()["token"]}
        yield c, h, ch


def signal(window, errors, tag, service="checkout", observed=None):
    return {
        "namespace": "staging",
        "service": service,
        "external_id": f"{tag}-{window}",
        "source": "prometheus",
        "kind": "window",
        "observed": observed or time.time(),
        "payload": {"window": window, "total": 1000, "errors": errors},
    }


def policy(c, h, **kw):
    return c.post(
        "/v1/monitor/policy", headers=h, json={"namespace": "staging", "service": "checkout", "objective": 0.99, **kw}
    )


def test_multiwindow_burn_dedup_and_recovery(monitor):
    c, h, ch = monitor
    assert policy(c, h).status_code == 201
    # A single short-window spike must not trigger a multiwindow alert.
    short = signal("5m", 220, "first")
    assert c.post("/v1/monitor/ingest", headers=ch, json={"signals": [short]}).json()["incidents"] == []
    long = signal("1h", 220, "first")
    r = c.post("/v1/monitor/ingest", headers=ch, json={"signals": [long]}).json()
    assert len(r["incidents"]) == 1
    iid = r["incidents"][0]
    assert c.post("/v1/monitor/ingest", headers=ch, json={"signals": [long]}).json()["duplicates"] == 1
    r = c.post(
        "/v1/monitor/ingest", headers=ch, json={"signals": [signal("5m", 200, "again"), signal("1h", 200, "again")]}
    ).json()
    assert r["incidents"] == [iid]
    inc = c.get(f"/v1/incidents/{iid}", headers=h).json()
    assert inc["source"] == "external"
    assert inc["evidence"][0]["short_burn"] >= 14.4
    other = c.post("/v1/monitor/ingest", headers=h, json={"signals": [short]})
    assert other.status_code == 403
    assert c.get("/v1/incidents", headers=ch).status_code == 403
    recovered = [signal(w, 0, "healthy") for w in ("5m", "30m", "1h", "6h")]
    c.post("/v1/monitor/ingest", headers=ch, json={"signals": recovered})
    assert c.get(f"/v1/incidents/{iid}", headers=h).json()["status"] == "monitor_recovered"


def test_missing_telemetry_maintenance_and_redaction(monitor):
    c, h, ch = monitor
    assert policy(c, h, missing_after=30, maintenance_until=time.time() + 300).status_code == 201
    s = {
        "namespace": "staging",
        "service": "checkout",
        "external_id": "stale-log",
        "source": "loki",
        "kind": "log",
        "observed": time.time() - 80,
        "payload": {"message": "Authorization: Bearer abcdef1234 user admin@example.test", "password": "sample"},
    }
    assert c.post("/v1/monitor/ingest", headers=ch, json={"signals": [s]}).status_code == 200
    assert c.post("/v1/monitor/sweep", headers=h).json()["incidents"] == []
    assert policy(c, h, missing_after=30).status_code == 201
    assert len(c.post("/v1/monitor/sweep", headers=h).json()["incidents"]) == 1
    payload = c.get("/v1/monitor/signals", headers=h).json()[0]["payload"]
    assert "admin@example.test" not in str(payload)
    assert "abcdef1234" not in str(payload)
    assert payload["password"] == "[REDACTED]"


def test_alertmanager_external_read_only(monitor):
    c, h, ch = monitor
    body = {
        "alerts": [
            {
                "status": "firing",
                "fingerprint": "test-a",
                "labels": {"namespace": "staging", "service": "checkout", "alertname": "LatencyHigh"},
                "startsAt": datetime.now(timezone.utc).isoformat(),
                "annotations": {"summary": "Slow response"},
            }
        ]
    }
    result = c.post("/v1/monitor/alertmanager", headers=ch, json=body).json()
    iid = result["incidents"][0]
    investigation = c.post(f"/v1/incidents/{iid}/investigate", headers=h).json()
    assert investigation["source"] == "external" and investigation["status"] == "uncertain"
    assert investigation["root_cause"] is None
    assert investigation["causal_assessment"]["status"] == "insufficient_evidence"
    assert investigation["causal_assessment"]["service"] is None
    assert investigation["hypotheses"][0]["confidence"] == "insufficient evidence"
    assert c.get(f"/v1/incidents/{iid}", headers=h).json()["causal_assessment"] == investigation["causal_assessment"]
    assert c.get("/v1/approvals", headers=h).json() == []
    other = {"Authorization": "Bearer " + c.post("/v1/auth/demo").json()["token"]}
    assert c.get(f"/v1/incidents/{iid}", headers=other).status_code == 404


def test_public_mode_forbids_connector(monitor, monkeypatch):
    c, h, ch = monitor
    monkeypatch.setenv("ARGUS_PUBLIC_DEMO", "1")
    assert c.post("/v1/auth/connector", headers=h).status_code == 403
    assert c.post("/v1/monitor/ingest", headers=ch, json={"signals": [signal("5m", 100, "public")]}).status_code == 403


def test_dynamic_baseline_and_never_seen_service(monitor):
    c, h, ch = monitor
    assert policy(c, h).status_code == 201
    now = time.time()
    baseline = [signal("5m", 1, f"baseline-{i}", observed=now - 2000 - 301 * i) for i in range(12)]
    recent = [signal("5m", 60, f"anomaly-{i}", observed=now - 31 * i) for i in range(3)]
    result = c.post("/v1/monitor/ingest", headers=ch, json={"signals": baseline + recent}).json()
    assert len(result["incidents"]) == 1
    item = c.get("/v1/incidents/" + result["incidents"][0], headers=h).json()
    assert item["evidence"][0]["kind"] == "dynamic_baseline"
    assert item["evidence"][0]["historical_buckets"] == 12
    assert (
        c.post(
            "/v1/monitor/policy", headers=h, json={"namespace": "staging", "service": "never-seen", "missing_after": 30}
        ).status_code
        == 201
    )
    with db.Session() as session:
        from sqlalchemy import select

        row = session.scalar(select(db.SLOPolicy).where(db.SLOPolicy.service == "never-seen"))
        row.created = now - 60
        session.commit()
    result = c.post("/v1/monitor/sweep", headers=h, json={}).json()
    assert result["incidents"]


def test_connector_revocation(monitor):
    c, h, ch = monitor
    tokens = c.get("/v1/auth/tokens", headers=h).json()
    assert len(tokens) == 1 and "digest" not in tokens[0] and "token" not in tokens[0]
    assert c.post("/v1/auth/tokens/" + tokens[0]["id"] + "/revoke", headers=h).json()["revoked"]
    assert c.post("/v1/monitor/ingest", headers=ch, json={"signals": [signal("5m", 10, "revoked")]}).status_code == 401
