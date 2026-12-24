"""Local synthetic regressions; no cloud/provider or customer calls."""

import asyncio

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from argus import db
from argus.api import app, limits
from argus.production import Signal, Batch, ingest, close_external_incident, redact, alertmanager_instance_key
from argus.request_limits import RequestBodyLimit
from argus.safety import scoped_token


@pytest.fixture
def monitor(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_PROVIDER", "deterministic")
    monkeypatch.setenv("ARGUS_PUBLIC_DEMO", "0")
    monkeypatch.setenv("ARGUS_PRODUCTION", "0")
    monkeypatch.setenv("ARGUS_RESTRICTED_METRICS_ONLY", "0")
    db.configure("sqlite:///" + str(tmp_path / "quality.db"))
    db.init_db()
    limits.clear()
    with TestClient(app) as client:
        result = client.post("/v1/auth/demo")
        assert result.status_code == 201
        yield client, result.json()["workspace_id"], {"Authorization": "Bearer " + result.json()["token"]}


def alert(tenant, external_id, status, observed, name="fixture-alert", instance="fixture-instance", legacy=False):
    return ingest(
        tenant,
        Batch(
            signals=[
                Signal(
                    namespace="fixture",
                    service="payments",
                    source="alertmanager",
                    kind="alert",
                    observed=observed,
                    external_id=external_id,
                    payload={
                        "status": status,
                        "alertname": name,
                        **({} if legacy else {"alert_instance": alertmanager_instance_key(instance, {})}),
                    },
                )
            ]
        ),
    )


@pytest.mark.parametrize("value", [float("nan"), float("inf"), -float("inf"), True, "1798070400", 10**500])
def test_invalid_observation_timestamp(value):
    with pytest.raises(ValueError):
        Signal(
            namespace="fixture",
            service="payments",
            source="prometheus",
            kind="window",
            external_id="fixture-id",
            observed=value,
            payload={"window": "5m", "total": 100, "errors": 3},
        )


@pytest.mark.parametrize(
    "total,errors", [(True, True), (100, False), ("100", 3), (float("nan"), 2), (100, float("inf")), (10**500, 1)]
)
def test_invalid_window_counts(total, errors):
    with pytest.raises(ValueError):
        Signal(
            namespace="fixture",
            service="payments",
            source="prometheus",
            kind="window",
            external_id="fixture-id",
            observed=db.now(),
            payload={"window": "5m", "total": total, "errors": errors},
        )


def test_best_effort_redaction_obvious_secrets_and_pii():
    # A deliberately synthetic format-valid marker; no real credential exists.
    synthetic_aws_id = "AKIA" + "A" * 16
    data = redact(
        {
            "AWS_SECRET_ACCESS_KEY": "SYNTHETIC_TEST_ONLY",
            "database_url": "postgresql://fixture-user:fixture-pass@example.invalid/db",
            "message": f"mock {synthetic_aws_id}; ssn=123-45-6789; https://example.invalid?session=fake-session",
            "fixture@example.invalid": "text",
            "http_status": 503,
        }
    )
    result = repr(data)
    for sentinel in (
        "SYNTHETIC_TEST_ONLY",
        "fixture-pass",
        synthetic_aws_id,
        "123-45-6789",
        "fake-session",
        "fixture@example.invalid",
    ):
        assert sentinel not in result
    assert data["http_status"] == 503


def test_delayed_events_do_not_reverse_newer_state(monitor):
    _, tenant, _ = monitor
    now = db.now()
    incident = alert(tenant, "first-fire", "firing", now - 120)["incidents"][0]
    alert(tenant, "newer-resolve", "resolved", now - 30)
    assert alert(tenant, "late-fire", "firing", now - 60)["incidents"] == []
    with db.Session() as s:
        assert s.get(db.Incident, incident).status == "monitor_recovered"
        cursor = s.scalar(select(db.ExternalAlertCursor).where(db.ExternalAlertCursor.tenant == tenant))
        assert cursor.status == "resolved"
        assert len(list(s.scalars(select(db.ExternalSignal)))) == 3
        # Pruning raw history must not forget the latest alert state.
        s.execute(delete(db.ExternalSignal).where(db.ExternalSignal.tenant == tenant))
        s.commit()
    assert alert(tenant, "late-fire-after-prune", "firing", now - 45)["incidents"] == []
    new_incident = alert(tenant, "new-fire", "firing", now - 5)["incidents"][0]
    assert new_incident == incident
    alert(tenant, "late-resolve", "resolved", now - 10)
    with db.Session() as s:
        assert s.get(db.Incident, new_incident).status == "open"


def test_resolved_before_delayed_initial_fire(monitor):
    _, tenant, _ = monitor
    now = db.now()
    assert alert(tenant, "resolved-first", "resolved", now - 10)["incidents"] == []
    assert alert(tenant, "old-fire-later", "firing", now - 20)["incidents"] == []
    with db.Session() as s:
        assert not list(s.scalars(select(db.Incident).where(db.Incident.tenant == tenant)))


def test_upgrade_cursor_reconstructs_retained_history(monitor):
    _, tenant, _ = monitor
    now = db.now()
    incident = alert(tenant, "first-fire", "firing", now - 120)["incidents"][0]
    alert(tenant, "newer-resolve", "resolved", now - 30)
    # Simulate an installation upgraded from schema without cursor table rows.
    with db.Session() as s:
        s.execute(delete(db.ExternalAlertCursor))
        s.commit()
    assert alert(tenant, "late-fire", "firing", now - 60)["incidents"] == []
    with db.Session() as s:
        assert s.get(db.Incident, incident).status == "monitor_recovered"


def test_external_closure_requires_scope_role_confirmation_and_resolved_alerts(monitor):
    client, tenant, headers = monitor
    now = db.now()
    incident = alert(tenant, "first-fire", "firing", now - 120)["incidents"][0]
    alert(tenant, "second-fire", "firing", now - 110, name="another-alert")
    path = f"/v1/incidents/{incident}/close"
    assert client.post(path, headers=headers, json={"confirmed": True}).status_code == 409
    alert(tenant, "first-resolve", "resolved", now - 30)
    assert client.post(path, headers=headers, json={"confirmed": True}).status_code == 409
    alert(tenant, "second-resolve", "resolved", now - 20, name="another-alert")
    for invalid in ({}, {"confirmed": False}, {"confirmed": 1}, {"confirmed": "true"}):
        assert client.post(path, headers=headers, json=invalid).status_code == 422
    viewer = {"Authorization": "Bearer " + scoped_token(tenant, "viewer")}
    connector = {"Authorization": "Bearer " + scoped_token(tenant, "connector")}
    for wrong_role in (viewer, connector):
        assert client.post(path, headers=wrong_role, json={"confirmed": True}).status_code == 403
    another = client.post("/v1/auth/demo").json()
    assert (
        client.post(path, headers={"Authorization": "Bearer " + another["token"]}, json={"confirmed": True}).status_code
        == 404
    )
    result = client.post(path, headers=headers, json={"confirmed": True})
    assert result.status_code == 200
    assert result.json()["status"] == "resolved"
    assert client.post(path, headers=headers, json={"confirmed": True}).json() == result.json()
    with db.Session() as s:
        row = s.get(db.Incident, incident)
        assert row.status == "resolved" and row.recovered and row.root_cause is None
        assert row.timeline[-1]["stage"] == "operator_confirmed_monitor_recovery"
        assert not list(s.scalars(select(db.Remediation)))
    new_incident = alert(tenant, "refire-after-confirmed-close", "firing", now - 5)["incidents"][0]
    assert new_incident != incident


def test_external_closure_restricted_profile_remains_disabled(monitor, monkeypatch):
    client, tenant, headers = monitor
    monkeypatch.setenv("ARGUS_RESTRICTED_METRICS_ONLY", "1")
    assert client.post("/v1/incidents/fake/close", headers=headers, json={"confirmed": True}).status_code == 403
    with pytest.raises(HTTPException, match="disabled in restricted"):
        close_external_incident(tenant, "fake")


async def invoke_limit(chunks, *, headers=(), path="/v1/monitor/alertmanager"):
    called, sent = [], []
    messages = iter(
        [{"type": "http.request", "body": chunk, "more_body": i < len(chunks) - 1} for i, chunk in enumerate(chunks)]
    )

    async def receive():
        return next(messages)

    async def send(message):
        sent.append(message)

    async def app_under_test(scope, bounded_receive, send):
        called.append(await bounded_receive())
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    await RequestBodyLimit(app_under_test)({"type": "http", "path": path, "headers": headers}, receive, send)
    return called, sent


@pytest.mark.parametrize("headers", [(), ((b"content-length", b"123"),)])
def test_stream_limit_without_or_with_misleading_content_length(headers):
    called, sent = asyncio.run(invoke_limit([b"x" * 150_000, b"y" * 150_000], headers=headers))
    assert not called
    assert sent[0]["status"] == 413


def test_stream_limit_preserves_accepted_request():
    called, sent = asyncio.run(invoke_limit([b"one", b"two"]))
    assert called == [{"type": "http.request", "body": b"onetwo", "more_body": False}]
    assert sent[0]["status"] == 200


def test_stream_limit_honors_smaller_route_and_declared_limit():
    called, sent = asyncio.run(invoke_limit([], headers=((b"content-length", b"999999999999999999999"),)))
    assert not called and sent[0]["status"] == 413
    called, sent = asyncio.run(invoke_limit([b"x" * 300_000], path="/v1/monitor/ingest"))
    assert called and sent[0]["status"] == 200


def test_actual_app_rejects_chunked_large_request_before_parsing(monitor):
    client, _, headers = monitor
    response = client.post(
        "/v1/monitor/ingest",
        headers={**headers, "Content-Type": "application/json"},
        content=iter([b"x" * 750_000, b"y" * 750_000]),
    )
    assert response.status_code == 413


def test_nonfinite_raw_json_returns_sanitized_422(monitor):
    client, tenant, _ = monitor
    connector = {"Authorization": "Bearer " + scoped_token(tenant, "connector"), "Content-Type": "application/json"}
    for bad in ("NaN", "Infinity", "true"):
        body = (
            '{"signals":[{"namespace":"fixture","service":"payments","source":"prometheus","kind":"window",'
            '"external_id":"fixture-event","observed":' + bad + ',"payload":{"window":"5m","total":10,"errors":1,'
            '"message":"synthetic-secret-marker"}}]}'
        )
        response = client.post("/v1/monitor/ingest", headers=connector, content=body)
        assert response.status_code == 422
        assert "synthetic-secret-marker" not in response.text


def test_same_name_two_targets_require_both_resolved(monitor):
    from datetime import datetime, timezone

    client, tenant, headers = monitor
    connector = {"Authorization": "Bearer " + scoped_token(tenant, "connector")}
    now = db.now()

    def send(instance, status, observed):
        stamp = datetime.fromtimestamp(observed, timezone.utc).isoformat()
        response = client.post(
            "/v1/monitor/alertmanager",
            headers=connector,
            json={
                "alerts": [
                    {
                        "fingerprint": instance,
                        "labels": {
                            "namespace": "fixture",
                            "service": "payments",
                            "alertname": "LatencyHigh",
                            "pod": instance,
                        },
                        "status": status,
                        ("startsAt" if status == "firing" else "endsAt"): stamp,
                    }
                ]
            },
        )
        assert response.status_code == 200
        return response.json()["incidents"]

    incident = send("fixture-pod-a", "firing", now - 100)[0]
    assert send("fixture-pod-b", "firing", now - 99) == [incident]
    send("fixture-pod-a", "resolved", now - 40)
    with db.Session() as s:
        assert s.get(db.Incident, incident).status == "open"
        assert sorted(
            a.status for a in s.scalars(select(db.ExternalAlert).where(db.ExternalAlert.incident_id == incident))
        ) == ["firing", "resolved"]
    assert client.post(f"/v1/incidents/{incident}/close", headers=headers, json={"confirmed": True}).status_code == 409
    send("fixture-pod-b", "resolved", now - 30)
    with db.Session() as s:
        assert s.get(db.Incident, incident).status == "monitor_recovered"
    assert client.post(f"/v1/incidents/{incident}/close", headers=headers, json={"confirmed": True}).status_code == 200


def test_legacy_aggregate_remains_unresolved_on_single_resolution(monitor):
    client, tenant, headers = monitor
    now = db.now()
    incident = alert(tenant, "legacy-fire", "firing", now - 100, legacy=True)["incidents"][0]
    alert(tenant, "legacy-resolve", "resolved", now - 30, legacy=True)
    # New keyed state does not guess which legacy aggregate instance it replaces.
    alert(tenant, "new-keyed-fire", "firing", now - 20)
    alert(tenant, "new-keyed-resolve", "resolved", now - 10)
    with db.Session() as s:
        assert s.get(db.Incident, incident).status == "open"
        assert sorted(
            a.status for a in s.scalars(select(db.ExternalAlert).where(db.ExternalAlert.incident_id == incident))
        ) == ["firing", "resolved"]
        # Emulate already-resolved legacy state from an older version.
        old = s.scalar(
            select(db.ExternalAlert).where(
                db.ExternalAlert.incident_id == incident, db.ExternalAlert.status == "firing"
            )
        )
        old.status = "resolved"
        s.get(db.Incident, incident).status = "monitor_recovered"
        s.commit()
    response = client.post(f"/v1/incidents/{incident}/close", headers=headers, json={"confirmed": True})
    assert response.status_code == 409
    assert "Legacy or unscoped alert" in response.json()["detail"]


@pytest.mark.parametrize("order", [("firing", "resolved"), ("resolved", "firing")])
def test_equal_timestamp_conflict_fails_closed_in_both_arrival_orders(monitor, order):
    _, tenant, _ = monitor
    now = db.now()
    for i, status in enumerate(order):
        alert(tenant, f"equal-{i}", status, now - 30)
    with db.Session() as s:
        cursor = s.scalar(select(db.ExternalAlertCursor))
        assert cursor.status == "firing"
        incident = s.scalar(select(db.Incident).where(db.Incident.tenant == tenant))
        assert incident.status == "open"
        assert s.scalar(select(db.ExternalAlert)).status == "firing"
    alert(tenant, "strictly-newer-resolution", "resolved", now - 20)
    with db.Session() as s:
        assert s.scalar(select(db.Incident).where(db.Incident.tenant == tenant)).status == "monitor_recovered"


def test_conflicting_insufficient_data_blocks_recovery(monitor):
    client, tenant, headers = monitor
    now = db.now()

    def send(id, status, observed):
        return ingest(
            tenant,
            Batch(
                signals=[
                    Signal(
                        namespace="fixture",
                        service="payments",
                        source="cloudwatch",
                        kind="alert",
                        external_id=id,
                        observed=observed,
                        payload={"alertname": "alarm-01", "status": status},
                    )
                ]
            ),
        )

    incident = send("cloudwatch-fire", "firing", now - 90)["incidents"][0]
    send("cloudwatch-resolved", "resolved", now - 20)
    send("cloudwatch-insufficient", "insufficient_data", now - 20)
    with db.Session() as s:
        assert s.get(db.Incident, incident).status == "uncertain"
    assert client.post(f"/v1/incidents/{incident}/close", headers=headers, json={"confirmed": True}).status_code == 409
    send("cloudwatch-new-resolution", "resolved", now - 10)
    with db.Session() as s:
        assert s.get(db.Incident, incident).status == "monitor_recovered"


def test_stream_read_deadline_and_no_body_health(monitor, monkeypatch):
    from argus import request_limits

    monkeypatch.setattr(request_limits, "READ_DEADLINE_SECONDS", 0.02)
    sent = []

    async def receive():
        await asyncio.sleep(1)
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    async def unreachable(*args):
        raise AssertionError("Slow read dispatched app")

    asyncio.run(
        RequestBodyLimit(unreachable)({"type": "http", "path": "/v1/monitor/ingest", "headers": []}, receive, send)
    )
    assert sent[0]["status"] == 408
    # Normal empty GETs and public metadata still use the regular response path.
    monkeypatch.setattr(request_limits, "READ_DEADLINE_SECONDS", 15)
    client, _, _ = monitor
    for path in ("/health", "/ready", "/v1/config"):
        assert client.get(path).status_code == 200


def test_operator_closure_during_active_investigation_or_emergency_stops(monitor):
    client, tenant, headers = monitor
    now = db.now()
    incident = alert(tenant, "test-fire", "firing", now - 60)["incidents"][0]
    alert(tenant, "test-clear", "resolved", now - 30)
    with db.Session() as s:
        investigation = db.Investigation(
            tenant=tenant, incident_id=incident, stage="external_ranked", lease_until=now + 100
        )
        s.add(investigation)
        s.flush()
        iid = investigation.id
        s.commit()
    path = f"/v1/incidents/{incident}/close"
    response = client.post(path, headers=headers, json={"confirmed": True})
    assert response.status_code == 409 and "Investigation still active" in response.json()["detail"]
    with db.Session() as s:
        s.get(db.Investigation, iid).ended = db.now()
        s.get(db.Workspace, tenant).emergency = True
        s.commit()
    response = client.post(path, headers=headers, json={"confirmed": True})
    assert response.status_code == 409 and "emergency stop" in response.json()["detail"]
