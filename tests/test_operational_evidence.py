"""Synthetic offline numeric evidence tests."""

import hashlib
import json
import time
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import event, select

from argus import db, identity, operational_evidence as oe, restricted_metrics as rm
from argus.api import app
from argus.security_models import RetentionPolicy

NOW = 1798128000  # UTC hour boundary; no customer data


def payload(cpu=12, memory=25):
    metrics = {k: v for k, v in {"CPUUtilization": cpu, "MemoryUtilization": memory}.items() if v is not None}
    return {
        "resource_type": "ecs",
        "metrics": metrics,
        "missing": sorted({"CPUUtilization", "MemoryUtilization"} - set(metrics)),
    }


def row(t, value=12, memory=25):
    return (t, payload(value, memory))


@pytest.fixture
def tenants(tmp_path, monkeypatch):
    db.configure("sqlite:///" + str(tmp_path / "evidence.db"))
    db.init_db()
    monkeypatch.setenv("ARGUS_PRODUCTION", "1")
    monkeypatch.setenv("ARGUS_RESTRICTED_METRICS_ONLY", "1")
    monkeypatch.setenv("ARGUS_PUBLIC_DEMO", "0")
    with db.Session() as s:
        records = [db.Workspace(token_hash="x" * 64), db.Workspace(token_hash="y" * 64)]
        s.add_all(records)
        s.flush()
        ids = [w.id for w in records]
        s.commit()
    yield ids
    db.engine.dispose()


def insert(
    tenant, observations, *, service="resource-01", source="cloudwatch", namespace=rm.NAMESPACE, kind="inventory"
):
    with db.Session() as s:
        for i, (stamp, value) in enumerate(observations):
            s.add(
                db.ExternalSignal(
                    tenant=tenant,
                    external_id=hashlib.sha256(db.uid().encode()).hexdigest(),
                    source=source,
                    kind=kind,
                    namespace=namespace,
                    service=service,
                    observed=stamp,
                    payload=value,
                )
            )
        s.commit()


def test_history_coverage_missing_and_tenant_isolation(tenants):
    own, other = tenants
    insert(own, [row(NOW - 7200, 0), row(NOW - 3600, 3), row(NOW - 60, None)])
    insert(other, [row(NOW - 60, 999)])
    insert(own, [row(NOW - 60, 888)], service="resource-02")
    insert(own, [row(NOW - 60, 777)], source="other")
    insert(own, [row(NOW - 60, 666)], namespace="not-approved")
    insert(own, [row(NOW + 60, 555)])
    insert(own, [row(NOW - 86401, 444)])
    result = oe.evidence(own, "resource-01", 24, now=NOW)
    cpu = result["metrics"]["CPUUtilization"]
    assert result["latest_valid_snapshot_at"] == NOW - 60
    assert result["latest_valid_snapshot_age_seconds"] == 60
    assert result["coverage"] == {"observed_snapshots": 3, "occupied_hours": 2, "possible_hour_buckets": 24}
    assert cpu["latest_valid_snapshot_value"] is None
    assert cpu["last_numeric_at"] == NOW - 3600 and cpu["last_numeric_value"] == 3
    assert cpu["coverage"]["observed_snapshots"] == 2 and cpu["missing_snapshots"] == 1
    assert cpu["hourly_history"][0]["median"] == 0
    assert cpu["trend"]["status"] == cpu["baseline"]["status"] == "unknown"
    assert not any(str(secret) in json.dumps(result) for secret in (999, 888, 777, 666, 555, 444))
    assert oe.evidence(other, "resource-01", 24, now=NOW)["metrics"]["CPUUtilization"]["last_numeric_value"] == 999
    assert oe.evidence(own, "resource-30", 24, now=NOW)["status"] == "unknown"


def test_retention_cutoff_and_disconnected(tenants):
    own, _ = tenants
    insert(own, [row(NOW - 86401, 999), row(NOW - 60, 12)])
    with db.Session() as s:
        s.add(RetentionPolicy(tenant=own, raw_signal_days=1))
        s.commit()
    result = oe.evidence(own, "resource-01", 168, now=NOW)
    assert result["window_start"] == NOW - 86400
    assert result["coverage"]["observed_snapshots"] == 1
    with db.Session() as s:
        s.get(RetentionPolicy, own).raw_signal_days = 0
        s.commit()
    result = oe.evidence(own, "resource-01", 168, now=NOW)
    assert result["coverage"]["observed_snapshots"] == 0 and result["metrics"] == {}


def test_conflicting_duplicates_and_invalid_rows_fail_closed():
    rows = [
        row(NOW - 60, 3),
        row(NOW - 60, 4),
        row(NOW - 3600, 5),
        row(NOW - 3600, 5),
        row(NOW - 4000, float("nan")),
        row(NOW - 5000, True),
        (float("inf"), payload()),
    ]
    r = oe.summarize(rows, resource="resource-01", start=NOW - 86400, end=NOW)
    assert r["invalid_rows"] == 3 and r["conflicting_timestamps"] == 1
    assert r["coverage"]["observed_snapshots"] == 1
    assert r["metrics"]["CPUUtilization"]["baseline"] == {"status": "unknown", "reason": "incomplete_scan"}
    json.dumps(r, allow_nan=False)
    assert r["latest_valid_snapshot_at"] == NOW - 3600


def test_conflicting_resource_type_unknown():
    r = oe.summarize(
        [
            row(NOW - 60),
            (
                NOW - 120,
                {"resource_type": "ec2", "metrics": {"CPUUtilization": 12, "StatusCheckFailed": 0}, "missing": []},
            ),
        ],
        resource="resource-01",
        start=NOW - 86400,
        end=NOW,
    )
    assert r["status"] == "unknown" and r["reason"] == "conflicting_resource_types" and not r["metrics"]


def distributed_history(reference=100, flat=False):
    rows = []
    for hour in range(23, 0, -1):
        value = 10 if flat else 10 + hour % 3
        if hour == 1:
            value = reference
        rows += [row(NOW - hour * 3600 + offset, value) for offset in (60, 600, 1200)]
    return rows


def test_baseline_candidate_and_descriptive_trend():
    r = oe.summarize(distributed_history(), resource="resource-01", start=NOW - 86400, end=NOW)
    cpu = r["metrics"]["CPUUtilization"]
    assert cpu["baseline"]["status"] == "outside_observed_band"
    assert cpu["baseline"]["baseline_hours"] == 22
    assert cpu["baseline"]["reference_median"] == 100
    assert cpu["trend"]["status"] == "descriptive"
    assert "healthy" not in json.dumps(r)


def test_flat_baseline_and_recent_sparse_unknown():
    r = oe.summarize(distributed_history(flat=True), resource="resource-01", start=NOW - 86400, end=NOW)
    assert r["metrics"]["CPUUtilization"]["baseline"]["reason"] == "zero_baseline_dispersion"
    # Many points in one hour are still not a distributed baseline.
    r = oe.summarize(
        [row(NOW - 3600 + i * 60, i) for i in range(50)], resource="resource-01", start=NOW - 86400, end=NOW
    )
    assert r["metrics"]["CPUUtilization"]["baseline"]["reason"] == "insufficient_recent_baseline"


def test_truncation_bounds_cost_and_unknown_baseline(tenants):
    own, _ = tenants
    insert(own, [row(NOW - i - 1, i % 5) for i in range(oe.MAX_ROWS + 100)])
    statements = []

    def before_cursor(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    event.listen(db.engine, "before_cursor_execute", before_cursor)
    try:
        result = oe.evidence(own, "resource-01", 168, now=NOW)
    finally:
        event.remove(db.engine, "before_cursor_execute", before_cursor)
    assert result["scan_truncated"]
    assert result["coverage"]["observed_snapshots"] == oe.MAX_ROWS
    assert result["metrics"]["CPUUtilization"]["baseline"]["reason"] == "incomplete_scan"
    assert len(statements) <= 3 and all(s.lstrip().upper().startswith("SELECT") for s in statements)
    assert len(json.dumps(result)) < 200_000
    with db.Session() as s:
        assert s.scalar(select(db.ExternalSignal).where(db.ExternalSignal.tenant == own).limit(1))


def test_bounds_mode_and_real_endpoint_auth(tenants, monkeypatch):
    own, other = tenants
    now = time.time()
    insert(own, [row(now - 60, 12)])
    insert(other, [row(now - 60, 99)])
    for alias, hours in (("named-service", 24), ("resource-01", 0), ("resource-01", 169)):
        with pytest.raises(HTTPException):
            oe.evidence(own, alias, hours)
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    for key, value in {
        "ARGUS_INTERNAL_KEY": "fixture-only-internal-" * 4,
        "ARGUS_AUDIT_KEY": "fixture-only-audit-" * 4,
        "ARGUS_PROVIDER": "deterministic",
        "ARGUS_OIDC_ISSUER": "https://fixture.test",
        "ARGUS_OIDC_AUDIENCE": "argus",
        "ARGUS_OIDC_JWKS_URL": "https://fixture.test/jwks",
        "ARGUS_OIDC_SUBJECTS": json.dumps({"fixture": {"workspace": own, "role": "viewer"}}),
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(
        identity,
        "jwks",
        lambda _: SimpleNamespace(get_signing_key_from_jwt=lambda _: SimpleNamespace(key=private.public_key())),
    )
    token = jwt.encode(
        {"sub": "fixture", "aud": "argus", "iss": "https://fixture.test", "exp": int(now) + 60},
        private,
        algorithm="RS256",
    )
    with db.Session() as session:
        session.add(
            db.AccessToken(
                digest=hashlib.sha256(b"fixture-connector").hexdigest(), tenant=own, role="connector", expires=now + 60
            )
        )
        session.commit()
    with TestClient(app) as client:
        assert (
            client.get(
                "/v1/monitor/evidence/resource-01", headers={"Authorization": "Bearer fixture-connector"}
            ).status_code
            == 403
        )
        headers = {"Authorization": "Bearer " + token}
        # Actual authenticated endpoint: no customer calls or JWT provider requests.
        r = client.get("/v1/monitor/evidence/resource-01", headers=headers)
        assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
        assert r.json()["metrics"]["CPUUtilization"]["last_numeric_value"] == 12
        assert client.get("/v1/monitor/evidence/resource-01?hours=169", headers=headers).status_code == 422
        assert client.get("/v1/monitor/evidence/resource-01").status_code == 401
        assert (
            client.get("/v1/monitor/evidence/resource-01", headers={**headers, "X-Argus-Workspace": other}).status_code
            == 403
        )
        monkeypatch.setenv("ARGUS_RESTRICTED_METRICS_ONLY", "0")
        assert client.get("/v1/monitor/evidence/resource-01", headers=headers).status_code == 403
