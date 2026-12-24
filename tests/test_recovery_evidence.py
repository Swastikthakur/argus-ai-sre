"""Exercise actual synthetic HTTP workflow against a disposable SQL database."""

import time

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import inspect, select

from argus import db, recovery_evidence, safety
from argus.api import app, limits
from argus.recovery_models import RecoveryReviewPolicy, RecoveryTrial
from packages.remediation import actions


SCOPE = {"service": "payments", "fault_kind": "service_crash", "intensity": 1}


@pytest.fixture
def lab(tmp_path, monkeypatch):
    for key in ("ARGUS_PUBLIC_DEMO", "ARGUS_PRODUCTION", "ARGUS_RESTRICTED_METRICS_ONLY"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("ARGUS_RECOVERY_EVIDENCE", "1")
    monkeypatch.setenv("ARGUS_RECOVERY_RELEASE", "a" * 40)
    monkeypatch.setenv("ARGUS_PROVIDER", "deterministic")
    db.configure("sqlite:///" + str(tmp_path / "recovery.db"))
    limits.clear()
    with TestClient(app) as client:
        result = client.post("/v1/auth/demo").json()
        op = {"Authorization": "Bearer " + result["token"]}
        tenant, _ = safety.session_actor(op["Authorization"], "")
        raw = safety.scoped_token(tenant, "approver")
        approver = {"Authorization": "Bearer " + raw}
        yield client, tenant, op, approver


def evaluate(client, headers, **scope):
    r = client.post("/v1/recovery-review/evaluate", headers=headers, json={**SCOPE, **scope})
    assert r.status_code == 200, r.text
    assert r.json()["execution_authorized"] is False
    return r.json()


def trial(client, headers, *, fail=False, monkeypatch=None):
    with db.Session() as s:
        recent = s.scalar(select(db.Fault).order_by(db.Fault.started.desc()).limit(1))
        if recent is not None:
            # Observe the existing actual cooldown, without altering evidence times.
            time.sleep(max(0, recent.started + 3.05 - db.now()))
    assert client.post("/v1/faults", headers=headers, json={
        "service": SCOPE["service"], "kind": SCOPE["fault_kind"], "duration": 120,
    }).status_code == 201
    r = client.post("/v1/traffic", headers=headers, json={"count": 2})
    assert r.status_code == 200, r.text
    iid = r.json()["incidents"][0]
    r = client.post(f"/v1/incidents/{iid}/investigate", headers=headers)
    assert r.json()["root_cause"] == SCOPE["service"], r.text
    approvals = client.get("/v1/approvals", headers=headers).json()
    aid = next(a["id"] for a in approvals if a["incident_id"] == iid)
    if fail:
        async def unavailable(*args, **kwargs):
            raise TimeoutError("synthetic unavailable probe")
        monkeypatch.setattr(actions, "generate_traffic", unavailable)
    r = client.post(f"/v1/approvals/{aid}", headers=headers, json={"action": "approve"})
    assert r.status_code == 200, r.text
    assert r.json()["recovered"] is not fail
    return iid


def test_real_evidence_policy_and_failure_veto(lab, monkeypatch):
    client, tenant, op, approver = lab
    assert evaluate(client, op)["reason"] == "missing_or_expired_policy"
    assert client.post("/v1/recovery-review/policies", headers=op, json=SCOPE).status_code == 403
    assert client.post("/v1/recovery-review/policies", headers=approver, json={
        **SCOPE, "minimum_trials": 1,
    }).status_code == 422
    r = client.post("/v1/recovery-review/policies", headers=approver, json=SCOPE)
    assert r.status_code == 200, r.text
    assert r.json()["execution_authorized"] is False
    assert not evaluate(client, op)["eligible_for_review"]
    for index in range(3):
        trial(client, op)
        report = evaluate(client, op)
        assert report["observed_trials"] == index + 1, report
        assert report["passed_trials"] == index + 1, report
        assert report["eligible_for_review"] is (index == 2)
    with db.Session() as s:
        rows = list(s.scalars(select(RecoveryTrial).where(RecoveryTrial.tenant == tenant)))
        assert len(rows) == 3
        assert all(row.outcome == "passed" and row.evidence["origin_span_ids"] for row in rows)
    other = client.post("/v1/auth/demo").json()
    other_headers = {"Authorization": "Bearer " + other["token"]}
    assert evaluate(client, other_headers)["reason"] == "missing_or_expired_policy"
    assert evaluate(client, op, intensity=2)["reason"] == "missing_or_expired_policy"
    monkeypatch.setenv("ARGUS_RECOVERY_RELEASE", "b" * 40)
    assert evaluate(client, op)["reason"] == "missing_or_expired_policy"
    monkeypatch.setenv("ARGUS_RECOVERY_RELEASE", "a" * 40)
    assert evaluate(client, op)["eligible_for_review"]
    trial(client, op, fail=True, monkeypatch=monkeypatch)
    denied = evaluate(client, op)
    assert not denied["eligible_for_review"]
    assert denied["observed_trials"] == 3 and denied["passed_trials"] == 2
    with db.Session() as s:
        policy = s.scalar(select(RecoveryReviewPolicy).where(RecoveryReviewPolicy.tenant == tenant))
        token = s.scalar(select(db.AccessToken).where(db.AccessToken.id == policy.approver_id))
        token.revoked = True
        s.commit()
    assert evaluate(client, op)["reason"] == "approver_inactive"


@pytest.mark.parametrize("flag", ["ARGUS_PUBLIC_DEMO", "ARGUS_PRODUCTION", "ARGUS_RESTRICTED_METRICS_ONLY"])
def test_feature_never_enabled_in_sensitive_profiles(lab, monkeypatch, flag):
    _, tenant, _, _ = lab
    monkeypatch.setenv(flag, "1")
    assert recovery_evidence.enabled() is False
    with db.Session() as s:
        assert recovery_evidence.current_scope(s, tenant, "payments", "service_crash", 1) is None


def test_policy_expiry_and_verified_runbook_drift(lab):
    client, tenant, op, approver = lab
    assert client.post("/v1/recovery-review/policies", headers=approver, json=SCOPE).status_code == 200
    with db.Session() as s:
        scope = recovery_evidence.current_scope(s, tenant, "payments", "service_crash", 1)
        book = s.get(db.Runbook, scope["runbook_id"])
        original = book.text
        book.text += " Revised quoted guidance."
        s.commit()
    assert evaluate(client, op)["reason"] == "missing_or_expired_policy"
    with db.Session() as s:
        assert recovery_evidence.evaluate_review(s, tenant, scope)["reason"] == "scope_drift"
        s.get(db.Runbook, scope["runbook_id"]).text = original
        policy = s.get(RecoveryReviewPolicy, (tenant, recovery_evidence.scope_key(scope)))
        policy.expires = db.now() - 1
        s.commit()
    assert evaluate(client, op)["reason"] == "missing_or_expired_policy"


def test_migration_adds_models_to_existing_database(tmp_path):
    db.configure("sqlite:///" + str(tmp_path / "upgrade.db"))
    db.init_db()
    db.Base.metadata.tables["recovery_review_policies"].drop(db.engine)
    db.Base.metadata.tables["recovery_trials"].drop(db.engine)
    config = Config()
    config.set_main_option("script_location", "infrastructure/migrations")
    command.stamp(config, "0006_external_alert_cursor")
    command.upgrade(config, "head")
    inspector = inspect(db.engine)
    assert "recovery_review_policies" in inspector.get_table_names()
    assert any(
        i["column_names"] == ["tenant", "scope_key", "created", "id"]
        for i in inspector.get_indexes("recovery_trials")
    )


def test_foreign_or_missing_probes_cannot_verify(lab, monkeypatch):
    client, tenant, op, _ = lab
    other = client.post("/v1/auth/demo").json()
    other_tenant, _ = safety.session_actor("Bearer " + other["token"], "")
    original = actions.generate_traffic

    async def foreign_probes(*args, **kwargs):
        return await original(other_tenant, 3)

    monkeypatch.setattr(actions, "generate_traffic", foreign_probes)
    # Manually drive the real failed verification, with healthy but foreign spans.
    assert client.post("/v1/faults", headers=op, json={
        "service": "payments", "kind": "service_crash", "duration": 120,
    }).status_code == 201
    r = client.post("/v1/traffic", headers=op, json={"count": 2})
    iid = r.json()["incidents"][0]
    assert client.post(f"/v1/incidents/{iid}/investigate", headers=op).status_code == 200
    approval = next(a for a in client.get("/v1/approvals", headers=op).json() if a["incident_id"] == iid)
    result = client.post(f"/v1/approvals/{approval['id']}", headers=op, json={"action": "approve"})
    assert result.status_code == 200 and result.json()["recovered"] is False
    with db.Session() as s:
        row = s.scalar(select(RecoveryTrial).where(RecoveryTrial.tenant == tenant))
        assert row.outcome == "failed" and not row.evidence["objective_checks_passed"]
        assert row.evidence["probe_count"] == 0
        assert s.scalar(select(RecoveryTrial).where(RecoveryTrial.tenant == other_tenant)) is None


def test_exact_probe_verifier_denies_any_anomalous_or_missing_span(lab):
    client, tenant, op, _ = lab
    started = db.now()
    response = client.post("/v1/traffic", headers=op, json={"count": 3})
    assert response.status_code == 200, response.text
    traffic = response.json()["requests"]
    with db.Session() as s:
        verified, rows = recovery_evidence.verify_probe_spans(s, tenant, "payments", traffic, started)
        assert verified and rows
        # A non-target dependency with abnormal latency must not pass.
        dependency = next(row for row in rows if row.service == "inventory")
        duration = dependency.duration_ms
        dependency.duration_ms = 351
        s.flush()
        assert not recovery_evidence.verify_probe_spans(s, tenant, "payments", traffic, started)[0]
        dependency.duration_ms = duration
        dependency.status = 503
        s.flush()
        assert not recovery_evidence.verify_probe_spans(s, tenant, "payments", traffic, started)[0]
        dependency.status = 200
        dependency.origin_error = True
        s.flush()
        assert not recovery_evidence.verify_probe_spans(s, tenant, "payments", traffic, started)[0]
        dependency.origin_error = False
        target = next(row for row in rows if row.service == "payments")
        target.started = started - 1
        s.flush()
        assert not recovery_evidence.verify_probe_spans(s, tenant, "payments", traffic, started)[0]
        s.rollback()
