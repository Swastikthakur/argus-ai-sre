from concurrent.futures import ThreadPoolExecutor
from fastapi.testclient import TestClient
from sqlalchemy import select
from argus import db
from argus.security_controls import distributed_allow, enforce_retention
from argus.security_models import RetentionPolicy
from argus.audit_anchor import publish_audit_heads, verify_independent
from argus.audit_anchor_service import app as anchor_app


def test_rate_bucket_is_shared_and_bounded(tmp_path):
    db.configure("sqlite:///" + str(tmp_path / "rate.db"))
    db.init_db()
    with ThreadPoolExecutor(max_workers=8) as executor:
        allowed = list(executor.map(lambda _: distributed_allow("bearer-do-not-store", 5, 120), range(20)))
    assert sum(allowed) == 5
    assert distributed_allow("bearer-do-not-store", 5, 180)
    assert distributed_allow("different-principal", 5, 120)


def test_retention_and_independent_anchor(tmp_path, monkeypatch):
    db.configure("sqlite:///" + str(tmp_path / "retention.db"))
    db.init_db()
    monkeypatch.setenv("ARGUS_PRODUCTION", "1")
    monkeypatch.delenv("ARGUS_PUBLIC_DEMO", raising=False)
    key = "anchor-test-credential-" * 3
    monkeypatch.setenv("ARGUS_AUDIT_HEAD_ENDPOINT", "https://anchor.example.test/v1/heads")
    monkeypatch.setenv("ARGUS_AUDIT_HEAD_TOKEN", key)
    monkeypatch.setenv("ARGUS_ANCHOR_SERVICE_TOKEN", key)
    monkeypatch.setenv("ARGUS_ANCHOR_STORE", str(tmp_path / "separate-anchor.sqlite3"))
    with db.Session() as s:
        w = db.Workspace(token_hash="d" * 64)
        s.add(w)
        s.flush()
        tenant = w.id
        s.add(RetentionPolicy(tenant=tenant, raw_signal_days=1))
        for n, at in enumerate([db.now() - 86400 * 3, db.now()]):
            s.add(
                db.ExternalSignal(
                    tenant=tenant,
                    external_id=f"test-{n}",
                    source="loki",
                    kind="log",
                    namespace="staging",
                    service="checkout",
                    observed=at,
                    payload={"summary": "redacted"},
                )
            )
        db.record_audit(s, tenant, "workspace.created")
        s.commit()
    assert enforce_retention() == 1
    with db.Session() as s:
        rows = list(s.scalars(select(db.ExternalSignal).where(db.ExternalSignal.tenant == tenant)))
        assert len(rows) == 1 and rows[0].external_id == "test-1"
    with TestClient(anchor_app) as c:
        assert publish_audit_heads(c) == 1
        assert publish_audit_heads(c) == 0
        assert verify_independent(tenant, c)["valid"] is True
        # A local database modification cannot rewrite the separately stored head.
        with db.Session() as s:
            row = s.scalar(select(db.Audit).where(db.Audit.tenant == tenant, db.Audit.sequence == 2))
            row.event_hash = "0" * 64
            s.commit()
        assert verify_independent(tenant, c)["valid"] is False


def test_retention_does_not_run_in_public_demo(monkeypatch):
    monkeypatch.setenv("ARGUS_PUBLIC_DEMO", "1")
    monkeypatch.setenv("ARGUS_PRODUCTION", "0")
    assert enforce_retention() == 0


def test_redaction_normalizes_sensitive_fields():
    from argus.production import redact
    result = redact({"service": "checkout", "nested": {"accessToken": "private", "phone-number": "private",
                     "customerName": "private", "refresh_token": "private"}})
    assert result["service"] == "checkout"
    assert set(result["nested"].values()) == {"[REDACTED]"}
