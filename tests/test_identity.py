"""Cryptographically verify locally generated signed JWTs; no live IdP is implied."""

from types import SimpleNamespace
import json
import time

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from argus import db, identity
from argus.api import app, limits


def test_enterprise_identity_is_fail_closed(tmp_path, monkeypatch):
    db.configure("sqlite:///" + str(tmp_path / "enterprise.db"))
    db.init_db()
    with db.Session() as s:
        ws = db.Workspace(token_hash="a" * 64)
        s.add(ws)
        s.commit()
        tenant = ws.id
    monkeypatch.setenv("ARGUS_PRODUCTION", "1")
    monkeypatch.setenv("ARGUS_INTERNAL_KEY", "local-test-only-" * 4)
    monkeypatch.setenv("ARGUS_AUDIT_KEY", "local-test-audit-only-" * 3)
    monkeypatch.delenv("ARGUS_PUBLIC_DEMO", raising=False)
    monkeypatch.setenv("ARGUS_OIDC_ISSUER", "https://identity.example.test")
    monkeypatch.setenv("ARGUS_OIDC_AUDIENCE", "argus")
    monkeypatch.setenv("ARGUS_OIDC_JWKS_URL", "https://identity.example.test/jwks")
    monkeypatch.setenv("ARGUS_OIDC_SUBJECTS", json.dumps({"verified-user": {"workspace": tenant, "role": "viewer"}}))
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    monkeypatch.setattr(
        identity,
        "jwks",
        lambda _: SimpleNamespace(get_signing_key_from_jwt=lambda _: SimpleNamespace(key=private.public_key())),
    )
    claims = {
        "sub": "verified-user",
        "aud": "argus",
        "iss": "https://identity.example.test",
        "exp": int(time.time()) + 60,
    }

    def headers(**updates):
        return {"Authorization": "Bearer " + jwt.encode({**claims, **updates}, private, algorithm="RS256")}

    limits.clear()
    with TestClient(app) as client:
        assert client.post("/v1/auth/demo").status_code == 403
        assert client.get("/v1/auth/me", headers=headers()).json() == {"workspace_id": tenant, "role": "viewer"}
        assert client.post("/v1/auth/connector", headers=headers()).status_code == 403
        assert client.get("/v1/auth/me", headers=headers(aud="wrong")).status_code == 401
        assert client.get("/v1/auth/me", headers=headers(exp=1)).status_code == 401
        assert client.get("/v1/auth/me", headers=headers(sub="unmapped")).status_code == 403


def test_audit_detects_tampering(tmp_path, monkeypatch):
    from sqlalchemy import select

    monkeypatch.setenv("ARGUS_AUDIT_KEY", "audit-test-only-" * 4)
    db.configure("sqlite:///" + str(tmp_path / "audit.db"))
    db.init_db()
    with db.Session() as s:
        w = db.Workspace(token_hash="b" * 64)
        s.add(w)
        s.flush()
        tenant = w.id
        db.record_audit(s, tenant, "first", value=1)
        db.record_audit(s, tenant, "second", value=2)
        s.commit()
    assert db.verify_audit(tenant)["valid"]
    with db.Session() as s:
        row = s.scalar(select(db.Audit).where(db.Audit.tenant == tenant, db.Audit.sequence == 2))
        row.payload = {"value": 999}
        s.commit()
    assert not db.verify_audit(tenant)["valid"]


def test_signed_audit_uses_exact_timestamp(tmp_path, monkeypatch):
    from sqlalchemy import select

    monkeypatch.setenv("ARGUS_AUDIT_KEY", "audit-precision-test-" * 4)
    db.configure("sqlite:///" + str(tmp_path / "audit-precision.db"))
    db.init_db()
    with db.Session() as s:
        w = db.Workspace(token_hash="c" * 64)
        s.add(w)
        s.flush()
        tenant = w.id
        db.record_audit(s, tenant, "first")
        db.record_audit(s, tenant, "second")
        s.commit()
    with db.Session() as s:
        rows = list(s.scalars(select(db.Audit).where(db.Audit.tenant == tenant)))
        assert all(row.created.is_integer() for row in rows)
    assert db.verify_audit(tenant)["valid"]
