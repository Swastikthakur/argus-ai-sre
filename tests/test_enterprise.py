"""Exercise enterprise onboarding via the HTTP API with locally signed OIDC access tokens."""

from types import SimpleNamespace
import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from argus import db, identity
from argus.api import app, limits
from argus.enterprise_models import OrganizationInvitation


@pytest.fixture
def enterprise(tmp_path, monkeypatch, request):
    db.configure("sqlite:///" + str(tmp_path / "enterprise-onboarding.db"))
    monkeypatch.setenv("ARGUS_PRODUCTION", "1")
    monkeypatch.setenv("ARGUS_INTERNAL_KEY", "local-test-only-" * 4)
    monkeypatch.setenv("ARGUS_AUDIT_KEY", "local-test-audit-only-" * 3)
    monkeypatch.delenv("ARGUS_PUBLIC_DEMO", raising=False)
    monkeypatch.setenv("ARGUS_OIDC_ISSUER", "https://identity.example.test")
    monkeypatch.setenv("ARGUS_OIDC_AUDIENCE", "argus")
    monkeypatch.setenv("ARGUS_OIDC_JWKS_URL", "https://identity.example.test/jwks")
    monkeypatch.setenv("ARGUS_OIDC_SUBJECTS", "{}")
    monkeypatch.setenv("ARGUS_OIDC_ORG_CREATORS", json.dumps(["alice", "other-owner"]))
    restricted = getattr(request, "param", "") == "restricted"
    if restricted:
        monkeypatch.setenv("ARGUS_PUBLIC_DEMO", "0")
        monkeypatch.setenv("ARGUS_RESTRICTED_METRICS_ONLY", "1")
        monkeypatch.setenv("ARGUS_PROVIDER", "deterministic")
        monkeypatch.setenv("ARGUS_OIDC_REQUIRED_ACR", "2")
        monkeypatch.setenv("ARGUS_OIDC_REQUIRED_TOKEN_TYPE", "Bearer")
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    monkeypatch.setattr(
        identity,
        "jwks",
        lambda _: SimpleNamespace(get_signing_key_from_jwt=lambda _: SimpleNamespace(key=private.public_key())),
    )

    def headers(subject, workspace=None, acr="2"):
        token = jwt.encode(
            {
                "sub": subject,
                "aud": "argus",
                "iss": "https://identity.example.test",
                "exp": int(time.time()) + 60,
                "acr": acr,
                "typ": "Bearer",
            },
            private,
            algorithm="RS256",
        )
        result = {"Authorization": "Bearer " + token}
        if workspace:
            result["X-Argus-Workspace"] = workspace
        return result

    db.init_db()
    limits.clear()
    with TestClient(app) as client:
        yield client, headers


def organization(client, headers, owner, label):
    response = client.post(
        "/v1/enterprise/organizations",
        headers=headers(owner),
        json={
            "name": label,
            "workspace_name": label + " stage",
            "environment": "staging",
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def invite(client, headers, org, owner, subject, role):
    response = client.post(
        f"/v1/enterprise/organizations/{org}/invitations",
        headers=headers(owner),
        json={
            "subject": subject,
            "role": role,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def accept(client, headers, subject, token):
    return client.post("/v1/enterprise/invitations/accept", headers=headers(subject), json={"token": token})


def test_verified_org_enrollment_and_tenant_isolation(enterprise):
    client, headers = enterprise
    assert client.get("/v1/enterprise/me").status_code == 401
    profile = client.get("/v1/enterprise/me", headers=headers("stranger")).json()
    assert profile == {"subject": "stranger", "can_create_organization": False, "organizations": []}
    denied = client.post(
        "/v1/enterprise/organizations",
        headers=headers("stranger"),
        json={
            "name": "Unauthorized",
            "workspace_name": "staging",
            "environment": "staging",
        },
    )
    assert denied.status_code == 403
    first = organization(client, headers, "alice", "First")
    second = organization(client, headers, "other-owner", "Other")
    primary, foreign = first["workspaces"][0]["id"], second["workspaces"][0]["id"]
    assert client.get("/v1/auth/me", headers=headers("alice", primary)).json() == {
        "workspace_id": primary,
        "role": "operator",
    }
    assert client.get("/v1/auth/me", headers=headers("alice", foreign)).status_code == 403
    assert (
        client.get(f"/v1/enterprise/organizations/{second['id']}/members", headers=headers("alice")).status_code == 403
    )
    assert (
        client.patch(
            f"/v1/enterprise/organizations/{first['id']}/workspaces/{foreign}",
            headers=headers("alice"),
            json={"name": "Cross-tenant edit"},
        ).status_code
        == 404
    )

    created = client.post(
        f"/v1/enterprise/organizations/{first['id']}/workspaces",
        headers=headers("alice"),
        json={
            "name": "Main",
            "environment": "production",
        },
    )
    assert created.status_code == 201, created.text
    third = created.json()["id"]
    assert client.get("/v1/auth/me", headers=headers("alice")).status_code == 400
    assert client.get("/v1/auth/me", headers=headers("alice", third)).status_code == 200
    rename = f"/v1/enterprise/organizations/{first['id']}/workspaces/{third}"
    assert (
        client.patch(rename, headers=headers("alice"), json={"name": "Main renamed"}).json()["environment"]
        == "production"
    )
    assert (
        client.patch(rename, headers=headers("alice"), json={"name": "Main", "environment": "staging"}).status_code
        == 422
    )


def test_invites_bound_to_identity_single_use_and_revocation(enterprise):
    client, headers = enterprise
    first = organization(client, headers, "alice", "First")
    oid = first["id"]
    workspace = first["workspaces"][0]["id"]
    previous = invite(client, headers, oid, "alice", "operator", "operator")
    invited = invite(client, headers, oid, "alice", "operator", "operator")
    assert accept(client, headers, "operator", previous["token"]).status_code == 403
    assert accept(client, headers, "imposter", invited["token"]).status_code == 403
    assert accept(client, headers, "operator", invited["token"]).status_code == 200
    assert accept(client, headers, "operator", invited["token"]).status_code == 403
    with db.Session() as s:
        row = s.get(OrganizationInvitation, invited["id"])
        assert len(row.token_hash) == 64 and row.token_hash != invited["token"]
    assert client.get("/v1/auth/me", headers=headers("operator", workspace)).json()["role"] == "operator"
    assert client.get(f"/v1/enterprise/organizations/{oid}/members", headers=headers("operator")).status_code == 403

    approver = invite(client, headers, oid, "alice", "approver", "approver")
    assert accept(client, headers, "approver", approver["token"]).status_code == 200
    assert client.get("/v1/auth/me", headers=headers("approver", workspace)).json()["role"] == "approver"
    assert client.post("/v1/auth/connector", headers=headers("approver", workspace)).status_code == 403
    self_invite = client.post(
        f"/v1/enterprise/organizations/{oid}/invitations",
        headers=headers("alice"),
        json={
            "subject": "alice",
            "role": "approver",
        },
    )
    assert self_invite.status_code == 409

    members = client.get(f"/v1/enterprise/organizations/{oid}/members", headers=headers("alice")).json()
    member = next(m for m in members if m["subject"] == "approver")
    assert (
        client.delete(
            f"/v1/enterprise/organizations/{oid}/members/{member['id']}", headers=headers("alice")
        ).status_code
        == 204
    )
    assert client.get("/v1/auth/me", headers=headers("approver", workspace)).status_code == 403
    assert db.verify_audit(workspace)["valid"]


def test_enterprise_disabled_in_public_demo(tmp_path, monkeypatch):
    db.configure("sqlite:///" + str(tmp_path / "public.db"))
    monkeypatch.delenv("ARGUS_PRODUCTION", raising=False)
    monkeypatch.setenv("ARGUS_PUBLIC_DEMO", "1")
    limits.clear()
    with TestClient(app) as client:
        assert client.get("/v1/enterprise/me").status_code == 403
        assert (
            client.post(
                "/v1/enterprise/organizations",
                json={
                    "name": "Unauthorized",
                    "workspace_name": "prod",
                    "environment": "production",
                },
            ).status_code
            == 403
        )


def test_shared_database_demo_cannot_access_enterprise_workspace(enterprise, monkeypatch):
    from argus.safety import digest, scoped_token

    client, headers = enterprise
    org = organization(client, headers, "alice", "Private")
    tenant = org["workspaces"][0]["id"]
    # Even if a deployment is accidentally pointed at the private database
    # and an old token is present, synthetic mode must never expose that tenant.
    known_token = "known-test-legacy-token"
    with db.Session() as s:
        s.get(db.Workspace, tenant).token_hash = digest(known_token)
        s.commit()
    viewer_token = scoped_token(tenant, "viewer")
    monkeypatch.delenv("ARGUS_PRODUCTION", raising=False)
    monkeypatch.setenv("ARGUS_PUBLIC_DEMO", "1")
    for token in (known_token, viewer_token):
        response = client.get("/v1/auth/me", headers={"Authorization": "Bearer " + token})
        assert response.status_code == 403


def test_browser_pkce_exchange_requires_private_config_and_verifies_subject(enterprise, monkeypatch):
    from argus import browser_auth
    import httpx

    client, headers = enterprise
    path = "/v1/auth/browser"
    assert client.get(path + "/config").json() == {"enabled": False}
    for name, value in {
        "ARGUS_BROWSER_OIDC_CLIENT_ID": "public-client",
        "ARGUS_BROWSER_OIDC_AUTHORIZATION_URL": "https://identity.example.test/authorize",
        "ARGUS_BROWSER_OIDC_TOKEN_URL": "https://identity.example.test/token",
        "ARGUS_BROWSER_OIDC_REDIRECT_URI": "https://console.example.test/console",
        "ARGUS_BROWSER_OIDC_SCOPE": "openid profile argus-api",
    }.items():
        monkeypatch.setenv(name, value)
    cfg = client.get(path + "/config")
    assert cfg.status_code == 200 and cfg.json()["enabled"] is True and "token_url" not in cfg.json()
    assert cfg.headers["Cache-Control"] == "no-store"
    token = headers("alice")["Authorization"].removeprefix("Bearer ")
    calls = []

    class Provider:
        def __init__(self, **kwargs):
            assert kwargs["follow_redirects"] is False and kwargs["trust_env"] is False

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, data, headers):
            calls.append(data)
            assert url == "https://identity.example.test/token"
            assert data["grant_type"] == "authorization_code" and data["client_id"] == "public-client"
            assert data["redirect_uri"] == "https://console.example.test/console" and data["code_verifier"] == "a" * 43
            return httpx.Response(
                200,
                request=httpx.Request("POST", url),
                json={
                    "token_type": "Bearer",
                    "access_token": token,
                    "refresh_token": "not-returned",
                    "id_token": "not-returned",
                },
            )

    monkeypatch.setattr(browser_auth.httpx, "Client", Provider)
    assert client.post(path + "/exchange", json={"code": "test", "verifier": "short"}).status_code == 422
    assert calls == []
    res = client.post(path + "/exchange", json={"code": "one-time-code", "verifier": "a" * 43})
    assert res.status_code == 200 and res.json() == {"access_token": token}
    assert res.headers["Cache-Control"] == "no-store"
    assert (
        client.get("/v1/enterprise/me", headers={"Authorization": "Bearer " + res.json()["access_token"]}).json()[
            "subject"
        ]
        == "alice"
    )
    token = "not-a-verified-access-token"
    assert client.post(path + "/exchange", json={"code": "bad-token", "verifier": "a" * 43}).status_code == 401
    monkeypatch.setenv("ARGUS_BROWSER_OIDC_TOKEN_URL", "https://other.example.test/token")
    assert client.get(path + "/config").status_code == 503
    monkeypatch.setenv("ARGUS_PUBLIC_DEMO", "1")
    assert client.get(path + "/config").status_code == 403


def test_private_declared_topology_is_not_runtime_evidence(enterprise):
    client, headers = enterprise
    first = organization(client, headers, "alice", "First")
    second = organization(client, headers, "other-owner", "Other")
    ws, other_ws = first["workspaces"][0]["id"], second["workspaces"][0]["id"]
    invited = invite(client, headers, first["id"], "alice", "viewer", "viewer")
    assert accept(client, headers, "viewer", invited["token"]).status_code == 200
    path = "/v1/monitor/topology/declared"
    graph = {
        "nodes": [
            {"namespace": "prod", "service": "app", "kind": "application"},
            {"namespace": "prod", "service": "db", "kind": "database"},
        ],
        "edges": [{"source": "prod/app", "target": "prod/db", "relation": "stores"}],
    }
    assert client.post(path, headers=headers("viewer", ws), json=graph).status_code == 403
    result = client.post(path, headers=headers("alice", ws), json=graph)
    assert result.status_code == 200 and result.json()["provenance"] == "operator-declared"
    assert client.get(path, headers=headers("viewer", ws)).json()["edges"] == graph["edges"]
    assert client.get(path, headers=headers("other-owner", other_ws)).json()["edges"] == []
    assert client.get(path, headers=headers("other-owner", ws)).status_code == 403
    assert client.get("/v1/monitor/signals", headers=headers("alice", ws)).json() == []
    invalid = {**graph, "edges": [{"source": "prod/app", "target": "prod/unconfigured", "relation": "calls"}]}
    assert client.post(path, headers=headers("alice", ws), json=invalid).status_code == 422
    assert client.get(path, headers=headers("alice", ws)).json()["edges"] == graph["edges"]
    assert client.get("/v1/audit/verify", headers=headers("alice", ws)).json()["valid"]


@pytest.mark.parametrize("enterprise", ["restricted"], indirect=True)
def test_restricted_customer_login_roles_and_disconnect(enterprise):
    from argus import restricted_metrics as rm

    client, headers = enterprise
    body = {"name": "Restricted monitoring", "workspace_name": "Numeric metrics", "environment": "production"}
    assert client.post("/v1/enterprise/organizations", headers=headers("alice", acr="1"), json=body).status_code == 403
    created = client.post("/v1/enterprise/organizations", headers=headers("alice"), json=body)
    assert created.status_code == 201, created.text
    org = created.json()
    oid, workspace = org["id"], org["workspaces"][0]["id"]
    assert client.post("/v1/enterprise/organizations", headers=headers("other-owner"), json=body).status_code == 409
    endpoint = f"/v1/enterprise/organizations/{oid}/invitations"
    assert (
        client.post(endpoint, headers=headers("alice"), json={"subject": "approved", "role": "approver"}).status_code
        == 422
    )
    assert (
        client.post(endpoint, headers=headers("stranger"), json={"subject": "visitor", "role": "viewer"}).status_code
        == 403
    )
    invited = client.post(endpoint, headers=headers("alice"), json={"subject": "viewer", "role": "viewer"})
    assert invited.status_code == 201
    assert invited.headers["cache-control"] == "no-store"
    token = invited.json()["token"]
    assert accept(client, headers, "imposter", token).status_code == 403
    assert (
        client.post(
            "/v1/enterprise/invitations/accept", headers=headers("viewer", acr="1"), json={"token": token}
        ).status_code
        == 403
    )
    assert accept(client, headers, "viewer", token).status_code == 200
    assert accept(client, headers, "viewer", token).status_code == 403
    viewer_headers = headers("viewer", workspace)
    assert client.get("/v1/auth/me", headers=viewer_headers).json()["role"] == "viewer"
    assert client.get("/v1/monitor/services", headers=viewer_headers).status_code == 200
    assert (
        client.post(
            "/v1/infrastructure/connectors",
            headers=viewer_headers,
            json={"name": rm.CONNECTOR_NAME, "environment": rm.NAMESPACE},
        ).status_code
        == 403
    )
    assert client.post(endpoint, headers=viewer_headers, json={"subject": "other", "role": "viewer"}).status_code == 403
    operator = invite(client, headers, oid, "alice", "operator", "operator")
    assert accept(client, headers, "operator", operator["token"]).status_code == 200
    assert client.get("/v1/auth/me", headers=headers("operator", workspace)).json()["role"] == "operator"
    assert (
        client.post(endpoint, headers=headers("operator"), json={"subject": "other", "role": "viewer"}).status_code
        == 403
    )
    members = client.get(f"/v1/enterprise/organizations/{oid}/members", headers=headers("alice")).json()
    viewer = next(m for m in members if m["subject"] == "viewer")
    assert (
        client.delete(
            f"/v1/enterprise/organizations/{oid}/members/{viewer['id']}", headers=headers("alice")
        ).status_code
        == 204
    )
    assert client.get("/v1/auth/me", headers=viewer_headers).status_code == 403
    pending = invite(client, headers, oid, "alice", "pending", "viewer")
    rm.assert_clean()
    assert rm.disconnect(workspace, confirm=True)["disconnected"]
    assert client.get("/v1/auth/me", headers=headers("operator", workspace)).status_code == 403
    assert accept(client, headers, "pending", pending["token"]).status_code == 403
    assert client.get("/v1/auth/me", headers=headers("alice", workspace)).status_code == 200
    assert client.post(endpoint, headers=headers("alice"), json={"subject": "new", "role": "viewer"}).status_code == 403
    assert db.verify_audit(workspace)["valid"]


def test_observed_topology_uses_targeted_tenant_evidence(enterprise):
    client, headers = enterprise
    first = organization(client, headers, "alice", "First")
    second = organization(client, headers, "other-owner", "Other")
    ws, other_ws = first["workspaces"][0]["id"], second["workspaces"][0]["id"]
    now = db.now()
    trace = "a" * 32
    parent, child, absent = "b" * 16, "c" * 16, "d" * 16
    with db.Session() as session:
        for tenant, service in [(ws, "web"), (ws, "api"), (ws, "metrics-only"), (other_ws, "hidden")]:
            session.add(db.MonitoredService(tenant=tenant, namespace="prod", name=service, last_seen=now))

        def add(tenant, service, id_, source, kind, observed, payload):
            session.add(
                db.ExternalSignal(
                    tenant=tenant,
                    namespace="prod",
                    service=service,
                    external_id=id_,
                    source=source,
                    kind=kind,
                    observed=observed,
                    payload=payload,
                )
            )

        add(
            ws,
            "web",
            "parent",
            "opentelemetry",
            "trace",
            now - 600,
            {"trace_id": trace, "span_id": parent, "name": "raw content"},
        )
        add(
            ws,
            "api",
            "child",
            "opentelemetry",
            "trace",
            now - 599,
            {"trace_id": trace, "span_id": child, "parent_span_id": parent, "status": "ERROR"},
        )
        add(
            ws,
            "api",
            "orphan",
            "opentelemetry",
            "trace",
            now - 598,
            {"trace_id": trace, "span_id": "e" * 16, "parent_span_id": absent},
        )
        add(other_ws, "hidden", "foreign", "opentelemetry", "trace", now - 601, {"trace_id": trace, "span_id": absent})
        for i in range(101):
            add(ws, "metrics-only", f"metric-{i}", "prometheus", "window", now - i, {"requests": 1})
        session.commit()
    path = "/v1/monitor/topology/observed"
    response = client.get(path, headers=headers("alice", ws))
    assert response.status_code == 200, response.text
    graph = response.json()
    assert graph["trace_count"] == 3
    assert graph["unmatched_parents"] == 1
    assert graph["edges"] == [
        {"source": "prod/web", "target": "prod/api", "last_seen": now - 599, "linked_spans": 1, "error_links": 1}
    ]
    assert {n["service"] for n in graph["nodes"]} == {"web", "api", "metrics-only"}
    metric_node = next(n for n in graph["nodes"] if n["service"] == "metrics-only")
    assert metric_node["trace_count"] == 0
    assert metric_node["evidence"] == [{"source": "prometheus", "kind": "window", "last_seen": now}]
    assert "raw content" not in response.text and trace not in response.text and "hidden" not in response.text
    assert client.get(path, headers=headers("other-owner", ws)).status_code == 403


@pytest.mark.parametrize("enterprise", ["restricted"], indirect=True)
def test_observed_topology_is_read_only_in_restricted_profile(enterprise):
    client, headers = enterprise
    result = client.post(
        "/v1/enterprise/organizations",
        headers=headers("alice"),
        json={"name": "Restricted monitoring", "workspace_name": "Numeric metrics", "environment": "production"},
    )
    assert result.status_code == 201
    ws = result.json()["workspaces"][0]["id"]
    path = "/v1/monitor/topology/observed"
    response = client.get(path, headers=headers("alice", ws))
    assert response.status_code == 200
    assert response.json()["nodes"] == []
    assert response.json()["dependencies"] == "unknown"
    assert response.headers["cache-control"] == "no-store"
    assert client.get(path, headers=headers("other-owner", ws)).status_code == 403
    declared = "/v1/monitor/topology/declared"
    assert client.get(declared, headers=headers("alice", ws)).status_code == 403
    assert client.post(declared, headers=headers("alice", ws), json={"nodes": [], "edges": []}).status_code == 403
    # Real API ingestion and authorized read, not a mocked graph.
    connector = client.post("/v1/infrastructure/connectors", headers=headers("alice", ws),
                            json={"name": "metrics-collector", "environment": "metrics-pilot"})
    assert connector.status_code == 201, connector.text
    token = connector.json()["token"]
    now = db.now()
    fixture = {"source": "cloudwatch", "kind": "inventory", "namespace": "metrics-pilot",
               "service": "resource-01", "external_id": "a" * 64, "observed": now,
               "payload": {"resource_type": "ecs", "metrics": {"CPUUtilization": 12, "MemoryUtilization": 25}, "missing": []}}
    ingest = client.post("/v1/monitor/ingest", headers={"Authorization": "Bearer " + token},
                         json={"signals": [fixture]})
    assert ingest.status_code == 200, ingest.text
    result = client.get(path, headers=headers("alice", ws))
    graph = result.json()
    assert graph["nodes"][0]["service"] == "resource-01"
    assert graph["edges"] == []
    assert "trace_count" not in result.text and fixture["external_id"] not in result.text
    assert "CPUUtilization" not in result.text



def test_observed_topology_marks_ambiguous_and_bounded_evidence(enterprise, monkeypatch):
    from argus import declared_topology

    client, headers = enterprise
    org = organization(client, headers, "alice", "First")
    ws = org["workspaces"][0]["id"]
    now = db.now()
    monkeypatch.setattr(declared_topology, "TRACE_LIMIT", 4)
    with db.Session() as session:
        for service in ("web", "api", "other"):
            session.add(db.MonitoredService(tenant=ws, namespace="prod", name=service, last_seen=now))
        for i, (service, span, parent, observed) in enumerate(
            [
                ("web", "b" * 16, None, now - 4),
                ("other", "b" * 16, None, now - 3),
                ("api", "c" * 16, "b" * 16, now - 2),
                ("api", "invalid", None, now - 1),
                ("other", "e" * 16, None, now - 5),
                ("web", "f" * 16, None, now - 90000),
            ]
        ):
            session.add(
                db.ExternalSignal(
                    tenant=ws,
                    namespace="prod",
                    service=service,
                    external_id=f"sample-{i}",
                    source="opentelemetry",
                    kind="trace",
                    observed=observed,
                    payload={"trace_id": "a" * 32, "span_id": span, "parent_span_id": parent},
                )
            )
        session.commit()
    graph = client.get("/v1/monitor/topology/observed", headers=headers("alice", ws)).json()
    assert graph["traces_truncated"]
    assert graph["trace_count"] == 4
    assert graph["ambiguous_span_ids"] == 1
    assert graph["unmatched_parents"] == 1
    assert graph["invalid_spans"] == 1
    assert graph["edges"] == []
