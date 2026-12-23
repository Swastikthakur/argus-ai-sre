"""Local OIDC provisioning and strict signed authentication claims."""

from types import SimpleNamespace
import shutil
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException

from argus import identity
from scripts import local_oidc_tls, prepare_local_argus, private_compose


@pytest.mark.skipif(shutil.which("openssl") is None, reason="OpenSSL unavailable")
def test_prepare_is_idempotent_and_mfa_gate_cannot_be_omitted(tmp_path):
    target = tmp_path / "new-private"
    prepare_local_argus.prepare(target)
    cfg = private_compose.read_config(target / "private.env")
    assert private_compose.validate(cfg, local_oidc=True, bootstrap=True, allow_unenrolled=True)
    assert cfg["ARGUS_OIDC_ORG_CREATORS"] == "[]"
    for name in ("ca.key", "server.key"):
        assert (target / "tls" / name).stat().st_mode & 0o077 == 0
    before = (target / "private.env").read_bytes()
    prepare_local_argus.prepare(target)
    assert (target / "private.env").read_bytes() == before
    with pytest.raises(ValueError, match="--local-oidc"):
        private_compose.validate(cfg)
    with pytest.raises(ValueError, match="Remove temporary"):
        private_compose.validate(cfg, local_oidc=True)
    cfg["ARGUS_LOCAL_OIDC_BOOTSTRAP_USER"] = cfg["ARGUS_LOCAL_OIDC_BOOTSTRAP_PASSWORD"] = ""
    with pytest.raises(ValueError, match="verified OIDC subjects"):
        private_compose.validate(cfg, local_oidc=True)
    cfg["ARGUS_OIDC_ORG_CREATORS"] = '["actual-fixture-subject"]'
    assert private_compose.validate(cfg, local_oidc=True)
    cfg["ARGUS_BROWSER_OIDC_REDIRECT_URI"] = "https://other.test/console"
    with pytest.raises(ValueError, match="fixed loopback"):
        private_compose.validate(cfg, local_oidc=True)
    with pytest.raises(FileExistsError):
        local_oidc_tls.create(target / "tls")


def test_signed_oidc_mfa_and_access_type_required_when_configured(monkeypatch):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    for name, value in {
        "ARGUS_OIDC_ISSUER": "https://id.argus.test/realms/argus",
        "ARGUS_OIDC_AUDIENCE": "argus-private-api",
        "ARGUS_OIDC_JWKS_URL": "https://id.argus.test/realms/argus/protocol/openid-connect/certs",
        "ARGUS_OIDC_ORG_CREATORS": "[]",
        "ARGUS_OIDC_SUBJECTS": "{}",
        "ARGUS_OIDC_REQUIRED_ACR": "2",
        "ARGUS_OIDC_REQUIRED_TOKEN_TYPE": "Bearer",
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(
        identity,
        "jwks",
        lambda _: SimpleNamespace(get_signing_key_from_jwt=lambda _: SimpleNamespace(key=private.public_key())),
    )

    def token(**extra):
        return jwt.encode(
            {
                "iss": "https://id.argus.test/realms/argus",
                "aud": "argus-private-api",
                "sub": "fixture-owner",
                "exp": int(time.time()) + 60,
                **extra,
            },
            private,
            algorithm="RS256",
        )

    assert identity.verified_subject(token(acr="2", typ="Bearer")) == "fixture-owner"
    with pytest.raises(HTTPException) as denied:
        identity.verified_subject(token(acr="1", typ="Bearer"))
    assert denied.value.status_code == 403
    with pytest.raises(HTTPException) as denied:
        identity.verified_subject(token(typ="Bearer"))
    assert denied.value.status_code == 403
    with pytest.raises(HTTPException) as denied:
        identity.verified_subject(token(acr="2", typ="ID"))
    assert denied.value.status_code == 401
    # Existing generic corporate IdP configuration remains unchanged.
    monkeypatch.delenv("ARGUS_OIDC_REQUIRED_ACR")
    monkeypatch.delenv("ARGUS_OIDC_REQUIRED_TOKEN_TYPE")
    assert identity.verified_subject(token()) == "fixture-owner"


def test_realm_import_is_disabled_no_users_or_static_acr():
    """Non-secret import only; actual step-up flow is intentionally manual."""
    import json
    from pathlib import Path

    template = json.loads(
        (Path(__file__).resolve().parents[1] / "infrastructure/identity/argus-realm.json").read_text()
    )
    assert template["realm"] == "argus" and template["users"] == []
    assert template["sslRequired"] == "all"
    assert template["registrationAllowed"] is False and template["resetPasswordAllowed"] is False
    assert template["defaultSignatureAlgorithm"] == "RS256" and template["accessTokenLifespan"] == 300
    assert json.loads(template["attributes"]["acr.loa.map"]) == {"1": 1, "2": 2}
    (client,) = template["clients"]
    assert client["enabled"] is False and client["publicClient"] is True
    assert client["redirectUris"] == ["${ARGUS_LOCAL_APP_ORIGIN}/console"]
    assert client["webOrigins"] == ["${ARGUS_LOCAL_APP_ORIGIN}"]
    assert client["standardFlowEnabled"] is True
    for flag in ("implicitFlowEnabled", "directAccessGrantsEnabled", "serviceAccountsEnabled"):
        assert client[flag] is False
    assert "secret" not in client and "offline_access" not in (
        client["defaultClientScopes"] + client["optionalClientScopes"]
    )
    assert {"basic", "acr"} <= set(client["defaultClientScopes"])
    assert client["attributes"]["pkce.code.challenge.method"] == "S256"
    assert client["attributes"]["minimum.acr.value"] == "2"
    assert client["attributes"]["default.acr.values"] == "2"
    assert len(client["protocolMappers"]) == 1
    mapper = client["protocolMappers"][0]
    assert mapper["protocolMapper"] == "oidc-audience-mapper"
    assert mapper["config"] == {
        "included.custom.audience": "argus-private-api",
        "access.token.claim": "true",
        "id.token.claim": "false",
    }
    assert "authenticationFlows" not in template  # Never assert an unverified LoA2 flow.


def test_local_port_configuration_is_exact_and_isolated(tmp_path):
    """Native Mac uses 8443; Linux default and generic corporate HTTPS remain 443."""
    from scripts import private_compose as private
    from scripts import prepare_local_argus as prepare

    directory = tmp_path / "alternate-local-port"
    prepare.prepare(directory, https_port=8443)
    config = private.read_config(directory / "private.env")
    assert private.validate(config, local_oidc=True, bootstrap=True, allow_unenrolled=True)
    assert config["ARGUS_OIDC_ISSUER"] == "https://id.argus.test:8443/realms/argus"
    assert config["ARGUS_BROWSER_OIDC_REDIRECT_URI"] == "https://app.argus.test:8443/console"
    derived = private.compose_environment(config, True)
    assert derived["ARGUS_LOCAL_HTTPS_PORT"] == "8443"
    assert derived["ARGUS_LOCAL_IDP_ORIGIN"] == "https://id.argus.test:8443"
    assert derived["ARGUS_LOCAL_APP_HOST"] == "app.argus.test:8443"
    assert private.local_origin_settings({})[-1] == "https://app.argus.test"
    invalid = dict(config, ARGUS_LOCAL_HTTPS_PORT="9999")
    with pytest.raises(ValueError, match="443 or 8443"):
        private.validate(invalid, local_oidc=True, allow_unenrolled=True)
    invalid = dict(config, ARGUS_BROWSER_OIDC_REDIRECT_URI="https://app.argus.test/console")
    with pytest.raises(ValueError, match="approved port"):
        private.validate(invalid, local_oidc=True, allow_unenrolled=True)
    with pytest.raises(ValueError, match="approved port"):
        private.endpoint("https://corporate.example.test:8443", "issuer")
    with pytest.raises(ValueError, match="different HTTPS port"):
        prepare.prepare(directory, https_port=443)


def test_bootstrap_environment_is_only_in_temporary_overlay():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    normal = (root / "compose.local-oidc.yaml").read_text()
    temporary = (root / "compose.local-oidc.bootstrap.yaml").read_text()
    for key, source in (
        ("KC_BOOTSTRAP_ADMIN_USERNAME", "ARGUS_LOCAL_OIDC_BOOTSTRAP_USER"),
        ("KC_BOOTSTRAP_ADMIN_PASSWORD", "ARGUS_LOCAL_OIDC_BOOTSTRAP_PASSWORD"),
    ):
        assert key not in normal
        assert f"{key}: ${{{source}:?required}}" in temporary


@pytest.mark.skipif(shutil.which("openssl") is None, reason="OpenSSL unavailable")
def test_restricted_metrics_requires_private_oidc_without_models_or_audit(tmp_path):
    target = tmp_path / "metrics-private"
    prepare_local_argus.prepare(target, https_port=8443)
    config = private_compose.read_config(target / "private.env")
    assert private_compose.validate(
        config, local_oidc=True, restricted_metrics=True, bootstrap=True, allow_unenrolled=True
    )
    with pytest.raises(ValueError, match="Restricted metrics"):
        private_compose.validate(config, restricted_metrics=True)
    with pytest.raises(ValueError, match="Restricted metrics"):
        private_compose.validate(config, local_oidc=True, local_model=True, restricted_metrics=True)
    with pytest.raises(ValueError, match="Restricted metrics"):
        private_compose.validate(
            dict(config, ARGUS_AUDIT_HEAD_ENDPOINT="https://fixture.invalid"), local_oidc=True, restricted_metrics=True
        )
