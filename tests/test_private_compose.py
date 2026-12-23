"""Offline checks for the private single-host Compose kit."""

from pathlib import Path
import secrets

import pytest

from scripts import private_compose as private


def sample():
    return {
        **{name: secrets.token_hex(32) for name in private.SECRETS},
        "ARGUS_INSTANCE_ID": "fixture-private",
        "ARGUS_OIDC_ISSUER": "https://idp.invalid/issuer",
        "ARGUS_OIDC_JWKS_URL": "https://idp.invalid/jwks",
        "ARGUS_OIDC_AUDIENCE": "argus-private-api",
        "ARGUS_OIDC_ORG_CREATORS": '["verified-test-owner"]',
    }


def write_config(path: Path, config):
    path.write_text("".join(f"{name}='{value}'\n" for name, value in config.items()))
    path.chmod(0o600)
    return path


def test_private_valid_config_and_owner_permissions(tmp_path):
    config = sample()
    env = write_config(tmp_path / "private.env", config)
    assert private.read_config(env) == config
    assert private.validate(config) is False
    env.chmod(0o644)
    with pytest.raises(ValueError, match="mode 0600"):
        private.read_config(env)


def test_weak_duplicate_and_unapproved_settings(tmp_path):
    config = sample()
    config["ARGUS_AUDIT_KEY"] = config["ARGUS_PRIVATE_DB_PASSWORD"]
    with pytest.raises(ValueError, match="distinct"):
        private.validate(config)
    config["ARGUS_AUDIT_KEY"] = "a" * 64
    with pytest.raises(ValueError, match="hexadecimal"):
        private.validate(config)
    config = sample()
    config["ARGUS_PRODUCTION"] = "0"
    with pytest.raises(ValueError, match="unrecognized"):
        private.read_config(write_config(tmp_path / "private.env", config))


def test_oidc_exact_provisioning_and_browser_signin_contract():
    config = sample()
    config["ARGUS_OIDC_ORG_CREATORS"] = "[]"
    with pytest.raises(ValueError, match="verified OIDC subjects"):
        private.validate(config)
    config = sample()
    config["ARGUS_OIDC_ISSUER"] = "http://idp.invalid"
    with pytest.raises(ValueError, match="trusted HTTPS"):
        private.validate(config)
    config = sample()
    config["ARGUS_BROWSER_OIDC_CLIENT_ID"] = "fixture-ui"
    with pytest.raises(ValueError, match="configured together"):
        private.validate(config)
    config.update(
        {
            "ARGUS_BROWSER_OIDC_AUTHORIZATION_URL": "https://idp.invalid/authorize",
            "ARGUS_BROWSER_OIDC_TOKEN_URL": "https://idp.invalid/token",
            "ARGUS_BROWSER_OIDC_REDIRECT_URI": "https://approved-private.invalid/console",
            "ARGUS_BROWSER_OIDC_SCOPE": "openid profile",
        }
    )
    assert private.validate(config)
    config["ARGUS_BROWSER_OIDC_REDIRECT_URI"] = "https://approved-private.invalid/*"
    with pytest.raises(ValueError, match="exact path"):
        private.validate(config)


def test_shell_overrides_ignored(monkeypatch):
    monkeypatch.setenv("ARGUS_PRODUCTION", "0")
    monkeypatch.setenv("ARGUS_PRIVATE_DB_PASSWORD", "unexpected")
    monkeypatch.setenv("COMPOSE_FILE", "unexpected")
    env = private.compose_environment()
    assert "ARGUS_PRODUCTION" not in env
    assert "ARGUS_PRIVATE_DB_PASSWORD" not in env
    assert "COMPOSE_FILE" not in env
