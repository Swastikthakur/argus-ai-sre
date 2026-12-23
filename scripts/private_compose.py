"""Validate/run the private Compose stack without printing credentials.

Validation is offline and does not provision anything. Docker actions happen only
when the caller explicitly selects config/up/status/down.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = {
    "ARGUS_PRIVATE_DB_ADMIN_PASSWORD",
    "ARGUS_PRIVATE_DB_PASSWORD",
    "ARGUS_PRIVATE_REDIS_PASSWORD",
    "ARGUS_INTERNAL_KEY",
    "ARGUS_AUDIT_KEY",
    "ARGUS_INSTANCE_ID",
    "ARGUS_OIDC_ISSUER",
    "ARGUS_OIDC_AUDIENCE",
    "ARGUS_OIDC_JWKS_URL",
    "ARGUS_OIDC_ORG_CREATORS",
}
BROWSER = {
    "ARGUS_BROWSER_OIDC_CLIENT_ID",
    "ARGUS_BROWSER_OIDC_AUTHORIZATION_URL",
    "ARGUS_BROWSER_OIDC_TOKEN_URL",
    "ARGUS_BROWSER_OIDC_REDIRECT_URI",
}
ANCHOR = {"ARGUS_AUDIT_HEAD_ENDPOINT", "ARGUS_AUDIT_HEAD_TOKEN"}
LOCAL_SECRETS = {"ARGUS_LOCAL_OIDC_DB_ADMIN_PASSWORD", "ARGUS_LOCAL_OIDC_DB_PASSWORD"}
LOCAL_REQUIRED = LOCAL_SECRETS | {
    "ARGUS_LOCAL_OIDC_IMAGE",
    "ARGUS_LOCAL_TLS_PROXY_IMAGE",
    "ARGUS_LOCAL_TLS_CERT_FILE",
    "ARGUS_LOCAL_TLS_KEY_FILE",
    "ARGUS_LOCAL_TLS_CA_FILE",
}
LOCAL_OPTIONAL = {"ARGUS_LOCAL_OIDC_BOOTSTRAP_USER", "ARGUS_LOCAL_OIDC_BOOTSTRAP_PASSWORD", "ARGUS_LOCAL_HTTPS_PORT"}
ALLOWED = (
    REQUIRED
    | BROWSER
    | ANCHOR
    | LOCAL_REQUIRED
    | LOCAL_OPTIONAL
    | {"ARGUS_BROWSER_OIDC_SCOPE", "ARGUS_LOCAL_MODEL_RELAY_TOKEN"}
)
SECRETS = {
    "ARGUS_PRIVATE_DB_ADMIN_PASSWORD",
    "ARGUS_PRIVATE_DB_PASSWORD",
    "ARGUS_PRIVATE_REDIS_PASSWORD",
    "ARGUS_INTERNAL_KEY",
    "ARGUS_AUDIT_KEY",
}


def read_config(path: Path):
    if path.is_symlink():
        raise ValueError("Use a regular secret file, not a symbolic link")
    resolved = path.resolve(strict=True)
    if resolved.is_relative_to(ROOT):
        raise ValueError("Keep the runtime secret file outside the repository")
    mode = resolved.stat().st_mode
    if not stat.S_ISREG(mode) or mode & 0o077:
        raise ValueError("Runtime configuration must be a regular file with mode 0600 or more restrictive")
    if resolved.stat().st_uid != os.getuid():
        raise ValueError("Runtime configuration must be owned by the invoking user")
    if resolved.stat().st_size > 16384:
        raise ValueError("Runtime configuration is unexpectedly large")
    result = {}
    for line_no, raw in enumerate(resolved.read_text().splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep or key not in ALLOWED or key in result:
            raise ValueError(f"Invalid, unrecognized or duplicate configuration key on line {line_no}")
        if value.startswith("'") and value.endswith("'"):
            value = value[1:-1]
            if "'" in value or "\\" in value:
                raise ValueError(f"Unsupported quoting on line {line_no}")
        elif re.search(r"[\s$\x22\x27#\\]", value):
            raise ValueError(f"Use single-quoted literal values on line {line_no}")
        if any(ord(c) < 32 for c in value):
            raise ValueError(f"Unsupported control character on line {line_no}")
        result[key] = value
    missing = sorted(key for key in REQUIRED if not result.get(key))
    if missing:
        raise ValueError("Missing required settings: " + ", ".join(missing))
    return result


def endpoint(value, name, allowed_ports=(None, 443)):
    try:
        parsed = urlsplit(value)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.port not in allowed_ports
        ):
            raise ValueError
    except ValueError:
        raise ValueError(name + " must be a trusted HTTPS endpoint on an approved port") from None
    return parsed


def local_origin_settings(config):
    """Only the independently tested default and native-Mac HTTPS ports."""
    raw = config.get("ARGUS_LOCAL_HTTPS_PORT", "443")
    if raw not in ("443", "8443"):
        raise ValueError("Local HTTPS port must be 443 or 8443")
    port = int(raw)
    suffix = "" if port == 443 else f":{port}"
    id_host = "id.argus.test" + suffix
    app_host = "app.argus.test" + suffix
    return port, id_host, app_host, "https://" + id_host, "https://" + app_host


def validate(
    config, *, local_oidc=False, bootstrap=False, allow_unenrolled=False, local_model=False, restricted_metrics=False
):
    if restricted_metrics and (not local_oidc or local_model or any(config.get(k) for k in ANCHOR)):
        raise ValueError(
            "Restricted metrics require separate private local identity and no model or external audit destination"
        )
    if local_model and (not local_oidc or bootstrap):
        raise ValueError("Local model requires enrolled local identity, never bootstrap")
    if bool(config.get("ARGUS_LOCAL_MODEL_RELAY_TOKEN")) != local_model:
        raise ValueError("Local model bearer secret requires explicit --local-model opt-in")
    local_keys = (LOCAL_REQUIRED | LOCAL_OPTIONAL) & set(config)
    if local_keys and not local_oidc:
        raise ValueError("Local identity configuration requires --local-oidc; no fallback to generic authentication")
    if local_oidc:
        missing = sorted(name for name in LOCAL_REQUIRED if not config.get(name))
        if missing:
            raise ValueError("Missing local identity settings: " + ", ".join(missing))
    elif bootstrap:
        raise ValueError("The bootstrap action requires --local-oidc")

    secret_names = SECRETS | ({"ARGUS_AUDIT_HEAD_TOKEN"} if config.get("ARGUS_AUDIT_HEAD_TOKEN") else set())
    if local_oidc:
        secret_names |= LOCAL_SECRETS
        temporary_user = config.get("ARGUS_LOCAL_OIDC_BOOTSTRAP_USER", "")
        temporary_password = config.get("ARGUS_LOCAL_OIDC_BOOTSTRAP_PASSWORD", "")
        if bool(temporary_user) != bool(temporary_password):
            raise ValueError("Bootstrap user and password must be provided or removed together")
        if temporary_password:
            secret_names.add("ARGUS_LOCAL_OIDC_BOOTSTRAP_PASSWORD")
        if bootstrap and not temporary_password:
            raise ValueError("Bootstrap requires the one-time temporary admin credential")
        if not (bootstrap or allow_unenrolled) and temporary_password:
            raise ValueError("Remove temporary bootstrap credentials before starting the ARGUS application")
    if local_model:
        secret_names.add("ARGUS_LOCAL_MODEL_RELAY_TOKEN")
    all_secrets = []
    for name in sorted(secret_names):
        value = config.get(name, "")
        # Hex encoding avoids password URI interpolation and shell escaping.
        if not re.fullmatch(r"[0-9A-Fa-f]{64}", value) or len(set(value.lower())) < 8:
            raise ValueError(name + " must be an independently generated 64-character hexadecimal value")
        all_secrets.append(value.lower())
    if len(set(all_secrets)) != len(all_secrets):
        raise ValueError("Every database, Redis, internal and audit secret must be distinct")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{7,63}", config["ARGUS_INSTANCE_ID"]):
        raise ValueError("ARGUS_INSTANCE_ID must be a unique, non-identifying 8–64 character identifier")
    port = local_origin_settings(config)[0] if local_oidc else 443
    approved_ports = (None, 443) if port == 443 else (port,)
    issuer = endpoint(config["ARGUS_OIDC_ISSUER"], "ARGUS_OIDC_ISSUER", approved_ports)
    endpoint(config["ARGUS_OIDC_JWKS_URL"], "ARGUS_OIDC_JWKS_URL", approved_ports)
    if not config["ARGUS_OIDC_AUDIENCE"].strip():
        raise ValueError("Set ARGUS_OIDC_AUDIENCE to the issuer-provisioned API audience")
    try:
        creators = json.loads(config["ARGUS_OIDC_ORG_CREATORS"])
        if (
            not isinstance(creators, list)
            or not ((0 if local_oidc and allow_unenrolled else 1) <= len(creators) <= 20)
            or any(not isinstance(subject, str) or not subject.strip() or len(subject) > 255 for subject in creators)
            or len(set(creators)) != len(creators)
        ):
            raise ValueError
    except (ValueError, TypeError):
        raise ValueError("ARGUS_OIDC_ORG_CREATORS must contain explicit unique verified OIDC subjects") from None

    browser_enabled = any(config.get(name) for name in BROWSER)
    if browser_enabled:
        if not all(config.get(name) for name in BROWSER):
            raise ValueError("Browser OAuth/PKCE settings must be configured together")
        for name in BROWSER - {"ARGUS_BROWSER_OIDC_CLIENT_ID", "ARGUS_BROWSER_OIDC_REDIRECT_URI"}:
            parsed = endpoint(config[name], name, approved_ports)
            if (parsed.hostname, parsed.port or 443) != (issuer.hostname, issuer.port or 443):
                raise ValueError("Browser sign-in endpoints must use the configured issuer origin")
        callback = endpoint(
            config["ARGUS_BROWSER_OIDC_REDIRECT_URI"], "ARGUS_BROWSER_OIDC_REDIRECT_URI", approved_ports
        )
        if callback.path != "/console":
            raise ValueError("Approved HTTPS browser redirect must have the exact path /console")
        scope = config.get("ARGUS_BROWSER_OIDC_SCOPE") or "openid profile"
        if "openid" not in scope.split() or "offline_access" in scope.split() or len(scope) > 200:
            raise ValueError("Browser sign-in must include openid and prohibit offline access")
    if any(config.get(name) for name in ANCHOR):
        if not all(config.get(name) for name in ANCHOR):
            raise ValueError("Audit anchor endpoint and independent secret must be configured together")
        endpoint(config["ARGUS_AUDIT_HEAD_ENDPOINT"], "ARGUS_AUDIT_HEAD_ENDPOINT")
    if local_oidc:
        _, _, _, id_origin, app_origin = local_origin_settings(config)
        expected = {
            "ARGUS_OIDC_ISSUER": id_origin + "/realms/argus",
            "ARGUS_OIDC_JWKS_URL": id_origin + "/realms/argus/protocol/openid-connect/certs",
            "ARGUS_OIDC_AUDIENCE": "argus-private-api",
            "ARGUS_BROWSER_OIDC_CLIENT_ID": "argus-console",
            "ARGUS_BROWSER_OIDC_AUTHORIZATION_URL": id_origin + "/realms/argus/protocol/openid-connect/auth",
            "ARGUS_BROWSER_OIDC_TOKEN_URL": id_origin + "/realms/argus/protocol/openid-connect/token",
            "ARGUS_BROWSER_OIDC_REDIRECT_URI": app_origin + "/console",
        }
        if any(config.get(k) != v for k, v in expected.items()):
            raise ValueError(
                "Local identity must use the fixed loopback issuer, API audience and exact browser callback"
            )
        for name in ("ARGUS_LOCAL_OIDC_IMAGE", "ARGUS_LOCAL_TLS_PROXY_IMAGE"):
            if not re.fullmatch(r"[A-Za-z0-9._/:-]+(?:@sha256:[a-f0-9]{64})?", config[name]):
                raise ValueError("Invalid image reference")
        for name in ("ARGUS_LOCAL_TLS_CA_FILE", "ARGUS_LOCAL_TLS_CERT_FILE", "ARGUS_LOCAL_TLS_KEY_FILE"):
            path = Path(config[name])
            if not path.is_absolute() or path.is_symlink():
                raise ValueError("Use absolute regular TLS file paths")
            try:
                resolved = path.resolve(strict=True)
                mode = resolved.stat().st_mode
                if (
                    resolved.is_relative_to(ROOT)
                    or not stat.S_ISREG(mode)
                    or (name.endswith("KEY_FILE") and mode & 0o077)
                ):
                    raise ValueError("Keep private TLS keys outside the repository with mode 0600")
            except OSError:
                raise ValueError("TLS material is missing") from None
    return browser_enabled


def compose_environment(config=None, local_oidc=False):
    # Do not allow inherited environment to override the reviewed secret file
    # or Compose configuration/project selection.
    env = {key: value for key, value in os.environ.items() if not key.startswith(("ARGUS_", "COMPOSE_"))}
    if local_oidc:
        port, id_host, app_host, id_origin, app_origin = local_origin_settings(config)
        # Derived nonsecret values cannot be supplied by the env file.
        env.update(
            {
                "ARGUS_LOCAL_HTTPS_PORT": str(port),
                "ARGUS_LOCAL_IDP_HOST": id_host,
                "ARGUS_LOCAL_APP_HOST": app_host,
                "ARGUS_LOCAL_IDP_ORIGIN": id_origin,
                "ARGUS_LOCAL_APP_ORIGIN": app_origin,
            }
        )
    return env


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", required=True, type=Path)
    parser.add_argument("--local-oidc", action="store_true", help="Use private local Keycloak + TLS overlay")
    parser.add_argument("--local-model", action="store_true", help="Use authenticated native local model relay")
    parser.add_argument("--restricted-metrics", action="store_true", help="Use a separate numeric-only private project")
    parser.add_argument(
        "action", choices=["check", "config", "bootstrap", "up", "status", "down"], default="check", nargs="?"
    )
    args = parser.parse_args()
    try:
        config = read_config(args.env_file)
        browser = validate(
            config,
            local_oidc=args.local_oidc,
            bootstrap=args.action == "bootstrap",
            local_model=args.local_model,
            restricted_metrics=args.restricted_metrics,
            allow_unenrolled=args.action in {"check", "config", "bootstrap", "status", "down"},
        )
        print(
            "Private runtime configuration validated offline; interactive browser sign-in "
            + ("configured" if browser else "not configured")
        )
    except (OSError, UnicodeError):
        parser.exit(2, "Cannot read runtime configuration\n")
    except ValueError as exc:
        # Validation errors are authored above and never contain input values.
        parser.exit(2, f"Configuration rejected: {exc}\n")
    if args.action == "check":
        return
    commands = {
        "config": ["config", "--quiet"],
        "up": ["up", "--build", "-d", "--wait", "--wait-timeout", "300"],
        "bootstrap": ["up", "-d", "--wait", "--wait-timeout", "300", "oidc-db", "keycloak", "local-tls"],
        "status": ["ps"],
        "down": ["down"],
    }
    base = [
        "docker",
        "compose",
        "--project-name",
        "argus-private-metrics"
        if args.restricted_metrics
        else ("argus-private-local" if args.local_oidc else "argus-private"),
        "--project-directory",
        str(ROOT),
        "--env-file",
        str(args.env_file.resolve()),
        "-f",
        str(ROOT / "compose.private.yaml"),
    ]
    if args.local_oidc:
        base += ["-f", str(ROOT / "compose.local-oidc.yaml")]
        if args.action == "bootstrap":
            base += ["-f", str(ROOT / "compose.local-oidc.bootstrap.yaml")]
    if args.local_model:
        base += ["-f", str(ROOT / "compose.local-model.yaml")]
    if args.restricted_metrics:
        base += ["-f", str(ROOT / "compose.restricted-metrics.yaml")]
    try:
        subprocess.run(
            base + ["config", "--quiet"],
            env=compose_environment(config, args.local_oidc),
            cwd=ROOT,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if args.action != "config":
            subprocess.run(
                base + commands[args.action], env=compose_environment(config, args.local_oidc), cwd=ROOT, check=True
            )
        else:
            print("Docker Compose model validated without printing secrets")
    except (OSError, subprocess.CalledProcessError):
        parser.exit(
            1, "Docker Compose action failed; investigate the Docker service locally. Do not publish its logs.\n"
        )


if __name__ == "__main__":
    main()
