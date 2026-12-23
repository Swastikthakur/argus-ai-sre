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
ALLOWED = REQUIRED | BROWSER | ANCHOR | {"ARGUS_BROWSER_OIDC_SCOPE"}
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


def endpoint(value, name):
    try:
        parsed = urlsplit(value)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.port not in (None, 443)
        ):
            raise ValueError
    except ValueError:
        raise ValueError(name + " must be a trusted HTTPS endpoint on port 443") from None
    return parsed


def validate(config):
    secret_names = SECRETS | ({"ARGUS_AUDIT_HEAD_TOKEN"} if config.get("ARGUS_AUDIT_HEAD_TOKEN") else set())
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
    issuer = endpoint(config["ARGUS_OIDC_ISSUER"], "ARGUS_OIDC_ISSUER")
    endpoint(config["ARGUS_OIDC_JWKS_URL"], "ARGUS_OIDC_JWKS_URL")
    if not config["ARGUS_OIDC_AUDIENCE"].strip():
        raise ValueError("Set ARGUS_OIDC_AUDIENCE to the issuer-provisioned API audience")
    try:
        creators = json.loads(config["ARGUS_OIDC_ORG_CREATORS"])
        if (
            not isinstance(creators, list)
            or not (1 <= len(creators) <= 20)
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
            parsed = endpoint(config[name], name)
            if (parsed.hostname, parsed.port or 443) != (issuer.hostname, issuer.port or 443):
                raise ValueError("Browser sign-in endpoints must use the configured issuer origin")
        callback = endpoint(config["ARGUS_BROWSER_OIDC_REDIRECT_URI"], "ARGUS_BROWSER_OIDC_REDIRECT_URI")
        if callback.path != "/console":
            raise ValueError("Approved HTTPS browser redirect must have the exact path /console")
        scope = config.get("ARGUS_BROWSER_OIDC_SCOPE") or "openid profile"
        if "openid" not in scope.split() or "offline_access" in scope.split() or len(scope) > 200:
            raise ValueError("Browser sign-in must include openid and prohibit offline access")
    if any(config.get(name) for name in ANCHOR):
        if not all(config.get(name) for name in ANCHOR):
            raise ValueError("Audit anchor endpoint and independent secret must be configured together")
        endpoint(config["ARGUS_AUDIT_HEAD_ENDPOINT"], "ARGUS_AUDIT_HEAD_ENDPOINT")
    return browser_enabled


def compose_environment():
    # Do not allow inherited environment to override the reviewed secret file
    # or Compose configuration/project selection.
    return {key: value for key, value in os.environ.items() if not key.startswith(("ARGUS_", "COMPOSE_"))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", required=True, type=Path)
    parser.add_argument("action", choices=["check", "config", "up", "status", "down"], default="check", nargs="?")
    args = parser.parse_args()
    try:
        config = read_config(args.env_file)
        browser = validate(config)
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
        "status": ["ps"],
        "down": ["down"],
    }
    base = [
        "docker",
        "compose",
        "--project-name",
        "argus-private",
        "--project-directory",
        str(ROOT),
        "--env-file",
        str(args.env_file.resolve()),
        "-f",
        str(ROOT / "compose.private.yaml"),
    ]
    try:
        subprocess.run(
            base + ["config", "--quiet"],
            env=compose_environment(),
            cwd=ROOT,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if args.action != "config":
            subprocess.run(base + commands[args.action], env=compose_environment(), cwd=ROOT, check=True)
        else:
            print("Docker Compose model validated without printing secrets")
    except (OSError, subprocess.CalledProcessError):
        parser.exit(
            1, "Docker Compose action failed; investigate the Docker service locally. Do not publish its logs.\n"
        )


if __name__ == "__main__":
    main()
