"""Prepare a new private ARGUS/Keycloak installation, without starting services.

The check action only detects local tools and capacity. The prepare action
generates credentials and TLS files in a new owner-only directory; it neither
installs software, modifies host trust/DNS, nor starts Docker workloads.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import subprocess

if __package__:
    from .local_oidc_tls import create
    from .private_compose import ROOT, SECRETS, LOCAL_SECRETS, validate, read_config, local_origin_settings
else:
    from local_oidc_tls import create
    from private_compose import ROOT, SECRETS, LOCAL_SECRETS, validate, read_config, local_origin_settings


def inspect_host(root: Path):
    architecture = platform.machine().lower()
    system = platform.system()
    free_gib = shutil.disk_usage(root).free / (1024**3)
    print(f"Host: {system}, {architecture}, {free_gib:.1f} GiB free disk")
    if architecture not in ("arm64", "aarch64", "x86_64", "amd64"):
        print("Unsupported CPU architecture for this recipe; do not start it.")
        return False
    if system not in ("Darwin", "Linux"):
        print("Unsupported host platform.")
        return False
    if free_gib < 15:
        print("Less than 15 GiB free; free capacity before building images.")
        return False
    if shutil.which("docker") is None:
        print("Docker not found. Install an approved local ARM64-capable Docker Engine/Desktop/Colima separately.")
        return False
    try:
        version = subprocess.check_output(["docker", "compose", "version", "--short"], text=True, timeout=10).strip()
        found = re.search(r"(\d+)\.(\d+)\.(\d+)", version)
        if not found or tuple(map(int, found.groups())) < (2, 24, 4):
            print("Upgrade Docker Compose to version 2.24.4+.")
            return False
        # Query only the selected local daemon; no service creation or image download.
        endpoint = os.getenv("DOCKER_HOST", "")
        if endpoint and not endpoint.startswith("unix://"):
            print("Docker points to a nonlocal endpoint. Select the local Docker engine first.")
            return False
        context = subprocess.check_output(
            ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
            text=True,
            timeout=10,
        ).strip()
        if not context.startswith("unix://"):
            print("Select a local Unix-socket Docker context.")
            return False
        data = subprocess.check_output(
            ["docker", "info", "--format", "{{.MemTotal}} {{.Architecture}}"], text=True, timeout=15
        ).split()
        memory = int(data[0]) / 1024**3
        daemon_architecture = data[1]
        if architecture in ("arm64", "aarch64") and daemon_architecture not in ("arm64", "aarch64"):
            print("Docker engine is not native ARM64; select a native Apple Silicon engine.")
            return False
        print(f"Docker Compose {version}; daemon memory {memory:.1f} GiB, architecture {daemon_architecture}")
        if memory < 6:
            print("Allocate at least 6 GiB Docker VM memory before running this stack.")
            return False
    except (OSError, ValueError, IndexError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        print("Local Docker daemon/Compose check failed; start the approved local engine.")
        return False
    return True


def prepare(directory: Path, openssl="openssl", https_port=443):
    port, _, _, id_origin, app_origin = local_origin_settings({"ARGUS_LOCAL_HTTPS_PORT": str(https_port)})
    directory = directory.resolve()
    if directory.is_relative_to(ROOT):
        raise ValueError("Choose a private path outside the checkout")
    config_file = directory / "private.env"
    if directory.exists():
        # Reruns only validate existing complete config. No repair or overwrites.
        config = read_config(config_file)
        validate(config, local_oidc=True, allow_unenrolled=True)
        if local_origin_settings(config)[0] != port:
            raise ValueError("Existing installation uses a different HTTPS port; no changes made")
        print("Existing private installation configuration validated; no changes made.")
        return
    old_umask = os.umask(0o077)
    try:
        directory.mkdir(mode=0o700, parents=False)
        create(directory / "tls", openssl)
        values = {name: secrets.token_hex(32) for name in SECRETS | LOCAL_SECRETS}
        values.update(
            {
                "ARGUS_INSTANCE_ID": "argus-" + secrets.token_hex(8),
                "ARGUS_LOCAL_HTTPS_PORT": str(port),
                "ARGUS_OIDC_ISSUER": id_origin + "/realms/argus",
                "ARGUS_OIDC_JWKS_URL": id_origin + "/realms/argus/protocol/openid-connect/certs",
                "ARGUS_OIDC_AUDIENCE": "argus-private-api",
                "ARGUS_OIDC_ORG_CREATORS": "[]",
                "ARGUS_BROWSER_OIDC_CLIENT_ID": "argus-console",
                "ARGUS_BROWSER_OIDC_AUTHORIZATION_URL": id_origin + "/realms/argus/protocol/openid-connect/auth",
                "ARGUS_BROWSER_OIDC_TOKEN_URL": id_origin + "/realms/argus/protocol/openid-connect/token",
                "ARGUS_BROWSER_OIDC_REDIRECT_URI": app_origin + "/console",
                "ARGUS_BROWSER_OIDC_SCOPE": "openid profile",
                "ARGUS_LOCAL_OIDC_IMAGE": "quay.io/keycloak/keycloak:26.8.4",
                "ARGUS_LOCAL_TLS_PROXY_IMAGE": "nginx:1.28-alpine",
                "ARGUS_LOCAL_OIDC_BOOTSTRAP_USER": "bootstrap-" + secrets.token_hex(6),
                "ARGUS_LOCAL_OIDC_BOOTSTRAP_PASSWORD": secrets.token_hex(32),
                "ARGUS_LOCAL_TLS_CA_FILE": str(directory / "tls" / "ca.crt"),
                "ARGUS_LOCAL_TLS_CERT_FILE": str(directory / "tls" / "server.crt"),
                "ARGUS_LOCAL_TLS_KEY_FILE": str(directory / "tls" / "server.key"),
            }
        )
        if any("'" in value or "\\" in value for value in values.values()):
            raise ValueError("Choose a local directory without apostrophes or backslashes")
        validate(values, local_oidc=True, bootstrap=True, allow_unenrolled=True)
        with config_file.open("x") as stream:
            stream.write("".join(f"{name}='{value}'\n" for name, value in sorted(values.items())))
        config_file.chmod(0o600)
    finally:
        os.umask(old_umask)
    print("Prepared distinct secrets and local TLS material; nothing started or installed.")
    print("Next: review the private env file, approve local DNS and CA trust, then follow docs/local-oidc.md.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["check", "prepare"])
    parser.add_argument("directory", type=Path)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--https-port", type=int, choices=[443, 8443], default=443)
    args = parser.parse_args()
    try:
        if args.action == "check":
            if not inspect_host(args.directory.parent.resolve()):
                parser.exit(1)
        else:
            prepare(args.directory, args.openssl, args.https_port)
    except (ValueError, OSError, subprocess.CalledProcessError):
        parser.exit(
            2, "Preparation failed safely; inspect existing private files locally. No files will be overwritten.\n"
        )


if __name__ == "__main__":
    main()
