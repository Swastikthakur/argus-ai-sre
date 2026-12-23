"""CI-only read-back of the imported, disabled realm/client over trusted loopback TLS.

Uses only disposable CI bootstrap credentials in memory; makes no mutations,
never emits tokens, and never connects to customer/remote endpoints.
"""

from __future__ import annotations

import argparse
import http.client
import json
from pathlib import Path
import socket
import ssl
from urllib.parse import urlencode, quote

from private_compose import read_config, local_origin_settings


HOST = "id.argus.test"
ROOT = "/admin/realms/argus"


class LoopbackTLS(http.client.HTTPSConnection):
    def connect(self):
        # Explicit loopback transport plus hostname-verified TLS; never mutate DNS.
        raw = socket.create_connection(("127.0.0.1", self.port), timeout=self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=HOST)


def request(context, path, *, token=None, data=None, port=443):
    connection = LoopbackTLS(HOST, port, timeout=15, context=context)
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if data:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        connection.request("POST" if data else "GET", path, body=urlencode(data) if data else None, headers=headers)
        response = connection.getresponse()
        if response.status != 200:
            raise RuntimeError(f"Local IdP readback returned HTTP {response.status}")
        raw = response.read(1_000_001)
        if len(raw) > 1_000_000:
            raise RuntimeError("Unexpectedly large IdP response")
        return json.loads(raw)
    finally:
        connection.close()


def verify(config):
    port, _, _, _, app_origin = local_origin_settings(config)
    context = ssl.create_default_context(cafile=config["ARGUS_LOCAL_TLS_CA_FILE"])
    token = request(
        context,
        "/realms/master/protocol/openid-connect/token",
        port=port,
        data={
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": config["ARGUS_LOCAL_OIDC_BOOTSTRAP_USER"],
            "password": config["ARGUS_LOCAL_OIDC_BOOTSTRAP_PASSWORD"],
        },
    )["access_token"]

    def get(path):
        return request(context, path, token=token, port=port)

    realm = get(ROOT)
    assert realm["realm"] == "argus"
    assert realm["enabled"] is True
    assert str(realm["sslRequired"]).lower() == "all"
    assert realm["registrationAllowed"] is False and realm["resetPasswordAllowed"] is False
    assert realm["rememberMe"] is False and realm["bruteForceProtected"] is True
    assert realm["defaultSignatureAlgorithm"] == "RS256" and realm["accessTokenLifespan"] == 300
    assert json.loads(realm["attributes"]["acr.loa.map"]) == {"1": 1, "2": 2}

    matches = get(ROOT + "/clients?clientId=argus-console")
    clients = [client for client in matches if client["clientId"] == "argus-console"]
    assert len(clients) == 1
    path = ROOT + "/clients/" + quote(clients[0]["id"], safe="")
    client = get(path)
    assert client["enabled"] is False  # Manual MFA flow enrollment gate.
    assert client["publicClient"] is True and client["standardFlowEnabled"] is True
    for setting in ("implicitFlowEnabled", "directAccessGrantsEnabled", "serviceAccountsEnabled"):
        assert client[setting] is False
    assert client["redirectUris"] == [app_origin + "/console"]
    assert client["webOrigins"] == [app_origin]
    for key, expected in {
        "pkce.code.challenge.method": "S256",
        "default.acr.values": "2",
        "minimum.acr.value": "2",
        "access.token.signed.response.alg": "RS256",
        "use.refresh.tokens": "false",
    }.items():
        assert client["attributes"][key] == expected
    mappers = get(path + "/protocol-mappers/models")
    audience = [m for m in mappers if m["protocolMapper"] == "oidc-audience-mapper"]
    assert len(audience) == 1
    assert audience[0]["config"]["included.custom.audience"] == "argus-private-api"
    assert audience[0]["config"]["access.token.claim"] == "true"
    assert audience[0]["config"]["id.token.claim"] == "false"
    assert not any(m.get("config", {}).get("claim.name") == "acr" for m in mappers)
    default_scopes = {scope["name"] for scope in get(path + "/default-client-scopes")}
    optional_scopes = {scope["name"] for scope in get(path + "/optional-client-scopes")}
    assert {"basic", "acr"} <= default_scopes and "offline_access" not in (default_scopes | optional_scopes)
    assert get(ROOT + "/users/count") == 0
    print("Live realm and disabled client configuration verified; no realm users or credentials provisioned.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", type=Path, required=True)
    args = parser.parse_args()
    try:
        verify(read_config(args.env_file))
    except (KeyError, ValueError, OSError, RuntimeError, AssertionError, http.client.HTTPException):
        parser.exit(1, "Local realm import verification failed (no credentials or provider response printed).\n")


if __name__ == "__main__":
    main()
