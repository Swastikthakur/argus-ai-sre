"""Optional enterprise identity boundary with explicitly provisioned subject mapping."""

from __future__ import annotations

import json
import os
from functools import lru_cache
from urllib.parse import urlparse

import jwt
from fastapi import HTTPException


def configuration():
    issuer = os.getenv("ARGUS_OIDC_ISSUER", "")
    audience = os.getenv("ARGUS_OIDC_AUDIENCE", "")
    jwks_url = os.getenv("ARGUS_OIDC_JWKS_URL", "")
    raw = os.getenv("ARGUS_OIDC_SUBJECTS", "")
    if not audience or not raw:
        raise RuntimeError("Production requires an OIDC audience and explicit subject mapping")
    for endpoint in (issuer, jwks_url):
        parsed = urlparse(endpoint)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise RuntimeError("OIDC issuer and JWKS must use trusted HTTPS endpoints")
    mapping = json.loads(raw)
    if not isinstance(mapping, dict) or not mapping:
        raise RuntimeError("OIDC subject mapping must be a nonempty JSON object")
    for subject, entry in mapping.items():
        if (
            not subject
            or not isinstance(entry, dict)
            or entry.get("role") not in ("operator", "viewer", "approver")
            or not entry.get("workspace")
        ):
            raise RuntimeError("Invalid OIDC subject mapping")
    return issuer, audience, jwks_url, mapping


@lru_cache(maxsize=4)
def jwks(url):
    return jwt.PyJWKClient(url, cache_keys=True, timeout=5, lifespan=300)


def authenticate(token):
    issuer, audience, url, mapping = configuration()
    try:
        key = jwks(url).get_signing_key_from_jwt(token).key
        claims = jwt.decode(
            token,
            key,
            algorithms=["RS256"],
            issuer=issuer,
            audience=audience,
            options={"require": ["exp", "iss", "sub", "aud"]},
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(401, "Invalid enterprise access token") from exc
    subject = claims["sub"]
    if not isinstance(subject, str) or subject not in mapping:
        raise HTTPException(403, "Enterprise subject not provisioned")
    entry = mapping[subject]
    return entry["workspace"], entry["role"]


def assert_production_config():
    if os.getenv("ARGUS_PRODUCTION") != "1":
        return
    if os.getenv("ARGUS_PUBLIC_DEMO") == "1":
        raise RuntimeError("Production and public demonstration cannot be combined")
    if len(os.getenv("ARGUS_INTERNAL_KEY", "")) < 32:
        raise RuntimeError("Production requires a unique internal secret")
    if len(os.getenv("ARGUS_AUDIT_KEY", "")) < 32:
        raise RuntimeError("Production requires a separate audit signing secret")
    configuration()
