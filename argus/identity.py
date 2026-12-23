"""Verified OIDC identity and organization-scoped authorization."""

from __future__ import annotations

import json
import os
import ssl
from functools import lru_cache
from urllib.parse import urlparse

import jwt
from fastapi import HTTPException
from sqlalchemy import select


def organization_creators() -> list[str]:
    creators = json.loads(os.getenv("ARGUS_OIDC_ORG_CREATORS", "[]"))
    if not isinstance(creators, list) or any(
        not isinstance(subject, str) or not subject or len(subject) > 255 for subject in creators
    ):
        raise RuntimeError("OIDC organization creators must be a JSON list of subjects")
    return creators


def configuration():
    issuer = os.getenv("ARGUS_OIDC_ISSUER", "")
    audience = os.getenv("ARGUS_OIDC_AUDIENCE", "")
    jwks_url = os.getenv("ARGUS_OIDC_JWKS_URL", "")
    if not audience:
        raise RuntimeError("Production requires an OIDC audience")
    for endpoint in (issuer, jwks_url):
        parsed = urlparse(endpoint)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise RuntimeError("OIDC issuer and JWKS must use trusted HTTPS endpoints")
    mapping = json.loads(os.getenv("ARGUS_OIDC_SUBJECTS", "{}"))
    if not isinstance(mapping, dict):
        raise RuntimeError("OIDC subject mapping must be a JSON object")
    for subject, entry in mapping.items():
        if (
            not subject
            or not isinstance(entry, dict)
            or entry.get("role") not in ("operator", "viewer", "approver")
            or not entry.get("workspace")
        ):
            raise RuntimeError("Invalid OIDC subject mapping")
    organization_creators()
    return issuer, audience, jwks_url, mapping


def oidc_tls_context():
    """Use system trust plus an explicitly configured private IdP CA."""
    context = ssl.create_default_context()
    ca = os.getenv("ARGUS_OIDC_CA_FILE", "")
    if ca:
        context.load_verify_locations(cafile=ca)
    return context


@lru_cache(maxsize=4)
def jwks(url):
    return jwt.PyJWKClient(url, cache_keys=True, timeout=5, lifespan=300, ssl_context=oidc_tls_context())


def verified_subject(token):
    issuer, audience, url, _ = configuration()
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
    # Local/self-managed deployments may insist on a provider-signed MFA
    # authentication context and access-token type, never an ID token.
    required_acr = os.getenv("ARGUS_OIDC_REQUIRED_ACR", "")
    required_type = os.getenv("ARGUS_OIDC_REQUIRED_TOKEN_TYPE", "")
    if required_acr and claims.get("acr") != required_acr:
        raise HTTPException(403, "Required multi-factor authentication context missing")
    if required_type and claims.get("typ") != required_type:
        raise HTTPException(401, "An API access token is required")
    subject = claims["sub"]
    if not isinstance(subject, str) or not subject or len(subject) > 255:
        raise HTTPException(401, "Invalid enterprise subject")
    return subject


def effective_role(role):
    return "operator" if role == "owner" else role


def authenticate(token, workspace_id=""):
    from argus import db
    from argus.enterprise_models import OrganizationMember, OrganizationWorkspace

    subject = verified_subject(token)
    _, _, _, mapping = configuration()
    with db.Session() as s:
        stmt = (
            select(OrganizationWorkspace.workspace_id, OrganizationMember.role)
            .join(OrganizationMember, OrganizationMember.organization_id == OrganizationWorkspace.organization_id)
            .where(OrganizationMember.subject == subject)
        )
        if workspace_id:
            stmt = stmt.where(OrganizationWorkspace.workspace_id == workspace_id)
        memberships = [(workspace, effective_role(role)) for workspace, role in s.execute(stmt)]
        entry = mapping.get(subject)
        # Legacy operator mappings cannot override dynamically managed organization memberships.
        if entry and (not workspace_id or entry["workspace"] == workspace_id):
            if s.get(OrganizationWorkspace, entry["workspace"]) is None:
                memberships.append((entry["workspace"], entry["role"]))
        if not memberships:
            raise HTTPException(403, "Enterprise subject not provisioned for this workspace")
        if len(memberships) != 1:
            raise HTTPException(400, "Select your workspace with X-Argus-Workspace")
        return memberships[0]


def assert_production_config():
    if os.getenv("ARGUS_PRODUCTION") != "1":
        return
    if os.getenv("ARGUS_PUBLIC_DEMO") == "1":
        raise RuntimeError("Production and public demonstration cannot be combined")
    internal = os.getenv("ARGUS_INTERNAL_KEY", "")
    audit = os.getenv("ARGUS_AUDIT_KEY", "")
    if len(internal) < 32 or internal in {"local-development-only", "local-compose-isolated-demo-key"}:
        raise RuntimeError("Production requires a unique internal secret")
    if len(audit) < 32 or audit == internal or audit in {"local-development-only", "local-compose-isolated-demo-key"}:
        raise RuntimeError("Production requires a separate audit signing secret")
    configuration()
    if os.getenv("ARGUS_PROVIDER") == "local_ollama":
        from argus.local_model import configuration as local_model_configuration

        local_model_configuration()
    if os.getenv("ARGUS_OIDC_CA_FILE"):
        # Fail before serving user requests if the configured trust is unreadable.
        oidc_tls_context()
