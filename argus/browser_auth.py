"""Optional OIDC authorization-code + PKCE flow for private enterprise consoles."""

from __future__ import annotations

import os
import re
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field

from argus import identity

router = APIRouter(prefix="/v1/auth/browser", tags=["enterprise"])


def settings():
    if os.getenv("ARGUS_PRODUCTION") != "1" or os.getenv("ARGUS_PUBLIC_DEMO") == "1":
        raise HTTPException(403, "Browser sign-in requires a private production installation")
    env = {
        "client_id": "ARGUS_BROWSER_OIDC_CLIENT_ID",
        "authorization_url": "ARGUS_BROWSER_OIDC_AUTHORIZATION_URL",
        "token_url": "ARGUS_BROWSER_OIDC_TOKEN_URL",
        "redirect_uri": "ARGUS_BROWSER_OIDC_REDIRECT_URI",
    }
    data = {key: os.getenv(name, "") for key, name in env.items()}
    if not all(data.values()):
        return None
    issuer = identity.configuration()[0]
    origin = urlsplit(issuer)
    for key in ("authorization_url", "token_url", "redirect_uri"):
        url = urlsplit(data[key])
        if url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment:
            raise HTTPException(503, "Invalid browser sign-in configuration")
        if key != "redirect_uri" and (url.hostname, url.port) != (origin.hostname, origin.port):
            raise HTTPException(503, "OIDC endpoints must be on the configured issuer origin")
    if urlsplit(data["redirect_uri"]).path != "/console":
        raise HTTPException(503, "OIDC redirect must target the enterprise console")
    scope = os.getenv("ARGUS_BROWSER_OIDC_SCOPE", "openid profile")
    if "openid" not in scope.split() or "offline_access" in scope.split() or len(scope) > 200:
        raise HTTPException(503, "Browser OIDC scope must include openid and no offline access")
    return {**data, "scope": scope}


class Exchange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str = Field(min_length=1, max_length=4096)
    verifier: str = Field(min_length=43, max_length=128, pattern=r"^[A-Za-z0-9_.~-]+$")


@router.get("/config")
def public_settings(response: Response):
    response.headers["Cache-Control"] = "no-store"
    cfg = settings()
    if not cfg:
        return {"enabled": False}
    return {"enabled": True, **{k: v for k, v in cfg.items() if k != "token_url"}}


@router.post("/exchange")
def exchange(body: Exchange, response: Response):
    response.headers["Cache-Control"] = "no-store"
    cfg = settings()
    if not cfg:
        raise HTTPException(503, "Browser OIDC client is not configured")
    if not re.fullmatch(r"[!-~]+", body.code):
        raise HTTPException(400, "Invalid authorization code")
    try:
        with httpx.Client(
            timeout=8, follow_redirects=False, trust_env=False, verify=identity.oidc_tls_context()
        ) as client:
            token_response = client.post(
                cfg["token_url"],
                data={
                    "grant_type": "authorization_code",
                    "code": body.code,
                    "code_verifier": body.verifier,
                    "client_id": cfg["client_id"],
                    "redirect_uri": cfg["redirect_uri"],
                },
                headers={"Accept": "application/json"},
            )
            token_response.raise_for_status()
            data = token_response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(401, "Identity provider did not authorize sign-in") from exc
    token = data.get("access_token") if isinstance(data, dict) else None
    if (
        not isinstance(token, str)
        or not 20 <= len(token) <= 16000
        or str(data.get("token_type", "")).lower() != "bearer"
    ):
        raise HTTPException(401, "Identity provider did not return a valid access token")
    # The same issuer, RS256 signature, audience, expiry, and subject checks apply as for API access.
    identity.verified_subject(token)
    # Never provide the refresh token, ID token or the provider response to the browser.
    return {"access_token": token}
