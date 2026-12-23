"""Optional independent trusted audit anchor service client.
Never send raw audit data, credentials, or customer telemetry to the sink.
Production operators explicitly configure a trusted HTTPS endpoint and separate token.
"""

from __future__ import annotations
import hashlib
import hmac
import json
import os
from urllib.parse import urlparse

import httpx
from sqlalchemy import select
from argus import db
from argus.security_models import AuditAnchorReceipt


def payload_signature(token, payload):
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(token.encode(), canonical, hashlib.sha256).hexdigest()


def publish_audit_heads(client=None, limit=40):
    if os.getenv("ARGUS_PRODUCTION") != "1" or os.getenv("ARGUS_PUBLIC_DEMO") == "1":
        return 0
    endpoint = os.getenv("ARGUS_AUDIT_HEAD_ENDPOINT", "")
    key = os.getenv("ARGUS_AUDIT_HEAD_TOKEN", "")
    if not endpoint:
        return 0
    parsed = urlparse(endpoint)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or len(key) < 32:
        raise RuntimeError("Audit anchor requires a trusted HTTPS endpoint and separate token")
    if key in (os.getenv("ARGUS_AUDIT_KEY"), os.getenv("ARGUS_INTERNAL_KEY")):
        raise RuntimeError("Audit anchor credential must be independent")
    with db.Session() as s:
        rows = s.execute(
            select(db.AuditHead.tenant, db.AuditHead.sequence, db.AuditHead.event_hash)
            .outerjoin(AuditAnchorReceipt, AuditAnchorReceipt.tenant == db.AuditHead.tenant)
            .where((AuditAnchorReceipt.tenant.is_(None)) | (AuditAnchorReceipt.sequence < db.AuditHead.sequence))
            .order_by(db.AuditHead.tenant)
            .limit(limit)
        ).all()
    instance = os.getenv("ARGUS_INSTANCE_ID", "argus")
    sent = 0
    own_client = client is None
    c = client or httpx.Client(timeout=8, follow_redirects=False)
    try:
        for tenant, sequence, event_hash in rows:
            # Opaque tenant identifier, never an email or workspace name.
            payload = {"instance": instance, "tenant": tenant, "sequence": sequence, "event_hash": event_hash}
            r = c.post(endpoint, json=payload, headers={"X-Argus-Anchor-Signature": payload_signature(key, payload)})
            r.raise_for_status()
            ack = r.json()
            if ack != payload:
                raise RuntimeError("Audit anchor receipt did not match signed head")
            with db.Session() as s:
                receipt = s.get(AuditAnchorReceipt, tenant)
                if receipt is None:
                    s.add(AuditAnchorReceipt(tenant=tenant, sequence=sequence, event_hash=event_hash))
                elif receipt.sequence < sequence:
                    receipt.sequence = sequence
                    receipt.event_hash = event_hash
                    receipt.anchored = db.now()
                s.commit()
            sent += 1
    finally:
        if own_client:
            c.close()
    return sent


def verify_independent(tenant, client=None):
    endpoint = os.getenv("ARGUS_AUDIT_HEAD_ENDPOINT", "")
    key = os.getenv("ARGUS_AUDIT_HEAD_TOKEN", "")
    if not endpoint:
        return {"status": "not_configured", "valid": None}
    parsed = urlparse(endpoint)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or len(key) < 32:
        return {"status": "invalid_configuration", "valid": None}
    payload = {"instance": os.getenv("ARGUS_INSTANCE_ID", "argus"), "tenant": tenant}
    own_client = client is None
    c = client or httpx.Client(timeout=8, follow_redirects=False)
    try:
        r = c.get(endpoint, params=payload, headers={"X-Argus-Anchor-Signature": payload_signature(key, payload)})
        if r.status_code == 404:
            return {"status": "not_anchored", "valid": None}
        r.raise_for_status()
        remote = r.json()
        if (
            remote.get("instance") != payload["instance"]
            or remote.get("tenant") != tenant
            or not isinstance(remote.get("sequence"), int)
        ):
            return {"status": "invalid_receipt", "valid": False}
        with db.Session() as s:
            local = s.scalar(select(db.Audit).where(db.Audit.tenant == tenant, db.Audit.sequence == remote["sequence"]))
            head = s.get(db.AuditHead, tenant)
            valid = bool(
                local
                and head
                and head.sequence >= remote["sequence"]
                and hmac.compare_digest(local.event_hash, str(remote.get("event_hash", "")))
            )
            return {
                "status": "verified" if valid else "mismatch",
                "valid": valid,
                "sequence": remote["sequence"],
                "local_head_sequence": head.sequence if head else 0,
            }
    except (httpx.HTTPError, ValueError):
        return {"status": "unavailable", "valid": None}
    finally:
        if own_client:
            c.close()
