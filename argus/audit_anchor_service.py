"""Reference separate append-only anchor service for an independent trust domain.
Deploy separately with persistent storage, TLS termination and a separately managed key.
"""

from __future__ import annotations
import hmac
import os
import sqlite3
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from argus.audit_anchor import payload_signature

app = FastAPI(title="ARGUS independent audit anchor", version="0.1.0")


class Head(BaseModel):
    instance: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9_.-]+$")
    tenant: str = Field(min_length=1, max_length=36, pattern=r"^[A-Za-z0-9-]+$")
    sequence: int = Field(ge=1)
    event_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


def connect():
    connection = sqlite3.connect(os.getenv("ARGUS_ANCHOR_STORE", "anchor.sqlite3"), timeout=10)
    connection.execute(
        "CREATE TABLE IF NOT EXISTS heads(instance TEXT, tenant TEXT, sequence INTEGER, event_hash TEXT NOT NULL, PRIMARY KEY(instance,tenant,sequence))"
    )
    return connection


def authenticate(payload, signature):
    key = os.getenv("ARGUS_ANCHOR_SERVICE_TOKEN", "")
    if len(key) < 32:
        raise HTTPException(503, "Anchor service is not configured")
    if not hmac.compare_digest(payload_signature(key, payload), signature):
        raise HTTPException(401, "Invalid anchor signature")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/v1/heads")
def anchor(head: Head, x_argus_anchor_signature: str = Header(default="")):
    payload = head.model_dump()
    authenticate(payload, x_argus_anchor_signature)
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        prior = c.execute(
            "SELECT event_hash FROM heads WHERE instance=? AND tenant=? AND sequence=?",
            (head.instance, head.tenant, head.sequence),
        ).fetchone()
        if prior:
            if prior[0] != head.event_hash:
                raise HTTPException(409, "Anchor conflict")
            return payload
        largest = c.execute(
            "SELECT max(sequence) FROM heads WHERE instance=? AND tenant=?", (head.instance, head.tenant)
        ).fetchone()[0]
        if largest is not None and head.sequence <= largest:
            raise HTTPException(409, "Out-of-order anchor")
        c.execute("INSERT INTO heads VALUES (?,?,?,?)", (head.instance, head.tenant, head.sequence, head.event_hash))
    return payload


@app.get("/v1/heads")
def latest(instance: str, tenant: str, x_argus_anchor_signature: str = Header(default="")):
    payload = {"instance": instance, "tenant": tenant}
    authenticate(payload, x_argus_anchor_signature)
    with connect() as c:
        row = c.execute(
            "SELECT sequence,event_hash FROM heads WHERE instance=? AND tenant=? ORDER BY sequence DESC LIMIT 1",
            (instance, tenant),
        ).fetchone()
    if not row:
        raise HTTPException(404, "No independent anchor")
    return {**payload, "sequence": row[0], "event_hash": row[1]}
