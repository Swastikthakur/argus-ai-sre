"""Runbooks with cited lexical fallback and optional learned embeddings."""

from __future__ import annotations
import hashlib
import math
import os
import re
from functools import lru_cache
from sqlalchemy import select, cast
from pgvector.sqlalchemy import Vector
from argus import db
from argus.safety import SERVICES


@lru_cache(maxsize=1)
def model():
    from sentence_transformers import SentenceTransformer

    return SentenceTransformer("sentence-transformers/all-MiniLM-L6-v2")


def embed(text):
    if os.getenv("ARGUS_EMBEDDINGS") == "semantic":
        return model().encode(text, normalize_embeddings=True).tolist()
    vec = [0.0] * 384
    for word in re.findall(r"[a-z0-9_]+", text.lower()):
        h = int(hashlib.sha256(word.encode()).hexdigest(), 16)
        vec[h % 384] += 1
    norm = math.sqrt(sum(x * x for x in vec))
    return [x / norm for x in vec] if norm else vec


def seed(tenant):
    with db.Session() as s:
        for service in SERVICES:
            text = f"Investigate {service} errors, latency, dependency failures, configuration, deployment and request traces. Confirm the originating symptom before proposing restore_demo_service. Require operator approval. Verify recovery with fresh synthetic traffic and the absence of originating failures. Never target production."
            s.add(
                db.Runbook(
                    tenant=tenant,
                    title=f"{service.title()} recovery runbook",
                    service=service,
                    text=text,
                    embedding=embed(text),
                )
            )
            s.add(
                db.Deployment(
                    tenant=tenant, service=service, version="demo-stable", event="Initial healthy demo baseline"
                )
            )
        s.commit()


def retrieve(tenant, query, service=None, limit=3):
    q = embed(query)
    with db.Session() as s:
        statement = select(db.Runbook).where(db.Runbook.tenant == tenant, db.Runbook.verified.is_(True))
        if service:
            statement = statement.where(db.Runbook.service == service)
        if db.engine.dialect.name == "postgresql":
            statement = statement.order_by(cast(db.Runbook.embedding, Vector(384)).cosine_distance(q)).limit(100)
        docs = list(s.scalars(statement.limit(100)))
    hits = [
        {
            "id": d.id,
            "title": d.title,
            "service": d.service,
            "text": d.text,
            "score": round(sum(x * y for x, y in zip(d.embedding, q)), 4),
            "verified": d.verified,
        }
        for d in docs
    ]
    with db.Session() as s:
        query_memory = select(db.IncidentMemory).where(
            db.IncidentMemory.tenant == tenant, db.IncidentMemory.reviewed.is_(True)
        )
        if service:
            query_memory = query_memory.where(db.IncidentMemory.service == service)
        for m in s.scalars(query_memory.limit(50)):
            hits.append(
                {
                    "id": m.incident_id,
                    "title": "Reviewed prior incident",
                    "service": m.service,
                    "text": m.content,
                    "score": round(sum(x * y for x, y in zip(m.embedding, q)), 4),
                    "verified": True,
                }
            )
    return sorted(hits, key=lambda h: h["score"], reverse=True)[:limit]
