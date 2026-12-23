"""The durable queue is authoritative; Redis provides optional wake-up hints."""

import os
import time
from sqlalchemy import select
from argus import db
from argus.safety import active_fault


def notify():
    url = os.getenv("ARGUS_REDIS_URL")
    if url:
        try:
            from redis import Redis

            with Redis.from_url(url, socket_timeout=0.5, socket_connect_timeout=0.5) as client:
                client.publish("argus:notifications", "ready")
        except Exception:
            pass


def process_jobs(limit=20, tenant=None):
    processed = 0
    with db.Session() as s:
        q = select(db.Job).where(db.Job.status == "queued")
        if tenant is not None:
            q = q.where(db.Job.tenant == tenant)
        q = q.order_by(db.Job.created).limit(limit)
        if db.engine.dialect.name == "postgresql":
            q = q.with_for_update(skip_locked=True)
        for item in s.scalars(q):
            fault = active_fault(item.tenant, "notifications")
            if fault and fault.kind == "queue_backlog":
                continue
            item.status = "completed"
            processed += 1
        s.commit()
    return processed


def worker():
    db.init_db()
    while True:
        process_jobs()
        if not os.getenv("ARGUS_PUBLIC_DEMO") == "1":
            from argus.production import sweep

            sweep()
        time.sleep(3)
