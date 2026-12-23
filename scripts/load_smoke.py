"""Bounded read-only concurrency smoke of the isolated ASGI application, never a public host."""
import asyncio
import json
import os
import statistics
import tempfile
import time
from pathlib import Path
import httpx
from argus import db
from argus.api import app
from argus.safety import create_workspace


async def run():
    with tempfile.TemporaryDirectory() as tmp:
        db.configure("sqlite:///" + str(Path(tmp) / "load.db"))
        db.init_db()
        _, token = create_workspace()
        headers = {"Authorization": "Bearer " + token}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://local.test") as client:
            async def probe(index):
                start = time.perf_counter()
                response = await client.get("/ready" if index % 2 == 0 else "/v1/incidents", headers=headers)
                return response.status_code, (time.perf_counter()-start)*1000
            start = time.perf_counter()
            results = await asyncio.gather(*(probe(i) for i in range(50)))
            elapsed = time.perf_counter()-start
        latencies = sorted(t for _,t in results)
        report = {"environment":"isolated ASGI process and SQLite; 50 simultaneous read-only requests",
                  "requests":len(results),"successful":sum(code==200 for code,_ in results),
                  "elapsed_seconds":round(elapsed,4),"median_ms":round(statistics.median(latencies),2),
                  "p95_ms":round(latencies[int(len(latencies)*.95)-1],2),
                  "requests_per_second":round(len(results)/elapsed,2)}
        print(json.dumps(report,indent=2))
        if report["successful"] != report["requests"]:
            raise SystemExit(1)


if __name__ == "__main__":
    os.environ.pop("ARGUS_PRODUCTION",None)
    os.environ.pop("ARGUS_PUBLIC_DEMO",None)
    asyncio.run(run())
