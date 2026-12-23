"""Explicitly scoped read-only deployment history for ECS and Bitbucket Cloud.

This is a separate opt-in connector: no pipeline execution, task mutation, log reads,
repository source access, or access to application records.
"""

from __future__ import annotations

import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import time
from typing import Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field, model_validator

from argus.production import NAME, Signal
from connectors.aws_cloudwatch import require_private_control
from connectors.collector import Collector, identity

DAYS = 7 * 86400
ECS_STATES = {"IN_PROGRESS": "in_progress", "COMPLETED": "completed", "FAILED": "failed"}
BB_STATES = {
    "IN_PROGRESS": "in_progress",
    "COMPLETED": "completed",
    "PENDING": "pending",
    "UNDEPLOYED": "pending",
    "FAILED": "failed",
    "STOPPED": "stopped",
}
BB_RESULTS = {"SUCCESSFUL": "completed", "FAILED": "failed", "ERROR": "failed", "STOPPED": "stopped"}


class ECSService(BaseModel):
    model_config = ConfigDict(extra="forbid")
    service: str = Field(pattern=NAME.pattern)
    cluster: str = Field(min_length=1, max_length=256)
    service_name: str = Field(min_length=1, max_length=256)


class BitbucketDeployment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    service: str = Field(pattern=NAME.pattern)
    workspace: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,100}$")
    repository: str = Field(pattern=r"^[a-zA-Z0-9_.-]{1,100}$")
    environment_uuid: str = Field(pattern=r"^\{?[0-9a-fA-F-]{36}\}?$")


class EventConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    namespace: str = Field(pattern=NAME.pattern)
    region: str = Field(pattern=r"^[a-z]{2}(?:-[a-z]+)+-[0-9]$")
    ecs: list[ECSService] = Field(default_factory=list, max_length=20)
    bitbucket: list[BitbucketDeployment] = Field(default_factory=list, max_length=10)

    @model_validator(mode="after")
    def configured(self):
        if not (self.ecs or self.bitbucket):
            raise ValueError("Configure at least one explicitly scoped event source")
        if len({(r.cluster, r.service_name) for r in self.ecs}) != len(self.ecs):
            raise ValueError("Duplicate ECS service resource")
        if len({(r.workspace, r.repository, r.environment_uuid.strip("{}")) for r in self.bitbucket}) != len(
            self.bitbucket
        ):
            raise ValueError("Duplicate Bitbucket deployment source")
        return self


def stamp(value, now):
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00")) if isinstance(value, str) else value
        if not isinstance(dt, datetime) or not dt.tzinfo:
            return None
        result = dt.timestamp()
        return result if now - DAYS <= result <= now + 300 else None
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def event(source: Literal["ecs", "bitbucket"], namespace, alias, provider_id, observed, status):
    # Provider IDs remain local, only a stable digest is exported for replay safety.
    return Signal(
        source=source,
        kind="deployment",
        namespace=namespace,
        service=alias,
        observed=observed,
        external_id=identity(source, namespace, alias, provider_id, observed, status),
        payload={"event": "deployment_attempt", "status": status},
    )


def ecs_events(config, ecs, now):
    output, degraded = [], False
    for target in config.ecs:
        try:
            res = ecs.describe_services(cluster=target.cluster, services=[target.service_name])
            if res.get("failures") or len(res.get("services", [])) != 1:
                degraded = True
                continue
            row = res["services"][0]
            if row.get("serviceName") != target.service_name:
                degraded = True
                continue
            for d in row.get("deployments", [])[:20]:
                status = ECS_STATES.get(d.get("rolloutState"))
                observed = stamp(d.get("createdAt"), now)
                if not status or observed is None or not isinstance(d.get("id"), str):
                    continue
                output.append(event("ecs", config.namespace, target.service, d["id"], observed, status))
        except Exception:
            # Do not forward provider error details, ARNs, task definitions or event message text.
            degraded = True
    return output, degraded


def bitbucket_events(config, client, token, now):
    output, degraded = [], False
    for target in config.bitbucket:
        try:
            response = client.get(
                f"https://api.bitbucket.org/2.0/repositories/{target.workspace}/{target.repository}/deployments",
                headers={"Authorization": "Bearer " + token, "Accept": "application/json"},
                params={"pagelen": 20, "fields": "values.uuid,values.state,values.environment.uuid,next"},
            )
            response.raise_for_status()
            body = response.json()
            # Bound to the first page; never follow untrusted URLs supplied by the provider.
            if body.get("next"):
                degraded = True
            for item in body.get("values", [])[:20]:
                environment = item.get("environment", {}).get("uuid", "")
                if environment.strip("{}").lower() != target.environment_uuid.strip("{}").lower():
                    continue
                state = item.get("state", {})
                status = BB_STATES.get(state.get("name"))
                if state.get("name") == "COMPLETED":
                    result = state.get("status", {})
                    result = result.get("name") if isinstance(result, dict) else result
                    status = BB_RESULTS.get(result)
                observed = stamp(state.get("start_date"), now)
                if not status or observed is None or not isinstance(item.get("uuid"), str):
                    degraded = True
                    continue
                output.append(event("bitbucket", config.namespace, target.service, item["uuid"], observed, status))
        except Exception:
            degraded = True
    return output, degraded


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--live", action="store_true")
    args = parser.parse_args()
    try:
        cfg = EventConfig.model_validate_json(args.config.read_text())
    except Exception as exc:
        raise SystemExit("Invalid event connector configuration: " + type(exc).__name__) from None
    if not args.live:
        print(
            json.dumps(
                {"mode": "dry_validation_only", "ecs_services": len(cfg.ecs), "bitbucket_sources": len(cfg.bitbucket)}
            )
        )
        return
    sender = Collector()
    if not sender.managed:
        raise SystemExit("A dedicated managed connector is required")
    sender.authorization()
    require_private_control(sender)
    output = []
    if cfg.ecs:
        import boto3
        from botocore.config import Config

        client = boto3.client(
            "ecs",
            region_name=cfg.region,
            config=Config(connect_timeout=3, read_timeout=8, retries={"total_max_attempts": 2}),
        )
        observations, bad = ecs_events(cfg, client, time.time())
        output.extend(observations)
        sender.status["ecs"] = "degraded" if bad else "healthy"
    if cfg.bitbucket:
        token_file = os.getenv("ARGUS_BITBUCKET_TOKEN_FILE")
        if not token_file:
            raise SystemExit("Bitbucket token file is required")
        token = Path(token_file).read_text().strip()
        if not token:
            raise SystemExit("Bitbucket token file is empty")
        with httpx.Client(timeout=8, follow_redirects=False, trust_env=False) as bb:
            observations, bad = bitbucket_events(cfg, bb, token, time.time())
            output.extend(observations)
        sender.status["bitbucket"] = "degraded" if bad else "healthy"
    sender.discovered_services = len({o.service for o in output})
    sender.status["ingest"] = "healthy"
    try:
        if output:
            sender.send(output)
    except Exception:
        sender.status["ingest"] = "degraded"
    try:
        sender.heartbeat()
    except Exception:
        raise SystemExit("Event connector heartbeat failed") from None
    print(json.dumps({"observations": len(output), "status": sender.status}))


if __name__ == "__main__":
    main()
