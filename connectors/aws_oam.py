"""Offline planning only for separately billed CloudWatch cross-account metrics.

No AWS client, credential, network, or live execution path exists here.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Literal
import re
import stat

from pydantic import BaseModel, ConfigDict, Field, model_validator

from argus import restricted_metrics as rm
from argus.aws_metrics import METRICS, NAMESPACES
from connectors.aws_cloudwatch import Config, PERIOD, MAX_QUERIES, MAX_RESOURCES, metric_queries, maximum_attempts_31d

METRIC_TYPE = "AWS::CloudWatch::Metric"
ACCOUNT = re.compile(r"[0-9]{12}")
DIGEST = re.compile(r"[0-9a-f]{64}")
MAX_INPUT_BYTES = 65536


class OAMConfig(BaseModel):
    """Account and resource allowlists stay local, never in ARGUS signals."""

    model_config = ConfigDict(extra="forbid", strict=True)
    source_account_id: str = Field(pattern=r"^[0-9]{12}$")
    monitoring_account_id: str = Field(pattern=r"^[0-9]{12}$")
    poll_interval_seconds: int
    metrics: Config

    @model_validator(mode="after")
    def validate_scope(self):
        if self.source_account_id == self.monitoring_account_id:
            raise ValueError("Source and monitoring accounts must differ")
        if (
            not 120 <= self.poll_interval_seconds <= 3600
            or self.metrics.retrieval_mode != "get_metric_data"
            or self.metrics.alarms
            or self.metrics.namespace != rm.NAMESPACE
            or not all(rm.RESOURCE.fullmatch(row.alias) for row in self.metrics.resources)
        ):
            raise ValueError("OAM requires the exact approved numeric metric scope and cadence")
        return self


class ApprovalManifest(BaseModel):
    """Independent operator-approved scope, not supplied by customer config."""

    model_config = ConfigDict(extra="forbid", strict=True)
    config_file_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    config_canonical_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    region: str = Field(pattern=r"^[a-z]{2}(?:-[a-z]+)+-[0-9]$")
    resource_counts: dict[Literal["alb", "ecs", "rds", "sqs", "ec2"], int]
    namespaces: list[str]
    poll_interval_seconds: int = Field(ge=120, le=3600)
    metric_queries_per_poll: int = Field(ge=1, le=MAX_QUERIES)
    max_metric_queries_31_days: int = Field(gt=0)
    source_alarms: Literal[False]

    @model_validator(mode="after")
    def check_limits(self):
        if (
            not self.resource_counts
            or any(type(n) is not int or n < 1 for n in self.resource_counts.values())
            or sum(self.resource_counts.values()) > MAX_RESOURCES
            or sorted(self.namespaces) != sorted(NAMESPACES[k] for k in self.resource_counts)
            or sum(len(METRICS[k]) * n for k, n in self.resource_counts.items()) != self.metric_queries_per_poll
            or maximum_attempts_31d(self.metric_queries_per_poll, self.poll_interval_seconds)
            > self.max_metric_queries_31_days
        ):
            raise ValueError("Inconsistent approved scope or budget")
        return self


def canonical_digest(config: OAMConfig) -> str:
    """Stable digest of validated configuration, including exact dimensions and account IDs."""
    normalized = OAMConfig.model_validate(config.model_dump(mode="json"))
    raw = json.dumps(normalized.model_dump(mode="json"), sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def validated(config: OAMConfig, approval: ApprovalManifest) -> OAMConfig:
    # Revalidate serialized values: a caller may have mutated nested resources.
    config = OAMConfig.model_validate(config.model_dump(mode="json"))
    approval = ApprovalManifest.model_validate(approval.model_dump(mode="json"))
    if (
        not hmac.compare_digest(canonical_digest(config), approval.config_canonical_sha256)
        or config.metrics.region != approval.region
        or config.poll_interval_seconds != approval.poll_interval_seconds
        or Counter(row.kind for row in config.metrics.resources) != approval.resource_counts
        or len(metric_queries(config.metrics)[0]) != approval.metric_queries_per_poll
    ):
        raise ValueError("OAM configuration differs from independently approved scope")
    return config


def request_plan(config: OAMConfig, approval: ApprovalManifest, now: float) -> dict:
    """One exact GetMetricData batch, no search, discovery or pagination."""
    config = validated(config, approval)
    queries, _ = metric_queries(config.metrics)
    for query in queries:
        query["AccountId"] = config.source_account_id
    end = datetime.fromtimestamp((int(now) // PERIOD - 2) * PERIOD, timezone.utc)
    return {
        "MetricDataQueries": queries,
        "StartTime": end - timedelta(hours=6),
        "EndTime": end,
        "ScanBy": "TimestampAscending",
        "MaxDatapoints": len(queries) * 360,
    }


def sink_policy(source_account_id: str) -> dict:
    """Offline exact template; the owner must separately approve and apply it."""
    if not isinstance(source_account_id, str) or not ACCOUNT.fullmatch(source_account_id):
        raise ValueError("Invalid source account")
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{source_account_id}:root"},
                "Action": ["oam:CreateLink", "oam:UpdateLink"],
                "Resource": "*",
                "Condition": {
                    "ForAllValues:StringEquals": {"oam:ResourceTypes": [METRIC_TYPE]},
                    "Null": {"oam:ResourceTypes": "false"},
                },
            }
        ],
    }


def validate_sink_policy(config: OAMConfig, approval: ApprovalManifest, policy: dict) -> None:
    """Reject anything but the exact source-only metric template."""
    if policy != sink_policy(validated(config, approval).source_account_id):
        raise ValueError("Sink policy does not exactly match approved metric-only template")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON property")
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError("Invalid JSON number")


def private_json(path: Path, expected_sha256: str | None = None):
    # Check the opened FD, not the path prior to opening; reject symlinks,
    # pipes, devices and public files. Never return raw input in errors.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        mode = os.fstat(source.fileno())
        if not stat.S_ISREG(mode.st_mode) or mode.st_uid != os.getuid() or mode.st_mode & 0o077:
            raise ValueError("Private input must be a regular owner-only file")
        raw = source.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError("Private input limit exceeded")
    if expected_sha256 is not None and (
        not DIGEST.fullmatch(expected_sha256)
        or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected_sha256)
    ):
        raise ValueError("Config checksum mismatch")
    return json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)


def dry_summary(config: OAMConfig, approval: ApprovalManifest) -> dict:
    config = validated(config, approval)
    query_count = len(metric_queries(config.metrics)[0])
    attempts = maximum_attempts_31d(query_count, config.poll_interval_seconds)
    return {
        "mode": "oam_dry_validation_only",
        "live_enabled": False,
        "resources": len(config.metrics.resources),
        "metric_queries_per_poll": query_count,
        "max_api_batches_per_poll": 1,
        "max_metric_queries_31_days": attempts,
        "max_api_batches_31_days": attempts // query_count,
        "poll_interval_seconds": config.poll_interval_seconds,
        "source_alarm_states": "unavailable",
        "source_cost_verified": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--approval", type=Path, required=True, help="Independently approved owner-only scope manifest")
    parser.add_argument("--approval-sha256", required=True, help="Digest confirmed out of band by operator")
    parser.add_argument("--sink-policy", type=Path, help="Optional owner-only exact policy file; never prints policy")
    args = parser.parse_args()
    try:
        approval = ApprovalManifest.model_validate(private_json(args.approval, args.approval_sha256))
        config = OAMConfig.model_validate(private_json(args.config, approval.config_file_sha256))
        if args.sink_policy is not None:
            validate_sink_policy(config, approval, private_json(args.sink_policy))
        print(json.dumps(dry_summary(config, approval)))
    except Exception as exc:
        raise SystemExit("Invalid private OAM input: " + type(exc).__name__) from None


if __name__ == "__main__":
    main()
