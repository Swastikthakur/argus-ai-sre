"""Customer-side, metadata-only AWS telemetry exporter. No live calls without --live.

Uses either GetMetricData or bounded GetMetricStatistics, plus optional DescribeAlarms. Resource IDs and
credentials remain local; outbound ARGUS signals contain configured aliases and numbers.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import stat
from datetime import datetime, timedelta, timezone
import json
import time
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from argus.aws_metrics import DIMENSIONS, METRICS, NAMESPACES, SCOPE, number
from argus.production import NAME, Signal
from connectors.collector import Collector, identity

PERIOD = 60
WINDOWS = {"5m": 5, "30m": 30, "1h": 60, "6h": 360}
MAX_RESOURCES = 20
MAX_QUERIES = 80
MAX_STATISTICS_REQUESTS = MAX_QUERIES
POLL_SECONDS = 120
MAX_STATISTICS_POLL_SECONDS = 3600
BUDGET_WINDOW_SECONDS = 31 * 24 * 60 * 60
MAX_STATISTICS_ATTEMPTS_31D = 267_840


def maximum_attempts_31d(requests: int, interval: int) -> int:
    if type(interval) is not int or not POLL_SECONDS <= interval <= MAX_STATISTICS_POLL_SECONDS:
        raise ValueError("Statistics poll interval must be between 120 and 3600 seconds")
    return ((BUDGET_WINDOW_SECONDS + interval - 1) // interval) * requests


def validate_statistics_budget(requests: int, interval: int) -> None:
    if requests > MAX_STATISTICS_REQUESTS or maximum_attempts_31d(requests, interval) > MAX_STATISTICS_ATTEMPTS_31D:
        raise ValueError("GetMetricStatistics request budget exceeded")


class Resource(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alias: str = Field(pattern=NAME.pattern)
    kind: Literal["alb", "ecs", "rds", "sqs", "ec2"]
    dimensions: dict[str, str] = Field(max_length=2)

    @model_validator(mode="after")
    def check_dimensions(self):
        if set(self.dimensions) != set(DIMENSIONS[self.kind]):
            raise ValueError("Resource dimensions must exactly match the type")
        if any(not v or len(v) > 256 or any(ord(c) < 32 for c in v) for v in self.dimensions.values()):
            raise ValueError("Invalid dimension value")
        return self


class Alarm(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=255)
    alias: str = Field(pattern=NAME.pattern)
    service: str = Field(pattern=NAME.pattern)


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid")
    namespace: str = Field(pattern=NAME.pattern)
    region: str = Field(pattern=r"^[a-z]{2}(?:-[a-z]+)+-[0-9]$")
    retrieval_mode: Literal["get_metric_data", "get_metric_statistics"] = "get_metric_data"
    statistics_poll_interval_seconds: int = Field(
        default=POLL_SECONDS, ge=POLL_SECONDS, le=MAX_STATISTICS_POLL_SECONDS, strict=True
    )
    resources: list[Resource] = Field(min_length=1, max_length=MAX_RESOURCES)
    alarms: list[Alarm] = Field(default_factory=list, max_length=30)

    @field_validator("resources")
    @classmethod
    def unique_resources(cls, resources):
        if len({r.alias for r in resources}) != len(resources):
            raise ValueError("Resource aliases must be unique")
        if len({(r.kind, tuple(sorted(r.dimensions.items()))) for r in resources}) != len(resources):
            raise ValueError("Resource dimensions must be unique")
        if sum(len(METRICS[r.kind]) for r in resources) > MAX_QUERIES:
            raise ValueError("Metric query budget exceeded")
        return resources

    @model_validator(mode="after")
    def check_alarms(self):
        if len({a.name for a in self.alarms}) != len(self.alarms) or len({a.alias for a in self.alarms}) != len(
            self.alarms
        ):
            raise ValueError("Alarm names and aliases must be unique")
        if any(a.service not in {r.alias for r in self.resources} for a in self.alarms):
            raise ValueError("Alarm must map to an existing resource alias")
        if self.retrieval_mode == "get_metric_statistics":
            validate_statistics_budget(self.statistics_request_count(), self.statistics_poll_interval_seconds)
        return self

    def poll_interval_seconds(self):
        # Legacy batching retains the original two-minute interval.
        return self.statistics_poll_interval_seconds if self.retrieval_mode == "get_metric_statistics" else POLL_SECONDS

    def statistics_request_count(self):
        # Each metric/statistic pair requires a separate call; alarms add one call.
        return sum(len(METRICS[r.kind]) for r in self.resources) + bool(self.alarms)


def make_signal(namespace, service, kind, observed, payload, *key):
    return Signal(
        source="cloudwatch",
        namespace=namespace,
        service=service,
        kind=kind,
        observed=observed,
        payload=payload,
        external_id=identity("cloudwatch", namespace, service, kind, *key),
    )


def metric_queries(config):
    mapping = {}
    queries = []
    for resource in config.resources:
        for metric, statistic in METRICS[resource.kind].items():
            metric_id = f"q{len(queries)}"
            mapping[metric_id] = (resource.alias, metric)
            queries.append(
                {
                    "Id": metric_id,
                    "ReturnData": True,
                    "MetricStat": {
                        "Metric": {
                            "Namespace": NAMESPACES[resource.kind],
                            "MetricName": metric,
                            "Dimensions": [
                                {"Name": k, "Value": resource.dimensions[k]} for k in DIMENSIONS[resource.kind]
                            ],
                        },
                        "Period": PERIOD,
                        "Stat": statistic,
                    },
                }
            )
    return queries, mapping


def metric_statistics(config, cloudwatch, start, end, queries):
    """Retrieve one-minute statistics without batching, retrying or paginating.

    Each configured metric is queried exactly once. Responses are normalized into
    the same timestamp/value representation as GetMetricData for identical
    completeness, sum and percentile validation.
    """
    # Re-check at the network boundary, even if the model was mutated after validation.
    validate_statistics_budget(len(queries) + bool(config.alarms), config.statistics_poll_interval_seconds)
    results = []
    for query in queries:
        spec = query["MetricStat"]
        statistic = spec["Stat"]
        extended = statistic.startswith("p")
        params = {
            **spec["Metric"],
            "Period": spec["Period"],
            "StartTime": start,
            "EndTime": end,
            ("ExtendedStatistics" if extended else "Statistics"): [statistic],
        }
        try:
            response = cloudwatch.get_metric_statistics(**params)
            datapoints = response.get("Datapoints", [])
            # A disallowed or malformed response invalidates the whole metric.
            if not isinstance(datapoints, list) or len(datapoints) > 360 or response.get("NextToken"):
                raise ValueError("Unexpected statistics response")
            points = [
                (p.get("Timestamp"), p.get("ExtendedStatistics", {}).get(statistic) if extended else p.get(statistic))
                for p in datapoints
            ]
            results.append(
                {
                    "Id": query["Id"],
                    "StatusCode": "Complete",
                    "Timestamps": [p[0] for p in points],
                    "Values": [p[1] for p in points],
                }
            )
        except Exception:
            # Avoid repeatedly calling AWS after an authorization/throttling or
            # malformed-response failure. Remaining metrics are unknown.
            results.append({"Id": query["Id"], "StatusCode": "InternalError"})
            break
    return {"MetricDataResults": results}


def collect(config: Config, cloudwatch, now=None):
    """Return bounded signals and degraded status if inputs are partial/missing.

    GetMetricData uses one capped batch; GetMetricStatistics uses one bounded
    read per configured metric. A two-minute lag avoids treating the newest
    incomplete minute as complete.
    """
    now = time.time() if now is None else now
    end = datetime.fromtimestamp((int(now) // PERIOD - 2) * PERIOD, timezone.utc)
    start = end - timedelta(hours=6)
    queries, mapping = metric_queries(config)
    result = (
        metric_statistics(config, cloudwatch, start, end, queries)
        if config.retrieval_mode == "get_metric_statistics"
        else cloudwatch.get_metric_data(
            MetricDataQueries=queries,
            StartTime=start,
            EndTime=end,
            ScanBy="TimestampAscending",
            MaxDatapoints=MAX_QUERIES * 360,
        )
    )
    series = {}
    seen_queries = set()
    degraded = bool(result.get("NextToken")) or bool(result.get("Messages"))
    for item in result.get("MetricDataResults", []):
        qid = item.get("Id")
        if qid not in mapping or qid in seen_queries:
            degraded = True
            series.pop(qid, None)
            continue
        seen_queries.add(qid)
        if item.get("StatusCode") != "Complete" or item.get("Messages"):
            degraded = True
            continue
        timestamps, values = item.get("Timestamps", []), item.get("Values", [])
        if len(timestamps) != len(values):
            degraded = True
            continue
        points = {}
        valid = True
        for stamp, value in zip(timestamps, values):
            if not isinstance(stamp, datetime) or stamp.tzinfo is None or not start <= stamp < end or not number(value):
                degraded = True
                valid = False
                break
            t = int(stamp.timestamp())
            if t % PERIOD or t in points or stamp.timestamp() != t:
                degraded = True
                valid = False
                break
            points[t] = value
        if valid:
            series[qid] = points
    degraded |= set(series) != set(mapping)
    by_metric = {mapping[qid]: points for qid, points in series.items()}
    observations = []
    et = int(end.timestamp())
    # Do not emit observations from a truncated global result; none are asserted healthy.
    if not result.get("NextToken") and not result.get("Messages"):
        for resource in config.resources:
            payload = {"resource_type": resource.kind, "metrics": {}, "missing": []}
            for name in METRICS[resource.kind]:
                points = by_metric.get((resource.alias, name), {})
                if et - PERIOD in points:
                    payload["metrics"][name] = points[et - PERIOD]
                else:
                    payload["missing"].append(name)
            if payload["missing"]:
                degraded = True
            if payload["metrics"]:
                observations.append(make_signal(config.namespace, resource.alias, "inventory", et, payload, et))
            if resource.kind == "alb":
                counts = by_metric.get((resource.alias, "RequestCount"), {})
                errors = by_metric.get((resource.alias, "HTTPCode_Target_5XX_Count"), {})
                for window, minutes in WINDOWS.items():
                    expected = range(et - minutes * PERIOD, et, PERIOD)
                    if not all(t in counts and t in errors for t in expected):
                        degraded = True
                        continue
                    total, failed = sum(counts[t] for t in expected), sum(errors[t] for t in expected)
                    if not (number(total) and number(failed) and failed <= total):
                        degraded = True
                        continue
                    observations.append(
                        make_signal(
                            config.namespace,
                            resource.alias,
                            "window",
                            et,
                            {"window": window, "total": total, "errors": failed, "scope": SCOPE},
                            et,
                            window,
                        )
                    )
    if config.alarms and (
        config.retrieval_mode != "get_metric_statistics"
        or len(result.get("MetricDataResults", [])) == len(queries)
        and all(item.get("StatusCode") == "Complete" for item in result["MetricDataResults"])
    ):
        response = cloudwatch.describe_alarms(
            AlarmNames=[a.name for a in config.alarms], AlarmTypes=["MetricAlarm", "CompositeAlarm"]
        )
        allowed = {a.name: a for a in config.alarms}
        seen = set()
        states = {"ALARM": "firing", "OK": "resolved", "INSUFFICIENT_DATA": "insufficient_data"}
        if response.get("NextToken"):
            degraded = True
        else:
            for item in response.get("MetricAlarms", []) + response.get("CompositeAlarms", []):
                alarm = allowed.get(item.get("AlarmName"))
                state = states.get(item.get("StateValue"))
                if not alarm or not state or alarm.name in seen:
                    degraded = True
                    continue
                seen.add(alarm.name)
                degraded |= state == "insufficient_data"
                observations.append(
                    make_signal(
                        config.namespace,
                        alarm.service,
                        "alert",
                        now,
                        {"alertname": alarm.alias, "status": state},
                        alarm.alias,
                        int(now // 60),
                        state,
                    )
                )
            degraded |= seen != set(allowed)
    return observations, bool(degraded)


def require_private_control(sender):
    response = sender.client.get(sender.control + "/v1/config")
    response.raise_for_status()
    info = response.json()
    if info.get("public") is not False or info.get("production") is not True:
        raise ValueError("AWS telemetry requires a private production control plane")
    return info


class RestrictedPollContract(BaseModel):
    """Owner-local authorization for an exact config and a single bounded poll."""

    model_config = ConfigDict(extra="forbid", strict=True)
    config_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    region: str
    resources: int = Field(ge=1, le=MAX_RESOURCES)
    alarms: int = Field(ge=0, le=30)
    poll_interval_seconds: int = Field(ge=POLL_SECONDS, le=MAX_STATISTICS_POLL_SECONDS)
    max_calls_per_poll: int = Field(ge=1, le=MAX_STATISTICS_REQUESTS)
    max_attempts_31_days: int = Field(ge=1, le=MAX_STATISTICS_ATTEMPTS_31D)


def validate_restricted_poll(config, config_bytes, contract, *, watch):
    from argus import restricted_metrics as rm

    if watch:
        raise ValueError("Restricted continuous polling disabled; one authorized poll only")
    calls = config.statistics_request_count()
    if (
        config.retrieval_mode != "get_metric_statistics"
        or config.namespace != rm.NAMESPACE
        or not all(rm.RESOURCE.fullmatch(r.alias) for r in config.resources)
        or not all(rm.ALARM.fullmatch(a.alias) for a in config.alarms)
        or hashlib.sha256(config_bytes).hexdigest() != contract.config_sha256
        or config.region != contract.region
        or len(config.resources) != contract.resources
        or len(config.alarms) != contract.alarms
        or config.poll_interval_seconds() != contract.poll_interval_seconds
        or calls > contract.max_calls_per_poll
        or maximum_attempts_31d(calls, config.poll_interval_seconds()) > contract.max_attempts_31_days
    ):
        raise ValueError("Restricted configuration does not meet approved poll contract")


def private_bytes(path):
    mode = path.lstat()
    if not stat.S_ISREG(mode.st_mode) or mode.st_uid != os.getuid() or mode.st_mode & 0o077:
        raise ValueError("Restricted input must be a regular owner-only file")
    return path.read_bytes()


def consume_contract(path, contract_bytes):
    """Make rerunning the same local approval file fail before any AWS request."""
    marker = path.parent / (".argus-poll-used-" + hashlib.sha256(contract_bytes).hexdigest())
    fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, b"Reserved before AWS client creation. No result implied.\n")
        os.fsync(fd)
    finally:
        os.close(fd)


def run_once(config, cloudwatch, sender):
    """Authenticated outbound delivery. Failure details are types, not AWS error text."""
    observations, degraded = [], True
    try:
        observations, degraded = collect(config, cloudwatch)
    except Exception:
        # The exception may include account ID, alarm/resource name or credential hints.
        pass
    sender.status = {"cloudwatch": "degraded" if degraded else "healthy", "ingest": "healthy"}
    sender.discovered_services = len({row.service for row in observations})
    try:
        if observations:
            sender.send(observations)
    except Exception:
        sender.status["ingest"] = "degraded"
    try:
        sender.heartbeat()
    except Exception:
        return {"observations": len(observations), "status": "heartbeat_failed"}
    return {
        "observations": len(observations),
        "status": "degraded" if "degraded" in sender.status.values() else "healthy",
    }


def wait_between_polls(config, sender):
    """Keep the control-plane connection alive without changing source health or calling AWS."""
    remaining = config.poll_interval_seconds()
    while remaining > POLL_SECONDS:
        time.sleep(POLL_SECONDS)
        remaining -= POLL_SECONDS
        # A changed control-plane mode must fail closed before sending anything.
        require_private_control(sender)
        try:
            # Report exactly the most recent poll's status, including degraded/missing.
            sender.heartbeat()
        except Exception:
            # No response body, credential or private error text is printed.
            pass
    time.sleep(remaining)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument(
        "--live", action="store_true", help="Make authorized read-only AWS API calls (may incur charges)"
    )
    parser.add_argument(
        "--watch", action="store_true", help="Poll at the configured interval (default 120 seconds); requires --live"
    )
    parser.add_argument("--approved-contract", type=Path, help="Owner-only exact restricted poll approval file")
    args = parser.parse_args()
    try:
        config_bytes = args.config.read_bytes()
        config = Config.model_validate_json(config_bytes)
    except Exception as exc:
        raise SystemExit("Invalid local AWS metric config: " + type(exc).__name__) from None
    if not args.live:
        if args.watch:
            parser.error("--watch requires --live")
        print(
            json.dumps(
                {
                    "mode": "dry_validation_only",
                    "resources": len(config.resources),
                    "metric_queries": len(metric_queries(config)[0]),
                    "retrieval_mode": config.retrieval_mode,
                    "max_cloudwatch_api_calls_per_poll": (
                        config.statistics_request_count()
                        if config.retrieval_mode == "get_metric_statistics"
                        else 2 * (1 + bool(config.alarms))
                    ),
                    "poll_interval_seconds": config.poll_interval_seconds(),
                    "max_cloudwatch_api_attempts_31_days": maximum_attempts_31d(
                        config.statistics_request_count()
                        if config.retrieval_mode == "get_metric_statistics"
                        else 2 * (1 + bool(config.alarms)),
                        config.poll_interval_seconds(),
                    ),
                    "alarms": len(config.alarms),
                }
            )
        )
        return
    import boto3
    from botocore.config import Config as BotocoreConfig

    sender = Collector()
    if not sender.managed:
        raise SystemExit("A managed connector and authenticated private control plane are required")
    sender.authorization()
    info = require_private_control(sender)
    if info.get("restricted_metrics_only") is True:
        try:
            if args.approved_contract is None or private_bytes(args.config) != config_bytes:
                raise ValueError("Private approved contract and config required")
            contract_bytes = private_bytes(args.approved_contract)
            contract = RestrictedPollContract.model_validate_json(contract_bytes)
            validate_restricted_poll(config, config_bytes, contract, watch=args.watch)
            consume_contract(args.approved_contract, contract_bytes)
        except Exception:
            raise SystemExit("Restricted poll not approved; no AWS client created") from None
    # Standard AWS credential chain; role-based temporary credentials are recommended.
    client = boto3.client(
        "cloudwatch",
        region_name=config.region,
        config=BotocoreConfig(
            connect_timeout=3,
            read_timeout=10,
            retries={"total_max_attempts": 1 if config.retrieval_mode == "get_metric_statistics" else 2},
        ),
    )
    while True:
        current = require_private_control(sender)
        if current.get("restricted_metrics_only") is True and info.get("restricted_metrics_only") is not True:
            raise SystemExit("Control plane changed to restricted mode; no poll started")
        print(json.dumps(run_once(config, client, sender)), flush=True)
        if not args.watch:
            break
        wait_between_polls(config, sender)


if __name__ == "__main__":
    main()
