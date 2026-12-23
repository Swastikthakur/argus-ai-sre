"""Synthetic AWS responses; no customer/cloud access or credentials."""

from datetime import timedelta
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from argus import db
from argus.api import app, limits
from argus.external_investigation import rank
from argus.production import Signal
from connectors.aws_cloudwatch import Config, WINDOWS, collect, require_private_control, run_once
from connectors.collector import Collector


@pytest.fixture
def config():
    return Config.model_validate(
        {
            "namespace": "pilot",
            "region": "ap-south-1",
            "resources": [
                {
                    "alias": "api",
                    "kind": "alb",
                    "dimensions": {"LoadBalancer": "synthetic-load-balancer", "TargetGroup": "synthetic-target-group"},
                },
                {
                    "alias": "worker",
                    "kind": "ecs",
                    "dimensions": {"ClusterName": "synthetic-cluster", "ServiceName": "synthetic-worker"},
                },
                {"alias": "database", "kind": "rds", "dimensions": {"DBInstanceIdentifier": "synthetic-db"}},
                {"alias": "queue", "kind": "sqs", "dimensions": {"QueueName": "synthetic-queue"}},
                {"alias": "server", "kind": "ec2", "dimensions": {"InstanceId": "synthetic-instance"}},
            ],
            "alarms": [{"name": "synthetic-private-alarm-name", "alias": "api-error", "service": "api"}],
        }
    )


class FakeCloudWatch:
    def __init__(self, ratio=0.3, alarm="ALARM", missing=False, partial=False):
        self.ratio, self.alarm, self.missing, self.partial = ratio, alarm, missing, partial
        self.calls = []

    def get_metric_data(self, **query):
        self.calls.append("GetMetricData")
        points = [query["StartTime"] + timedelta(minutes=i) for i in range(360)]
        rows = []
        for q in query["MetricDataQueries"]:
            metric = q["MetricStat"]["Metric"]["MetricName"]
            assert q["MetricStat"]["Period"] == 60
            value = (
                100 if metric == "RequestCount" else 100 * self.ratio if metric == "HTTPCode_Target_5XX_Count" else 2
            )
            dates = points[:-1] if self.missing and metric == "HTTPCode_Target_5XX_Count" else points
            rows.append(
                {
                    "Id": q["Id"],
                    "StatusCode": "Complete",
                    "Timestamps": dates,
                    "Values": [value] * len(dates),
                    "Label": "opaque-provider-data-must-not-export",
                }
            )
        return {"MetricDataResults": rows, **({"NextToken": "private-pagination-token"} if self.partial else {})}

    def describe_alarms(self, **query):
        self.calls.append("DescribeAlarms")
        assert query["AlarmNames"] == ["synthetic-private-alarm-name"]
        return {
            "MetricAlarms": [
                {
                    "AlarmName": query["AlarmNames"][0],
                    "StateValue": self.alarm,
                    "StateReason": "private alarm reason must not export",
                    "AlarmArn": "private-arn",
                }
            ]
        }


def test_only_safe_aggregate_fields(config):
    aws = FakeCloudWatch()
    signals, degraded = collect(config, aws)
    assert not degraded and len(signals) == 10
    assert aws.calls == ["GetMetricData", "DescribeAlarms"]
    raw = json.dumps([s.model_dump() for s in signals])
    for secret in ("synthetic-", "private-arn", "StateReason", "opaque-provider-data"):
        assert secret not in raw
    windows = {s.payload["window"]: s for s in signals if s.kind == "window"}
    assert set(windows) == set(WINDOWS)
    assert windows["5m"].payload["total"] == 500 and windows["5m"].payload["errors"] == 150
    assert windows["6h"].payload["total"] == 36000
    assert {r.service for r in signals} == {"api", "worker", "database", "queue", "server"}


def test_missing_metric_not_zero_and_partial_not_complete(config):
    for aws in (FakeCloudWatch(missing=True), FakeCloudWatch(partial=True)):
        signals, degraded = collect(config, aws)
        assert degraded and not any(s.kind == "window" for s in signals)


def test_config_and_payload_fail_closed(config):
    copy = config.model_dump()
    copy["resources"][0]["dimensions"]["Unexpected"] = "value"
    with pytest.raises(ValueError):
        Config.model_validate(copy)
    signals, _ = collect(config, FakeCloudWatch())
    data = signals[0].model_dump()
    data["payload"]["url"] = "https://private.example.test"
    with pytest.raises(ValueError):
        Signal.model_validate(data)
    data["kind"] = "log"
    data["payload"] = {"message": "Private customer row"}
    with pytest.raises(ValueError):
        Signal.model_validate(data)


def test_end_to_end_isolated_pilot(config, tmp_path, monkeypatch):
    monkeypatch.delenv("ARGUS_PUBLIC_DEMO", raising=False)
    monkeypatch.delenv("ARGUS_PRODUCTION", raising=False)
    monkeypatch.setenv("ARGUS_PROVIDER", "deterministic")
    db.configure("sqlite:///" + str(tmp_path / "aws-test.db"))
    limits.clear()
    with TestClient(app) as api:
        headers = {"Authorization": "Bearer " + api.post("/v1/auth/demo").json()["token"]}
        other = {"Authorization": "Bearer " + api.post("/v1/auth/demo").json()["token"]}
        item = api.post(
            "/v1/infrastructure/connectors", headers=headers, json={"name": "aws-monitor", "environment": "pilot"}
        ).json()
        monkeypatch.setenv("ARGUS_CONTROL_URL", "https://private.example.test")
        monkeypatch.setenv("ARGUS_CONNECTOR_TOKEN", item["token"])
        monkeypatch.setenv("ARGUS_MANAGED_CONNECTOR", "1")
        assert (
            api.post(
                "/v1/monitor/policy", headers=headers, json={"namespace": "pilot", "service": "api", "objective": 0.99}
            ).status_code
            == 201
        )

        def transport(req):
            res = api.request(req.method, req.url.path, headers=req.headers, content=req.content)
            return httpx.Response(res.status_code, content=res.content, headers=res.headers)

        with httpx.Client(transport=httpx.MockTransport(transport)) as client:
            sender = Collector(client)
            assert run_once(config, FakeCloudWatch(), sender) == {"observations": 10, "status": "healthy"}
            status = api.get("/v1/infrastructure/connectors", headers=headers).json()[0]
            assert status["integrations"]["cloudwatch"] == "healthy" and status["discovered_services"] == 5
            incidents = api.get("/v1/incidents", headers=headers).json()
            assert len(incidents) == 1 and incidents[0]["source"] == "external"
            assert api.get("/v1/monitor/signals", headers=other).json() == []
            assert api.get("/v1/monitor/policies", headers=other).json() == []
            assert api.get("/v1/monitor/policies", headers=headers).json()[0]["objective"] == 0.99
            assert api.get("/v1/infrastructure/connectors", headers=other).json() == []
            assert api.get("/v1/approvals", headers=headers).json() == []
            assert not api.get("/v1/monitor/services", headers=other).json()
            # Duplicate ingestion does not create duplicate incidents.
            assert run_once(config, FakeCloudWatch(), sender)["status"] == "healthy"
            assert len(api.get("/v1/incidents", headers=headers).json()) == 1
            monkeypatch.setenv("ARGUS_PUBLIC_DEMO", "1")
            with pytest.raises(ValueError):
                require_private_control(sender)
            # Server separately rejects external ingestion when in public mode.
            token = {"Authorization": "Bearer " + item["token"]}
            signal = collect(config, FakeCloudWatch())[0][0]
            assert (
                api.post("/v1/monitor/ingest", headers=token, json={"signals": [signal.model_dump()]}).status_code
                == 403
            )


def test_aws_evidence_cannot_reach_external_llm(monkeypatch):
    monkeypatch.setenv("ARGUS_PROVIDER", "groq")
    result = rank({"hypotheses": [], "evidence": [{"source": "cloudwatch"}]})
    assert result["usage"]["provider"] == "deterministic_aws_privacy"
    assert result["usage"]["tokens"] == 0


def test_real_sdk_shapes_with_stubbed_response(config):
    import boto3
    from botocore.stub import Stubber
    from datetime import datetime, timezone
    from connectors.aws_cloudwatch import MAX_QUERIES, metric_queries

    # Explicit non-secret fake credentials prevent any credential-chain lookup or network call.
    client = boto3.client(
        "cloudwatch", region_name=config.region, aws_access_key_id="fixture", aws_secret_access_key="fixture"
    )
    now = db.now()
    end = datetime.fromtimestamp((int(now) // 60 - 2) * 60, timezone.utc)
    params = {
        "MetricDataQueries": metric_queries(config)[0],
        "StartTime": end - timedelta(hours=6),
        "EndTime": end,
        "ScanBy": "TimestampAscending",
        "MaxDatapoints": MAX_QUERIES * 360,
    }
    fake = FakeCloudWatch()
    with Stubber(client) as stubber:
        stubber.add_response("get_metric_data", fake.get_metric_data(**params), params)
        alarms = {"AlarmNames": ["synthetic-private-alarm-name"], "AlarmTypes": ["MetricAlarm", "CompositeAlarm"]}
        stubber.add_response("describe_alarms", fake.describe_alarms(**alarms), alarms)
        signals, degraded = collect(config, client, now)
        assert len(signals) == 10 and not degraded
        stubber.assert_no_pending_responses()


@pytest.fixture
def statistics_config(config):
    data = config.model_dump()
    data["retrieval_mode"] = "get_metric_statistics"
    data["resources"] = data["resources"][:2]
    return Config.model_validate(data)


class StatisticsCloudWatch(FakeCloudWatch):
    def __init__(self, failure_at=None, invalid=None):
        super().__init__()
        self.failure_at = failure_at
        self.invalid = invalid

    def get_metric_data(self, **kwargs):
        raise AssertionError("Statistics mode must never use billed GetMetricData")

    def get_metric_statistics(self, **query):
        self.calls.append(query)
        if self.failure_at == len(self.calls):
            raise RuntimeError("private AWS exception")
        metric = query["MetricName"]
        assert query["Period"] == 60
        assert query["EndTime"] - query["StartTime"] == timedelta(hours=6)
        if metric == "TargetResponseTime":
            assert query["ExtendedStatistics"] == ["p95"] and "Statistics" not in query
            value = {"ExtendedStatistics": {"p95": 0.42}}
        else:
            assert "ExtendedStatistics" not in query
            stat = query["Statistics"][0]
            if metric in ("RequestCount", "HTTPCode_Target_5XX_Count"):
                assert stat == "Sum"
            value = {stat: 100 if metric == "RequestCount" else 30 if metric == "HTTPCode_Target_5XX_Count" else 2}
        points = [
            {"Timestamp": query["StartTime"] + timedelta(minutes=i), **value, "Unit": "None"}
            for i in reversed(range(360))
        ]
        if metric == "HTTPCode_Target_5XX_Count":
            if self.invalid == "missing":
                points.pop(0)
            elif self.invalid == "duplicate":
                points[-1]["Timestamp"] = points[0]["Timestamp"]
            elif self.invalid == "negative":
                points[0]["Sum"] = -1
            elif self.invalid == "overflow":
                points[0]["Sum"] = 10**18
            elif self.invalid == "nan":
                points[0]["Sum"] = float("nan")
            elif self.invalid == "bad_timestamp":
                points[0]["Timestamp"] = query["EndTime"]
            elif self.invalid == "fractional_timestamp":
                points[0]["Timestamp"] += timedelta(microseconds=1)
            elif self.invalid == "oversized":
                points.append(points[0])
        if metric == "TargetResponseTime" and self.invalid == "missing_percentile":
            points[0]["ExtendedStatistics"] = {}
        return {"Datapoints": points, "Label": "must-not-export"}


def test_statistics_mode_correct_sums_and_p95(statistics_config):
    aws = StatisticsCloudWatch()
    rows, degraded = collect(statistics_config, aws)
    assert not degraded and len(aws.calls) == 8  # Seven metrics, one alarm call.
    assert aws.calls[-1] == "DescribeAlarms"
    by_window = {row.payload["window"]: row.payload for row in rows if row.kind == "window"}
    assert set(by_window) == set(WINDOWS)
    for window, minutes in WINDOWS.items():
        assert by_window[window]["total"] == minutes * 100
        assert by_window[window]["errors"] == minutes * 30
    alb = next(row for row in rows if row.kind == "inventory" and row.service == "api")
    assert alb.payload["metrics"]["TargetResponseTime"] == 0.42
    assert "must-not-export" not in str(rows)


@pytest.mark.parametrize(
    "invalid",
    ["missing", "duplicate", "negative", "overflow", "nan", "bad_timestamp", "fractional_timestamp", "oversized"],
)
def test_statistics_mode_data_error_is_unknown(statistics_config, invalid):
    aws = StatisticsCloudWatch(invalid=invalid)
    rows, degraded = collect(statistics_config, aws)
    assert degraded
    assert not any(row.kind == "window" for row in rows)
    alb = next(row for row in rows if row.kind == "inventory" and row.service == "api")
    assert alb.payload["missing"] == ["HTTPCode_Target_5XX_Count"] or (
        invalid == "oversized" and "HTTPCode_Target_5XX_Count" in alb.payload["missing"]
    )


def test_statistics_missing_percentile_does_not_fabricate_value(statistics_config):
    rows, degraded = collect(statistics_config, StatisticsCloudWatch(invalid="missing_percentile"))
    assert degraded
    alb = next(row for row in rows if row.kind == "inventory" and row.service == "api")
    assert alb.payload["missing"] == ["TargetResponseTime"]
    assert len([row for row in rows if row.kind == "window"]) == len(WINDOWS)


def test_statistics_api_failure_stops_poll_no_fallback(statistics_config):
    aws = StatisticsCloudWatch(failure_at=2)
    rows, degraded = collect(statistics_config, aws)
    assert degraded and len(aws.calls) == 2
    assert not any(row.kind == "window" or row.kind == "alert" for row in rows)
    assert not any("private AWS exception" in str(row) for row in rows)


def test_statistics_request_cap(config, statistics_config):
    from connectors.aws_cloudwatch import MAX_STATISTICS_REQUESTS

    data = config.model_dump()
    data["retrieval_mode"] = "get_metric_statistics"
    with pytest.raises(ValueError, match="request budget"):
        Config.model_validate(data)
    # Exact cap: ALB (5), RDS (6), optional alarms (1).
    data["resources"] = [data["resources"][0], data["resources"][2]]
    at_cap = Config.model_validate(data)
    assert at_cap.statistics_request_count() == MAX_STATISTICS_REQUESTS
    aws = StatisticsCloudWatch()
    collect(at_cap, aws)
    assert len(aws.calls) == MAX_STATISTICS_REQUESTS
    # Guard remains in place even if a model is mutated after validation.
    statistics_config.resources = config.resources
    aws = StatisticsCloudWatch()
    with pytest.raises(ValueError, match="request budget"):
        collect(statistics_config, aws)
    assert not aws.calls
    assert config.retrieval_mode == "get_metric_data"  # Prior behavior retained.


def test_statistics_mode_sdk_contract(statistics_config):
    import boto3
    from botocore.stub import Stubber
    from datetime import datetime, timezone
    from argus.aws_metrics import METRICS, NAMESPACES, DIMENSIONS

    client = boto3.client(
        "cloudwatch",
        region_name=statistics_config.region,
        aws_access_key_id="fixture",
        aws_secret_access_key="fixture",
    )
    now = db.now()
    end = datetime.fromtimestamp((int(now) // 60 - 2) * 60, timezone.utc)
    fake = StatisticsCloudWatch()
    with Stubber(client) as stubber:
        for resource in statistics_config.resources:
            for metric, stat in METRICS[resource.kind].items():
                params = {
                    "Namespace": NAMESPACES[resource.kind],
                    "MetricName": metric,
                    "Dimensions": [{"Name": k, "Value": resource.dimensions[k]} for k in DIMENSIONS[resource.kind]],
                    "StartTime": end - timedelta(hours=6),
                    "EndTime": end,
                    "Period": 60,
                    ("ExtendedStatistics" if stat == "p95" else "Statistics"): [stat],
                }
                stubber.add_response("get_metric_statistics", fake.get_metric_statistics(**params), params)
        alarms = {"AlarmNames": ["synthetic-private-alarm-name"], "AlarmTypes": ["MetricAlarm", "CompositeAlarm"]}
        stubber.add_response("describe_alarms", fake.describe_alarms(**alarms), alarms)
        rows, degraded = collect(statistics_config, client, now)
        assert len(rows) == 7 and not degraded
        stubber.assert_no_pending_responses()
