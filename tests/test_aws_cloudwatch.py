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
