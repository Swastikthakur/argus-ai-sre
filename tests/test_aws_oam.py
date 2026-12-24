"""OAM shape and privacy tests using only local synthetic fixtures."""

from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
import subprocess
import sys

import boto3
from botocore.stub import Stubber
import pytest

from argus.aws_metrics import METRICS, NAMESPACES
from connectors.aws_cloudwatch import maximum_attempts_31d
from connectors.aws_oam import (
    ApprovalManifest,
    OAMConfig,
    canonical_digest,
    dry_summary,
    request_plan,
    sink_policy,
    validate_sink_policy,
)


def config_data():
    resources = []
    dimensions = {
        "alb": ("LoadBalancer", "TargetGroup"),
        "ecs": ("ClusterName", "ServiceName"),
        "rds": ("DBInstanceIdentifier",),
        "sqs": ("QueueName",),
        "ec2": ("InstanceId",),
    }
    for kind, count in (("ecs", 7), ("ec2", 3), ("alb", 5), ("rds", 2), ("sqs", 2)):
        for _ in range(count):
            ordinal = len(resources) + 1
            resources.append(
                {
                    "alias": f"resource-{ordinal:02}",
                    "kind": kind,
                    "dimensions": {key: f"synthetic-{ordinal}-{key}" for key in dimensions[kind]},
                }
            )
    return {
        "source_account_id": "111111111111",
        "monitoring_account_id": "222222222222",
        "poll_interval_seconds": 660,
        "metrics": {
            "namespace": "metrics-pilot",
            "region": "ap-south-2",
            "retrieval_mode": "get_metric_data",
            "resources": resources,
        },
    }


def approval_for(cfg, raw=None):
    counts = Counter(r.kind for r in cfg.metrics.resources)
    query_count = sum(len(METRICS[k]) * n for k, n in counts.items())
    return ApprovalManifest(
        config_file_sha256=hashlib.sha256(raw or b"fixture").hexdigest(),
        config_canonical_sha256=canonical_digest(cfg),
        region=cfg.metrics.region,
        resource_counts=dict(counts),
        namespaces=[NAMESPACES[k] for k in counts],
        poll_interval_seconds=cfg.poll_interval_seconds,
        metric_queries_per_poll=query_count,
        max_metric_queries_31_days=maximum_attempts_31d(query_count, cfg.poll_interval_seconds),
        source_alarms=False,
    )


def test_query_plan_is_exact_and_sdk_compatible():
    cfg = OAMConfig.model_validate(config_data())
    now = datetime(2026, 12, 24, tzinfo=timezone.utc).timestamp()
    plan = request_plan(cfg, approval_for(cfg), now)
    expected = [
        ("AWS/ECS", "CPUUtilization", "Average"),
        ("AWS/ECS", "MemoryUtilization", "Average"),
    ]
    assert len(plan["MetricDataQueries"]) == 61
    assert all(q["AccountId"] == cfg.source_account_id for q in plan["MetricDataQueries"])
    for query, (namespace, metric, stat) in zip(plan["MetricDataQueries"], expected):
        assert query["AccountId"] == cfg.source_account_id
        assert query["MetricStat"]["Metric"]["Namespace"] == namespace
        assert query["MetricStat"]["Metric"]["MetricName"] == metric
        assert query["MetricStat"]["Stat"] == stat
        assert "Expression" not in query and query["ReturnData"] is True
    client = boto3.client(
        "cloudwatch",
        region_name=cfg.metrics.region,
        aws_access_key_id="fixture",
        aws_secret_access_key="fixture",
    )
    with Stubber(client) as stub:
        stub.add_response("get_metric_data", {"MetricDataResults": []}, plan)
        assert client.get_metric_data(**plan) == {"MetricDataResults": []}
        stub.assert_no_pending_responses()


@pytest.mark.parametrize(
    "invalid",
    [
        "same_account",
        "alarm",
        "statistics",
        "alias",
        "namespace",
        "extra",
        "short",
        "region",
        "long",
        "fewer",
        "kind",
        "duplicate",
    ],
)
def test_scope_rejected(invalid):
    data = config_data()
    if invalid == "same_account":
        data["monitoring_account_id"] = data["source_account_id"]
    elif invalid == "alarm":
        data["metrics"]["alarms"] = [{"name": "private", "alias": "alarm-01", "service": "resource-01"}]
    elif invalid == "statistics":
        data["metrics"]["retrieval_mode"] = "get_metric_statistics"
    elif invalid == "alias":
        data["metrics"]["resources"][0]["alias"] = "private-real-name"
    elif invalid == "namespace":
        data["metrics"]["namespace"] = "unapproved"
    elif invalid == "extra":
        data["unexpected"] = "source-role"
    elif invalid == "short":
        data["poll_interval_seconds"] = 60
    elif invalid == "region":
        data["metrics"]["region"] = "ap-south-1"
    elif invalid == "long":
        data["poll_interval_seconds"] = 661
    elif invalid == "fewer":
        data["metrics"]["resources"].pop()
    elif invalid == "kind":
        data["metrics"]["resources"][0]["kind"] = "ec2"
        data["metrics"]["resources"][0]["dimensions"] = {"InstanceId": "other"}
    elif invalid == "duplicate":
        data["metrics"]["resources"][1]["dimensions"] = data["metrics"]["resources"][0]["dimensions"]
    with pytest.raises(ValueError):
        cfg = OAMConfig.model_validate(data)
        request_plan(cfg, approval_for(OAMConfig.model_validate(config_data())), 1798070400)


def test_post_validation_mutation_rejected():
    cfg = OAMConfig.model_validate(config_data())
    approval = approval_for(cfg)
    cfg.metrics.resources[0].dimensions["ServiceName"] = "synthetic-altered"
    with pytest.raises(ValueError):
        request_plan(cfg, approval, 1798070400)


def test_cli_reports_counts_without_secrets_or_live_flag(tmp_path):
    path = tmp_path / "private.json"
    path.write_text(json.dumps(config_data()))
    path.chmod(0o600)
    cfg = OAMConfig.model_validate(config_data())
    approval = approval_for(cfg, path.read_bytes())
    manifest = tmp_path / "approval.json"
    manifest.write_text(approval.model_dump_json())
    manifest.chmod(0o600)
    args = [
        sys.executable,
        "-m",
        "connectors.aws_oam",
        "--config",
        str(path),
        "--approval",
        str(manifest),
        "--approval-sha256",
        hashlib.sha256(manifest.read_bytes()).hexdigest(),
    ]
    env = {**os.environ, "AWS_EC2_METADATA_DISABLED": "true"}
    result = subprocess.run(args, env=env, text=True, capture_output=True, check=True)
    summary = json.loads(result.stdout)
    assert summary == dry_summary(cfg, approval)
    assert summary["live_enabled"] is False and summary["source_cost_verified"] is False
    assert summary["source_alarm_states"] == "unavailable"
    assert summary["max_metric_queries_31_days"] == 247599
    assert all(x not in result.stdout for x in ("111111111111", "222222222222", "synthetic-"))
    for flag in ("--live", "--watch"):
        blocked = subprocess.run(args + [flag], env=env, text=True, capture_output=True)
        assert blocked.returncode != 0 and not blocked.stdout
    manifest.write_text(manifest.read_text() + " ")
    blocked = subprocess.run(args, env=env, text=True, capture_output=True)
    assert blocked.returncode != 0 and not blocked.stdout
    manifest.write_text(approval.model_dump_json())
    path.chmod(0o644)
    blocked = subprocess.run(args, env=env, text=True, capture_output=True)
    assert blocked.returncode != 0 and not blocked.stdout


def test_exact_policy():
    cfg = OAMConfig.model_validate(config_data())
    policy = sink_policy(cfg.source_account_id)
    validate_sink_policy(cfg, approval_for(cfg), policy)
    statement = policy["Statement"][0]
    assert statement["Principal"] == {"AWS": "arn:aws:iam::111111111111:root"}
    assert statement["Action"] == ["oam:CreateLink", "oam:UpdateLink"]
    assert statement["Condition"] == {
        "ForAllValues:StringEquals": {"oam:ResourceTypes": ["AWS::CloudWatch::Metric"]},
        "Null": {"oam:ResourceTypes": "false"},
    }


@pytest.mark.parametrize("change", ["principal", "resource_type", "missing", "extra_statement", "action"])
def test_broader_sink_policy_rejected(change):
    cfg = OAMConfig.model_validate(config_data())
    policy = sink_policy(cfg.source_account_id)
    statement = policy["Statement"][0]
    if change == "principal":
        statement["Principal"] = "*"
    elif change == "resource_type":
        statement["Condition"]["ForAllValues:StringEquals"]["oam:ResourceTypes"].append("AWS::Logs::LogGroup")
    elif change == "missing":
        statement["Condition"].pop("Null")
    elif change == "extra_statement":
        policy["Statement"].append({"Effect": "Allow"})
    else:
        statement["Action"].append("oam:*")
    with pytest.raises(ValueError):
        validate_sink_policy(cfg, approval_for(cfg), policy)


def test_private_input_bound_digest_and_duplicates(tmp_path):
    from connectors.aws_oam import private_json

    path = tmp_path / "config.json"
    path.write_text('{"x": 1}')
    path.chmod(0o600)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert private_json(path, digest) == {"x": 1}
    path.write_text('{"x": 2}')
    with pytest.raises(ValueError, match="checksum"):
        private_json(path, digest)
    link = tmp_path / "symlink"
    link.symlink_to(path)
    with pytest.raises(OSError):
        private_json(link)
    path.write_text('{"x": 1, "x": 2}')
    with pytest.raises(ValueError, match="Duplicate"):
        private_json(path)
    path.write_text('{"x": NaN}')
    with pytest.raises(ValueError, match="Invalid JSON"):
        private_json(path)


def test_full_scale_synthetic_plan():
    cfg = OAMConfig.model_validate(config_data())
    approval = approval_for(cfg)
    summary = dry_summary(cfg, approval)
    assert summary["resources"] == 19 and summary["metric_queries_per_poll"] == 61
    assert summary["max_metric_queries_31_days"] == 247599
    assert summary["max_api_batches_31_days"] == 4059
    assert summary["max_api_batches_per_poll"] == 1
    assert len(request_plan(cfg, approval, 1798070400)["MetricDataQueries"]) == 61


def test_second_customer_profile_dynamic():
    data = config_data()
    data["metrics"]["resources"] = data["metrics"]["resources"][:2]
    data["metrics"]["region"] = "us-west-2"
    data["poll_interval_seconds"] = 900
    cfg = OAMConfig.model_validate(data)
    approval = approval_for(cfg)
    summary = dry_summary(cfg, approval)
    assert summary["resources"] == 2
    assert summary["metric_queries_per_poll"] == 4
    assert summary["poll_interval_seconds"] == 900
    assert len(request_plan(cfg, approval, 1798070400)["MetricDataQueries"]) == 4


@pytest.mark.parametrize(
    "field,value",
    [
        ("source_alarms", True),
        ("namespaces", ["AWS/ECS", "AWS/Logs"]),
        ("metric_queries_per_poll", 62),
        ("max_metric_queries_31_days", 1),
        ("resource_counts", {"ecs": True}),
    ],
)
def test_approval_inconsistent_rejected(field, value):
    approval = approval_for(OAMConfig.model_validate(config_data())).model_dump()
    approval[field] = value
    with pytest.raises(ValueError):
        ApprovalManifest.model_validate(approval)


def test_owner_architecture_manifest_exact_scope_offline():
    from argus.restricted_dependency_manifest import Manifest
    from connectors.aws_oam import verify_against_approved_config
    from uuid import uuid4

    config = OAMConfig.model_validate(config_data())
    approval = approval_for(config)
    fixture = Manifest.model_validate({
        "version": 1, "workspace_id": str(uuid4()), "approved_config_sha256": canonical_digest(config),
        "approved_at": 1798110000, "expires_at": 1798113600,
        "resources": [{"alias": r.alias, "resource_type": r.kind} for r in config.metrics.resources],
        "edges": [{"source": "resource-01", "target": "resource-18", "relation": "publishes",
                   "provenance": "owner-declared"}],
    })
    assert verify_against_approved_config(fixture, config, approval) == fixture
    assert "synthetic-" not in fixture.model_dump_json()
    mismatch = fixture.model_copy(update={"resources": fixture.resources[:-1], "edges": []})
    with pytest.raises(ValueError, match="independent approved metric scope"):
        verify_against_approved_config(mismatch, config, approval)
