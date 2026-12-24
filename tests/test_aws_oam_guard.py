"""Offline-only safety tests; fake clients are intentionally not AWS SDK."""

from datetime import timedelta
import hashlib
import json
from types import SimpleNamespace

import pytest

from connectors.aws_oam import OAMConfig
from connectors.aws_oam_guard import Blocked, JOURNAL_HEADER, guarded_once, open_journal
from test_aws_oam import approval_for, config_data


class Fake:
    def __init__(self):
        self.meta = SimpleNamespace(region_name="ap-south-2", config=SimpleNamespace(retries={"total_max_attempts": 1}))
        self.identity_calls = 0
        self.metric_calls = 0
        self.account = "222222222222"
        self.after_identity = lambda: None
        self.response = lambda plan: {
            "MetricDataResults": [
                {
                    "Id": "q0",
                    "StatusCode": "Complete",
                    "Label": "private-ignored",
                    "Timestamps": [plan["StartTime"] + timedelta(minutes=1)],
                    "Values": [1.5],
                }
            ]
        }

    def get_caller_identity(self):
        self.identity_calls += 1
        self.after_identity()
        return {
            "Account": self.account,
            "Arn": f"arn:aws:sts::{self.account}:assumed-role/fixture-role/session",
            "UserId": "AROA" + "A" * 16 + ":session",
        }

    def get_metric_data(self, **plan):
        self.metric_calls += 1
        assert len(plan["MetricDataQueries"]) == 61
        assert all(q["AccountId"] == "111111111111" for q in plan["MetricDataQueries"])
        return self.response(plan)


def write_private(path, raw):
    path.write_bytes(raw)
    path.chmod(0o600)
    return hashlib.sha256(raw).hexdigest()


@pytest.fixture
def run(tmp_path):
    tmp_path.chmod(0o700)
    config = tmp_path / "config"
    approval = tmp_path / "approval"
    lease = tmp_path / "lease"
    stop = tmp_path / "stop"
    journal = tmp_path / "journal"
    raw = json.dumps(config_data()).encode()
    write_private(config, raw)
    approved = approval_for(OAMConfig.model_validate(config_data()), raw)
    approval_digest = write_private(approval, approved.model_dump_json().encode())
    now = 1798070400
    lease_data = {
        "approval_sha256": approval_digest,
        "role_arn": "arn:aws:iam::222222222222:role/fixture-role",
        "role_id": "AROA" + "A" * 16,
        "region": "ap-south-2",
        "not_before": now - 1,
        "expires_at": now + 800,
        "monitoring_cost_ceiling_minor": 100,
        "currency": "INR",
        "owner_monitoring_confirmed": True,
        "owner_bounded_poll_confirmed": True,
    }
    lease_digest = write_private(lease, json.dumps(lease_data).encode())
    write_private(stop, b'{"state":"run"}')
    write_private(journal, JOURNAL_HEADER)
    fake = Fake()
    args = dict(
        config_path=config,
        approval_path=approval,
        approval_sha256=approval_digest,
        lease_path=lease,
        lease_sha256=lease_digest,
        stop_path=stop,
        journal_path=journal,
        sts=fake,
        cloudwatch=fake,
        clock=lambda: now,
    )
    return args, fake, lease_data


@pytest.mark.parametrize(
    "failure", ["stop", "missing_stop", "missing_journal", "expired", "digest", "retry", "region", "fake_confirmation"]
)
def test_blocked_before_calls(run, failure):
    args, fake, lease_data = run
    if failure == "stop":
        write_private(args["stop_path"], b'{"state":"stop"}')
    elif failure == "missing_stop":
        args["stop_path"].unlink()
    elif failure == "missing_journal":
        args["journal_path"].unlink()
    elif failure == "expired":
        args["clock"] = lambda: 1798071400
    elif failure == "digest":
        args["lease_sha256"] = None
    elif failure == "retry":
        fake.meta.config.retries = {"total_max_attempts": 2}
    elif failure == "region":
        fake.meta.region_name = "ap-south-1"
    elif failure == "fake_confirmation":
        lease_data["owner_monitoring_confirmed"] = 1
        args["lease_sha256"] = write_private(args["lease_path"], json.dumps(lease_data).encode())
    with pytest.raises(Blocked):
        guarded_once(**args)
    assert fake.identity_calls == fake.metric_calls == 0


def test_identity_mismatch_and_consumed(run):
    args, fake, _ = run
    fake.account = "333333333333"
    with pytest.raises(Blocked, match="identity|role"):
        guarded_once(**args)
    assert fake.identity_calls == 1 and fake.metric_calls == 0
    with pytest.raises(Blocked):
        guarded_once(**args)
    assert fake.identity_calls == 1 and fake.metric_calls == 0


def test_once_and_durable_replay_rejected(run):
    args, fake, _ = run
    result = guarded_once(**args)
    assert len(result) == 61
    assert result[0]["samples"][0]["value"] == 1.5
    assert result[1]["status"] == "unknown"
    assert "private-ignored" not in str(result) and "111111111111" not in str(result)
    assert fake.identity_calls == fake.metric_calls == 1
    rows = args["journal_path"].read_bytes().splitlines()
    assert len(rows) == 3
    assert json.loads(rows[-1])["count"] == 61
    restarted = Fake()
    args.update(sts=restarted, cloudwatch=restarted)
    with pytest.raises(Blocked):
        guarded_once(**args)
    assert restarted.identity_calls == restarted.metric_calls == 0


def test_stop_between_requests(run):
    args, fake, _ = run
    fake.after_identity = lambda: write_private(args["stop_path"], b'{"state":"stop"}')
    with pytest.raises(Blocked):
        guarded_once(**args)
    assert fake.identity_calls == 1 and fake.metric_calls == 0


def test_concurrency_and_budget_refusal(run):
    import os

    args, fake, _ = run
    fd = open_journal(args["journal_path"])
    try:
        with pytest.raises(Blocked):
            guarded_once(**args)
    finally:
        os.close(fd)
    assert fake.identity_calls == fake.metric_calls == 0
    now = int(args["clock"]())
    row = {
        "time": now - 700,
        "source": hashlib.sha256(b"111111111111").hexdigest(),
        "lease": "a" * 64,
        "kind": "metrics",
        "count": 61,
    }
    write_private(args["journal_path"], JOURNAL_HEADER + (json.dumps(row).encode() + b"\n") * 4059)
    with pytest.raises(Blocked, match="budget"):
        guarded_once(**args)
    assert fake.identity_calls == fake.metric_calls == 0


@pytest.mark.parametrize(
    "bad", ["pagination", "unknown_id", "nan", "duplicate", "oversized", "status", "exception", "oversized_label"]
)
def test_bad_response_no_retry(run, bad):
    args, fake, _ = run

    def response(plan):
        item = {"Id": "q0", "StatusCode": "Complete", "Timestamps": [plan["StartTime"]], "Values": [1]}
        result = {"MetricDataResults": [item]}
        if bad == "pagination":
            result["NextToken"] = "opaque"
        elif bad == "unknown_id":
            item["Id"] = "other"
        elif bad == "nan":
            item["Values"] = [float("nan")]
        elif bad == "duplicate":
            result["MetricDataResults"].append(item)
        elif bad == "oversized":
            item["Values"] = [1] * 361
            item["Timestamps"] = [plan["StartTime"]] * 361
        elif bad == "oversized_label":
            item["Label"] = "x" * 1025
        elif bad == "status":
            item["StatusCode"] = "PartialData"
        else:
            raise RuntimeError("private identifier")
        return result

    fake.response = response
    with pytest.raises(Blocked) as error:
        guarded_once(**args)
    assert "private identifier" not in str(error.value)
    assert fake.identity_calls == fake.metric_calls == 1
    with pytest.raises(Blocked):
        guarded_once(**args)
    assert fake.metric_calls == 1
