"""No actual session, credentials, AWS calls or ingestion transport."""

from dataclasses import replace
from datetime import datetime, timezone
import json
import time
from types import SimpleNamespace

import pytest

from connectors.aws_cloudwatch import metric_queries
from connectors.aws_oam import OAMConfig
from connectors.aws_oam_adapter import build_injected_clients, deliver_to_injected_sink, restricted_batch
from connectors.aws_oam_guard import Blocked, ExecutionLease, filter_metrics
from test_aws_oam import config_data, approval_for
from test_aws_oam_guard import write_private


@pytest.fixture
def runtime(tmp_path):
    cfg = OAMConfig.model_validate(config_data())
    config_path = tmp_path / "config"
    approval_path = tmp_path / "approval"
    lease_path = tmp_path / "lease"
    stop_path = tmp_path / "stop"
    price_evidence_path = tmp_path / "price"
    raw = json.dumps(config_data()).encode()
    write_private(config_path, raw)
    approval = approval_for(cfg, raw)
    now = int(time.time())
    approval_sha = write_private(approval_path, approval.model_dump_json().encode())
    write_private(stop_path, b'{"state":"run"}')
    lease = ExecutionLease(
        approval_sha256=approval_sha,
        role_arn="arn:aws:iam::222222222222:role/fixture-role",
        role_id="AROA" + "A" * 16,
        region="ap-south-2",
        not_before=now - 1,
        expires_at=now + 800,
        monitoring_cost_ceiling_minor=100,
        currency="INR",
        owner_monitoring_confirmed=True,
        owner_bounded_poll_confirmed=True,
    )
    lease_sha = write_private(lease_path, lease.model_dump_json().encode())
    data = {
        "approval_sha256": approval_sha,
        "lease_sha256": lease_sha,
        "profile_name": "fixture",
        "credential_method": "sso",
        "region": "ap-south-2",
        "currency": "INR",
        "metric_unit_nano_minor": 100,
        "identity_unit_nano_minor": 100,
        "price_verified_at": now - 1,
        "price_verified_until": now + 900,
    }
    evidence = {k: data[k] for k in ("region", "currency", "metric_unit_nano_minor", "identity_unit_nano_minor")}
    evidence.update(verified_at=now - 1, source="https://example.test/synthetic-price")
    data["price_evidence_sha256"] = write_private(price_evidence_path, json.dumps(evidence).encode())
    path = tmp_path / "runtime"
    digest = write_private(path, json.dumps(data).encode())
    return dict(
        config_path=config_path,
        approval_path=approval_path,
        lease_path=lease_path,
        stop_path=stop_path,
        price_evidence_path=price_evidence_path,
        runtime_path=path,
        runtime_sha256=digest,
        approval_sha256=approval_sha,
        lease_sha256=lease_sha,
        now=now,
        environment={},
    ), data


class FakeSession:
    def __init__(self, now):
        self.profile_name = "fixture"
        self.region_name = "ap-south-2"
        self.calls = []
        self.credentials = SimpleNamespace(
            method="sso",
            _expiry_time=datetime.fromtimestamp(now + 1200, timezone.utc),
            get_frozen_credentials=lambda: SimpleNamespace(
                access_key="fixture-access", secret_key="fixture-secret", token="fixture-session"
            ),
        )

    def get_credentials(self):
        return self.credentials

    def client(self, service, **kwargs):
        self.calls.append((service, kwargs))
        return SimpleNamespace(
            meta=SimpleNamespace(
                endpoint_url=kwargs["endpoint_url"], region_name=kwargs["region_name"], config=kwargs["config"]
            )
        )


def test_pinned_clients_same_session(runtime):
    args, _ = runtime
    session = FakeSession(args["now"])
    calls = []

    def factory(**kwargs):
        calls.append(kwargs)
        return session

    sts, cw = build_injected_clients(**args, session_factory=factory)
    assert len(calls) == 1 and len(session.calls) == 2
    assert sts.meta.endpoint_url == "https://sts.ap-south-2.amazonaws.com"
    assert cw.meta.endpoint_url == "https://monitoring.ap-south-2.amazonaws.com"
    for _, kwargs in session.calls:
        assert kwargs["aws_session_token"] == "fixture-session"
        assert kwargs["verify"] is True
        assert kwargs["config"].retries["total_max_attempts"] == 1
        assert kwargs["config"].connect_timeout == 3 and kwargs["config"].read_timeout == 8
        assert kwargs["config"].ignore_configured_endpoint_urls is True
        assert kwargs["config"].proxies == {}


@pytest.mark.parametrize(
    "failure", ["static", "no_token", "expired", "wrong_profile", "price", "expired_price", "env", "bad_digest"]
)
def test_adapter_refuses_before_clients(runtime, failure):
    args, data = runtime
    session = FakeSession(args["now"])
    if failure == "static":
        session.credentials.method = "shared-credentials-file"
    elif failure == "no_token":
        session.credentials.get_frozen_credentials = lambda: SimpleNamespace(access_key="x", secret_key="y", token=None)
    elif failure == "expired":
        session.credentials._expiry_time = datetime.fromtimestamp(args["now"], timezone.utc)
    elif failure == "wrong_profile":
        session.profile_name = "default"
    elif failure == "price":
        data["metric_unit_nano_minor"] = 1_000_000_000
    elif failure == "expired_price":
        data["price_verified_until"] = args["now"] - 1
    elif failure == "env":
        args["environment"] = {"AWS_ENDPOINT_URL_CLOUDWATCH": "https://wrong.test"}
    elif failure == "bad_digest":
        args["runtime_sha256"] = None
    if failure in ("price", "expired_price"):
        evidence = json.loads(args["price_evidence_path"].read_text())
        evidence["metric_unit_nano_minor"] = data["metric_unit_nano_minor"]
        data["price_evidence_sha256"] = write_private(args["price_evidence_path"], json.dumps(evidence).encode())
        args["runtime_sha256"] = write_private(args["runtime_path"], json.dumps(data).encode())
    with pytest.raises(Blocked):
        build_injected_clients(**args, session_factory=lambda **kw: session)
    assert not session.calls


class Sink:
    def __init__(self, restricted=True):
        self.restricted = restricted
        self.sent = []

    def config(self):
        return {
            "public": False,
            "production": True,
            "restricted_metrics_only": self.restricted,
            "provider": "deterministic",
        }

    def send(self, signals):
        self.sent.extend(signals)


def test_filtered_results_ingested_as_numeric_unknown():
    cfg = OAMConfig.model_validate(config_data())
    approval = approval_for(cfg)
    end = int(time.time() // 60 * 60)
    _, mapping = metric_queries(cfg.metrics)
    response = {
        "MetricDataResults": [
            {
                "Id": "q0",
                "StatusCode": "Complete",
                "Label": "not transmitted",
                "Values": [0.0],
                "Timestamps": [datetime.fromtimestamp(end - 60, timezone.utc)],
            }
        ]
    }
    plan = {
        "StartTime": datetime.fromtimestamp(end - 21600, timezone.utc),
        "EndTime": datetime.fromtimestamp(end, timezone.utc),
    }
    result = filter_metrics(cfg, plan, response)
    batch, degraded = restricted_batch(cfg, approval, result, end)
    assert len(batch.signals) == 19 and degraded
    sink = Sink()
    sink.send(batch.signals)
    alias, metric = mapping["q0"]
    first = next(row for row in sink.sent if row.service == alias)
    assert first.payload["metrics"] == {metric: 0.0}
    assert first.payload["missing"]
    assert all(row.kind == "inventory" and row.source == "cloudwatch" for row in sink.sent)
    assert "not transmitted" not in repr(sink.sent)
    assert "111111111111" not in repr(sink.sent)
    assert sink.sent[1].payload["metrics"] == {}


@pytest.mark.parametrize("bad", ["unknown_alias", "nan", "extra"])
def test_reject_ingestion(bad):
    cfg = OAMConfig.model_validate(config_data())
    approval = approval_for(cfg)
    end = int(time.time() // 60 * 60)
    _, mapping = metric_queries(cfg.metrics)
    result = [
        {"resource": alias, "metric": metric, "samples": [], "status": "unknown"} for alias, metric in mapping.values()
    ]
    sink = Sink(restricted=bad != "public_profile")
    if bad == "unknown_alias":
        result[0]["resource"] = "resource-30"
    elif bad == "nan":
        result[0]["samples"] = [{"observed": end - 60, "value": float("nan")}]
        result[0]["status"] = "observed"
    elif bad == "extra":
        result[0]["secret"] = "private"
    with pytest.raises(Blocked):
        restricted_batch(cfg, approval, result, end)
    assert not sink.sent


def test_complete_alb_window_only():
    cfg = OAMConfig.model_validate(config_data())
    approval = approval_for(cfg)
    end = int(time.time() // 60 * 60)
    _, mapping = metric_queries(cfg.metrics)
    result = []
    for alias, metric in mapping.values():
        samples = []
        if metric in {"RequestCount", "HTTPCode_Target_5XX_Count"}:
            samples = [
                {"observed": stamp, "value": 10 if metric == "RequestCount" else 1}
                for stamp in range(end - 300, end, 60)
            ]
        result.append(
            {"resource": alias, "metric": metric, "samples": samples, "status": "observed" if samples else "unknown"}
        )
    batch, degraded = restricted_batch(cfg, approval, result, end)
    windows = [row for row in batch.signals if row.kind == "window"]
    assert len(windows) == 5 and degraded
    assert all(
        row.payload["window"] == "5m" and row.payload["total"] == 50 and row.payload["errors"] == 5 for row in windows
    )


@pytest.mark.parametrize(
    "scenario",
    ["ok", "wrong_end", "stop_after_request", "stop_during_profile", "expired", "public_profile", "wrong_lease"],
)
def test_offline_adapter_guard_ingest_round_trip(runtime, scenario):
    from connectors.aws_oam_guard import guarded_once, JOURNAL_HEADER
    from test_aws_oam_guard import Fake

    args, _ = runtime
    session = FakeSession(args["now"])
    captured = {}
    mocks = []

    def client(service, **kwargs):
        fake = Fake()
        fake.meta = SimpleNamespace(
            endpoint_url=kwargs["endpoint_url"], region_name=kwargs["region_name"], config=kwargs["config"]
        )
        original_response = fake.response

        def response(plan):
            captured["end"] = int(plan["EndTime"].timestamp())
            return original_response(plan)

        fake.response = response
        mocks.append(fake)
        return fake

    session.client = client
    sts, cw = build_injected_clients(**args, session_factory=lambda **kw: session)
    journal_path = args["config_path"].parent / "journal"
    journal_path.parent.chmod(0o700)
    write_private(journal_path, JOURNAL_HEADER)
    result = guarded_once(
        **{
            k: args[k]
            for k in ("config_path", "approval_path", "approval_sha256", "lease_path", "lease_sha256", "stop_path")
        },
        journal_path=journal_path,
        sts=sts,
        cloudwatch=cw,
        clock=lambda: args["now"],
        result_envelope=True,
    )
    assert result.end == captured["end"]
    sink = Sink(restricted=scenario != "public_profile")
    delivery = {
        k: args[k]
        for k in ("config_path", "approval_path", "approval_sha256", "lease_path", "lease_sha256", "stop_path")
    }
    delivery["clock"] = lambda: args["now"]
    if scenario == "wrong_end":
        result = replace(result, end=result.end + 60)
    elif scenario == "stop_after_request":
        write_private(args["stop_path"], b'{"state":"stop"}')
    elif scenario == "stop_during_profile":

        def profile():
            write_private(args["stop_path"], b'{"state":"stop"}')
            return Sink().config()

        sink.config = profile
    elif scenario == "expired":
        delivery["clock"] = lambda: args["now"] + 900
    elif scenario == "wrong_lease":
        delivery["lease_sha256"] = "c" * 64
    if scenario == "ok":
        report = deliver_to_injected_sink(result, **delivery, sink=sink)
        assert report == {"observations": 19, "status": "degraded"}
        assert len(sink.sent) == 19
        assert all(row.observed == captured["end"] for row in sink.sent)
    else:
        with pytest.raises(Blocked):
            deliver_to_injected_sink(result, **delivery, sink=sink)
        assert not sink.sent
    assert sum(m.identity_calls for m in mocks) == 1
    assert sum(m.metric_calls for m in mocks) == 1


def test_stopped_before_session_factory(runtime):
    args, _ = runtime
    write_private(args["stop_path"], b'{"state":"stop"}')

    def factory(**kw):
        pytest.fail("Factory must not run")

    with pytest.raises(Blocked):
        build_injected_clients(**args, session_factory=factory)
