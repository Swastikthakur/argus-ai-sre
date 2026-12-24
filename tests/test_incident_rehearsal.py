import json
import os
import subprocess
import sys

import pytest

from packages.evaluation.rehearsal import digest, healthy_target, main, parse_suite, probe_observation, successful


def make_spec(*scenarios, repeats=1):
    return json.dumps({"schema_version": 1, "repeats": repeats, "scenarios": scenarios}).encode()


def scenario(**updates):
    return {"scenario_id": "synthetic-crash", "service": "payments", "kind": "service_crash", **updates}


def cli(tmp_path, raw, environment=None):
    path = tmp_path / "scenario.json"
    path.write_bytes(raw)
    return subprocess.run(
        [sys.executable, "-m", "packages.evaluation.rehearsal", str(path)],
        env=environment,
        capture_output=True,
        text=True,
        timeout=180,
    )


def test_normalized_spec_digest_and_case_limits():
    short = parse_suite(make_spec(scenario()))
    explicit = parse_suite(
        make_spec(scenario(intensity=1, fault_probes=2, held_out_probes=2, decision="approve", scope="demo"))
    )
    assert digest(short) == digest(explicit)
    assert digest(short) != digest(parse_suite(make_spec(scenario(intensity=2))))
    with pytest.raises(ValueError):
        parse_suite(make_spec(*([scenario()] * 2)))
    with pytest.raises(ValueError):
        parse_suite(make_spec(*[scenario(scenario_id=f"case-{x}") for x in range(9)], repeats=3))


@pytest.mark.parametrize(
    "raw",
    [
        make_spec(scenario(endpoint="https://not-allowed.invalid")),
        make_spec(scenario(intensity=True)),
        make_spec(scenario(fault_probes=100)),
        make_spec(scenario(held_out_probes=1)),
        b'{"schema_version":1,"schema_version":1,"scenarios":[]}',
        b"x" * 32769,
    ],
)
def test_invalid_scenario_spec_is_refused(raw):
    with pytest.raises(ValueError):
        parse_suite(raw)


def test_a_green_http_response_cannot_substitute_for_observed_healthy_dependency():
    probes = [{"trace_id": "t1", "ok": True}, {"trace_id": "t2", "ok": True}]
    rows = [
        {"trace_id": trace, "service": "orders", "status": 200, "origin_error": False, "duration_ms": 400}
        for trace in ("t1", "t2")
    ]
    # Parent spans include children and must use the actual detector threshold.
    assert healthy_target(rows, probes, "orders")
    assert not healthy_target(rows[:1], probes, "orders")
    assert not healthy_target([{**row, "duration_ms": 1400} for row in rows], probes, "orders")
    assert not healthy_target([{**row, "origin_error": True} for row in rows], probes, "orders")
    assert not healthy_target([{**row, "status": 404} for row in rows], probes, "orders")
    assert not successful([probes[0], probes[0]], 2)


def test_failed_probe_observation_keeps_actual_anomaly_and_missing_coverage():
    probes = [{"trace_id": "t1", "ok": True}, {"trace_id": "t2", "ok": True}]
    rows = [
        {
            "id": "span-a",
            "trace_id": "t1",
            "service": "gateway",
            "parent_id": None,
            "status": 200,
            "origin_error": False,
            "duration_ms": 1200,
        },
        {
            "id": "span-b",
            "trace_id": "t1",
            "service": "inventory",
            "parent_id": "span-a",
            "status": 200,
            "origin_error": False,
            "duration_ms": 20,
        },
    ]
    result = probe_observation(rows, probes, "inventory")
    assert result["successful_count"] == 2
    assert result["target_trace_count"] == result["root_trace_count"] == 1
    assert result["anomalous_count"] == 1
    assert result["anomalous_spans"] == [
        {key: rows[0][key] for key in ("id", "service", "status", "origin_error", "duration_ms")}
    ]


def test_actual_api_replay_refuses_ambient_connections_and_respects_negative_decisions(tmp_path):
    # If the runner accidentally inherited the URL, this path would be created.
    sentinel = tmp_path / "must-not-be-used.db"
    raw = make_spec(
        scenario(),
        scenario(scenario_id="reject", service="inventory", decision="reject"),
        scenario(scenario_id="stop", service="users", decision="emergency_stop"),
        scenario(
            scenario_id="real-readiness",
            scope="control_plane",
            service="argus-api",
            kind="database_unavailable",
            decision="restore_fixture",
        ),
        repeats=2,
    )
    environment = {
        **os.environ,
        "ARGUS_DATABASE_URL": f"sqlite:///{sentinel}",
        "ARGUS_PRODUCTION": "1",
        "ARGUS_RESTRICTED_METRICS_ONLY": "1",
        "ARGUS_DEMO_MODE": "distributed",
        "ARGUS_PROVIDER": "groq",
        "ARGUS_LLM_BASE_URL": "https://not-allowed.invalid",
        "ARGUS_OTLP_ENDPOINT": "https://not-allowed.invalid",
        "ARGUS_REDIS_URL": "redis://not-allowed.invalid",
    }
    result = cli(tmp_path, raw, environment)
    assert result.returncode == 0, result.stdout + result.stderr
    assert not sentinel.exists()
    report = json.loads(result.stdout)
    assert report["suite_digest"] == digest(parse_suite(raw))
    assert report["environment"] == "disposable_synthetic_api" and report["provider"] == "deterministic"
    cases = report["cases"]
    assert len(cases) == 8 and len({row["run_id"] for row in cases}) == 8
    assert all(row["passed"] for row in cases)
    assert len({row["scenario_digest"] for row in cases}) == 4
    for row in cases:
        if row["scope"] == "control_plane":
            assert row["recovery_verified"] and row["checks"]["durable_state_preserved"]
            assert row["evidence"]["unavailable_probe_statuses"] == [503, 503]
            assert row["evidence"]["ready_probe_statuses"] == [200, 200]
        elif row["decision"] == "approve":
            assert row["recovery_verified"] and row["checks"]["tenant_isolated"] and row["checks"]["audit_valid"]
            assert len(row["evidence"]["recovery_probe_trace_ids"]) == 3
            assert len(row["evidence"]["held_out_trace_ids"]) == 2
            assert row["evidence"]["recovery_observation"]["root_trace_count"] == 3
            assert row["evidence"]["recovery_observation"]["target_trace_count"] == 3
            assert row["evidence"]["recovery_observation"]["anomalous_count"] == 0
            assert not set(row["evidence"]["recovery_probe_trace_ids"]) & set(row["evidence"]["held_out_trace_ids"])
        else:
            assert not row["recovery_verified"] and row["checks"]["decision_enforced"]
            assert "recovery_probe_trace_ids" not in row["evidence"]
    assert report["passed"]


def test_unsupported_runtime_target_is_rejected_without_report(tmp_path):
    result = cli(tmp_path, make_spec(scenario(service="external-host")))
    assert result.returncode == 2
    assert not result.stdout


def test_worker_timeout_does_not_emit_partial_success(tmp_path, monkeypatch, capsys):
    path = tmp_path / "scenario.json"
    path.write_bytes(make_spec(scenario()))
    monkeypatch.setattr(sys, "argv", ["rehearsal", str(path)])

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("worker", kwargs["timeout"])

    monkeypatch.setattr(subprocess, "run", timeout)
    assert main() == 2
    captured = capsys.readouterr()
    assert not captured.out and "TimeoutExpired" in captured.err
