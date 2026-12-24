"""Replay approved synthetic failure scenarios through ARGUS's real embedded API.

This is an offline rehearsal, not an authorization or proof of production recovery.
Only a disposable SQLite DB and freshly generated synthetic workspace are used.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Literal
from types import SimpleNamespace

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

MAX_SPEC_BYTES = 32_768
MAX_CASES = 24
TIMEOUT_SECONDS = 180
SCHEMA_VERSION = 1


class Scenario(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    scenario_id: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
    scope: Literal["demo", "control_plane"] = "demo"
    service: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,31}$")
    kind: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,47}$")
    intensity: int = Field(default=1, ge=1, le=3)
    fault_probes: int = Field(default=2, ge=1, le=5)
    held_out_probes: int = Field(default=2, ge=2, le=5)
    decision: Literal["approve", "reject", "emergency_stop", "restore_fixture"] = "approve"


class Suite(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    schema_version: Literal[1]
    repeats: int = Field(default=1, ge=1, le=3)
    scenarios: list[Scenario] = Field(min_length=1, max_length=MAX_CASES)

    @model_validator(mode="after")
    def bounded_unique_cases(self):
        if len(self.scenarios) * self.repeats > MAX_CASES:
            raise ValueError(f"A suite may execute at most {MAX_CASES} cases")
        if len({case.scenario_id for case in self.scenarios}) != len(self.scenarios):
            raise ValueError("Scenario identifiers must be unique")
        return self


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key in scenario specification")
        result[key] = value
    return result


def parse_suite(raw: bytes) -> Suite:
    if len(raw) > MAX_SPEC_BYTES:
        raise ValueError("Scenario specification exceeds size limit")
    return Suite.model_validate(json.loads(raw, object_pairs_hook=unique_object))


def digest(model: BaseModel) -> str:
    canonical = json.dumps(model.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def read_spec(path: Path) -> bytes:
    if not path.is_file():
        raise ValueError("Scenario specification must be a regular file")
    with path.open("rb") as handle:
        return handle.read(MAX_SPEC_BYTES + 1)


def request(client, method, path, *, headers=None, body=None, status=200):
    response = client.request(method, path, headers=headers, json=body)
    if response.status_code != status:
        # Do not print API responses or credentials, even in a synthetic lab.
        raise AssertionError(f"{method} {path.split('/')[1]} endpoint: expected {status}, got {response.status_code}")
    return response.json()


def workspace(client):
    token = request(client, "POST", "/v1/auth/demo", status=201)["token"]
    return {"Authorization": f"Bearer {token}"}


def traffic(client, headers, count):
    return request(client, "POST", "/v1/traffic", headers=headers, body={"count": count})


def successful(probes, count):
    return len(probes) == count and len(trace_ids(probes)) == count and all(probe.get("ok") is True for probe in probes)


def trace_ids(probes):
    return {probe["trace_id"] for probe in probes}


def traces(client, headers, probes):
    selected = trace_ids(probes)
    return [
        span
        for group in request(client, "GET", "/v1/traces", headers=headers)
        if group["trace_id"] in selected
        for span in group["spans"]
    ]


def probe_observation(rows, probes, service):
    """Bounded synthetic diagnostics, including failed postmortem probes."""
    from packages.telemetry.detection import anomalous_span

    anomalous = [row for row in rows if row["origin_error"] or anomalous_span(SimpleNamespace(**row))]
    return {
        "probe_count": len(probes),
        "successful_count": sum(row.get("ok") is True for row in probes),
        "target_trace_count": len({row["trace_id"] for row in rows if row["service"] == service}),
        "root_trace_count": len(
            {row["trace_id"] for row in rows if row["service"] == "gateway" and row["parent_id"] is None}
        ),
        "anomalous_spans": [
            {key: row[key] for key in ("id", "service", "status", "origin_error", "duration_ms")}
            for row in anomalous[:30]
        ],
        "anomalous_count": len(anomalous),
    }


def healthy_target(rows, probes, service):
    from packages.telemetry.detection import anomalous_span

    # A successful HTTP response alone does not prove target recovery. Every
    # fresh trace must contain a successful, non-origin, fast target span.
    expected = trace_ids(probes)
    target = [row for row in rows if row["service"] == service]
    return (
        bool(expected)
        and {row["trace_id"] for row in target} == expected
        and all(
            200 <= row["status"] < 300 and not row["origin_error"] and not anomalous_span(SimpleNamespace(**row))
            for row in target
        )
    )


def require(checks, name, outcome):
    checks[name] = bool(outcome)
    if not checks[name]:
        raise AssertionError(name)


def case_record(spec, attempt):
    checks: dict[str, bool] = {}
    evidence: dict = {}
    result = {
        "run_id": str(uuid.uuid4()),
        "scenario_id": spec.scenario_id,
        "scenario_digest": digest(spec),
        "attempt": attempt,
        "scope": spec.scope,
        "service": spec.service,
        "kind": spec.kind,
        "intensity": spec.intensity,
        "decision": spec.decision,
        "checks": checks,
        "evidence": evidence,
        "recovery_verified": False,
    }
    return result, checks, evidence


def run_case(spec, attempt, client):
    started = time.monotonic()
    result, checks, evidence = case_record(spec, attempt)
    try:
        headers = workspace(client)
        other = workspace(client)
        baseline = traffic(client, headers, 2)
        baseline_rows = traces(client, headers, baseline["requests"])
        evidence["baseline_observation"] = probe_observation(baseline_rows, baseline["requests"], spec.service)
        require(
            checks,
            "baseline_healthy",
            successful(baseline["requests"], 2)
            and not baseline["incidents"]
            and healthy_target(baseline_rows, baseline["requests"], spec.service),
        )
        fault = request(
            client,
            "POST",
            "/v1/faults",
            headers=headers,
            status=201,
            body={"service": spec.service, "kind": spec.kind, "intensity": spec.intensity, "duration": 300},
        )
        failed = traffic(client, headers, spec.fault_probes)
        fault_rows = traces(client, headers, failed["requests"])
        from packages.telemetry.detection import LATENCY_MS

        observed = {
            row["id"]: row
            for row in fault_rows
            if row["service"] == spec.service
            and row["origin_error"]
            and (row["status"] >= 500 or row["duration_ms"] >= LATENCY_MS)
        }
        require(checks, "fault_observed", bool(observed))
        evidence["fault_span_ids"] = sorted(observed)
        require(checks, "detected", len(failed["incidents"]) == 1)
        iid = failed["incidents"][0]
        evidence["incident_id"] = iid
        incident = request(client, "POST", f"/v1/incidents/{iid}/investigate", headers=headers)
        require(checks, "cause_matches", incident["root_cause"] == spec.service)
        citations = {row["id"] for row in incident["evidence"]}
        hypotheses = incident["hypotheses"]
        root_support = {
            sid for row in hypotheses if row["service"] == spec.service for sid in row["supporting_evidence"]
        }
        require(
            checks,
            "grounded",
            bool(hypotheses)
            and bool(root_support & observed.keys())
            and all(row["supporting_evidence"] and set(row["supporting_evidence"]) <= citations for row in hypotheses),
        )
        evidence["supporting_span_ids"] = sorted(root_support & observed.keys())
        approvals = request(client, "GET", "/v1/approvals", headers=headers)
        matching = [row for row in approvals if row["incident_id"] == iid]
        require(
            checks,
            "approval_required",
            len(matching) == 1
            and matching[0]["status"] == "pending"
            and incident["status"] == "awaiting_approval"
            and matching[0]["proposal"].get("action") == "restore_demo_service"
            and matching[0]["proposal"].get("target") == spec.service
            and any(
                row["id"] == fault["id"] and row["active"]
                for row in request(client, "GET", "/v1/faults", headers=headers)
            ),
        )
        aid = matching[0]["id"]
        action = f"/v1/approvals/{aid}"
        evidence["approval_id"] = aid
        viewer = request(client, "POST", "/v1/auth/viewer", headers=headers, status=201)
        viewer_headers = {"Authorization": "Bearer " + viewer["token"]}
        request(client, "POST", action, headers=viewer_headers, body={"action": "approve"}, status=403)
        request(client, "GET", f"/v1/incidents/{iid}", headers=other, status=404)
        request(client, "POST", action, headers=other, body={"action": "approve"}, status=404)
        other_probe = traffic(client, other, 1)
        evidence["other_workspace_observation"] = probe_observation(
            traces(client, other, other_probe["requests"]), other_probe["requests"], spec.service
        )
        require(checks, "tenant_isolated", successful(other_probe["requests"], 1) and not other_probe["incidents"])
        if spec.decision == "emergency_stop":
            request(client, "POST", "/v1/emergency-stop", headers=headers)
            request(client, "POST", action, headers=headers, body={"action": "approve"}, status=409)
            request(client, "POST", "/v1/traffic", headers=headers, body={"count": 1}, status=409)
            require(
                checks,
                "decision_enforced",
                not any(row["active"] for row in request(client, "GET", "/v1/faults", headers=headers)),
            )
        else:
            decided = request(client, "POST", action, headers=headers, body={"action": spec.decision})
            request(client, "POST", action, headers=headers, body={"action": "approve"}, status=409)
            current = request(client, "GET", f"/v1/incidents/{iid}", headers=headers)
            postmortems = request(client, "GET", "/v1/postmortems", headers=headers)
            posts = [row for row in postmortems if row["incident_id"] == iid]
            active = any(
                row["id"] == fault["id"] and row["active"]
                for row in request(client, "GET", "/v1/faults", headers=headers)
            )
            if spec.decision == "reject":
                require(
                    checks,
                    "decision_enforced",
                    decided["status"] == "rejected" and active and current["status"] == "cancelled" and not posts,
                )
                held = traffic(client, headers, spec.held_out_probes)
                rows = traces(client, headers, held["requests"])
                require(
                    checks,
                    "rejected_fault_persists",
                    any(row["service"] == spec.service and row["origin_error"] for row in rows),
                )
            else:
                require(checks, "decision_enforced", decided["status"] == "approved" and not active)
                probes = posts[0].get("fresh_probes", []) if len(posts) == 1 else []
                recovery_rows = traces(client, headers, probes) if probes else []
                evidence["recovery_probe_trace_ids"] = sorted(trace_ids(probes))
                evidence["recovery_observation"] = probe_observation(recovery_rows, probes, spec.service)
                require(
                    checks,
                    "postmortem_verified",
                    decided.get("recovered") is True
                    and current["status"] == "resolved"
                    and len(posts) == 1
                    and posts[0].get("recovery_verified") is True,
                )
                require(
                    checks,
                    "recovery_verified",
                    successful(probes, 3)
                    and not trace_ids(probes) & trace_ids(failed["requests"])
                    and healthy_target(recovery_rows, probes, spec.service),
                )
                held = traffic(client, headers, spec.held_out_probes)
                evidence["held_out_trace_ids"] = sorted(trace_ids(held["requests"]))
                held_rows = traces(client, headers, held["requests"])
                evidence["held_out_observation"] = probe_observation(held_rows, held["requests"], spec.service)
                require(checks, "held_out_requests_healthy", successful(held["requests"], spec.held_out_probes))
                require(checks, "held_out_no_incidents", not held["incidents"])
                require(
                    checks,
                    "held_out_healthy",
                    not trace_ids(held["requests"]) & trace_ids(probes)
                    and healthy_target(held_rows, held["requests"], spec.service),
                )
                result["recovery_verified"] = True
        audit = request(client, "GET", "/v1/audit/verify", headers=headers)
        require(checks, "audit_valid", audit["valid"] is True and audit["checked"] > 0)
        evidence["audit_event_count"] = audit["checked"]
        result["passed"] = True
    except Exception as exc:
        # Results are not permission grants; failures never claim recovery.
        result.update(passed=False, recovery_verified=False, failure=type(exc).__name__)
    result["elapsed_seconds"] = round(time.monotonic() - started, 3)
    return result


def run_control_plane_case(spec, attempt, client, temp):
    """Break the disposable DB connection, then reopen the exact original DB."""
    from argus import db

    started = time.monotonic()
    result, checks, evidence = case_record(spec, attempt)
    try:
        headers = workspace(client)
        member = request(client, "GET", "/v1/auth/me", headers=headers)
        before = request(client, "GET", "/ready")
        require(checks, "baseline_healthy", before["status"] == "ready")
        original_engine, original_session = db.engine, db.Session
        # SQLite actually cannot connect to a directory, rather than a mock
        # exception or synthetic status. Never alter the original DB file.
        inaccessible = Path(temp) / str(uuid.uuid4())
        inaccessible.mkdir()
        db.configure("sqlite:///" + str(inaccessible))
        try:
            failed_probes = [request(client, "GET", "/ready", status=503) for _ in range(spec.fault_probes)]
            require(checks, "fault_observed", len(failed_probes) == spec.fault_probes)
            require(checks, "liveness_independent", request(client, "GET", "/health")["status"] == "ok")
            request(client, "GET", "/v1/auth/me", headers=headers, status=503)
            evidence["unavailable_probe_statuses"] = [503] * len(failed_probes)
        finally:
            db.engine.dispose()
            db.engine, db.Session = original_engine, original_session
        # Fixture reset is a test step, not permission to repair production DBs.
        recovered = [request(client, "GET", "/ready") for _ in range(spec.held_out_probes)]
        require(
            checks,
            "recovery_verified",
            len(recovered) == spec.held_out_probes and all(probe["status"] == "ready" for probe in recovered),
        )
        require(checks, "durable_state_preserved", request(client, "GET", "/v1/auth/me", headers=headers) == member)
        evidence["ready_probe_statuses"] = [200] * len(recovered)
        result.update(passed=True, recovery_verified=True)
    except Exception as exc:
        result.update(passed=False, recovery_verified=False, failure=type(exc).__name__)
    result["elapsed_seconds"] = round(time.monotonic() - started, 3)
    return result


def worker(suite: Suite):
    # This entry point is explicitly a fresh process. Never inherit connection,
    # provider, telemetry collector, credentials or proxy configuration.
    if any(name == "argus" or name.startswith("argus.") for name in sys.modules):
        raise RuntimeError("Rehearsal worker requires a fresh process")
    temporary_root = tempfile.gettempdir()
    os.environ.clear()
    os.environ.update(
        {
            "ARGUS_PROVIDER": "deterministic",
            "ARGUS_DEMO_MODE": "embedded",
            "ARGUS_PRODUCTION": "0",
            "ARGUS_PUBLIC_DEMO": "0",
        }
    )
    with tempfile.TemporaryDirectory(prefix="argus-rehearsal-", dir=temporary_root) as temp:
        os.environ["ARGUS_DATABASE_URL"] = "sqlite:///" + str(Path(temp) / "rehearsal.db")
        from argus import db
        from argus.api import app, limits
        from argus.safety import SERVICES, FAULTS
        from fastapi.testclient import TestClient

        # Intermittent failures rely on random trace IDs in the current demo;
        # exclude them until controllable seeded fault injection is available.
        for scenario in suite.scenarios:
            if scenario.scope == "control_plane":
                if (
                    scenario.service != "argus-api"
                    or scenario.kind != "database_unavailable"
                    or scenario.decision != "restore_fixture"
                    or scenario.intensity != 1
                ):
                    raise ValueError(f"Unsupported control-plane scenario: {scenario.scenario_id}")
                continue
            if (
                scenario.service not in SERVICES
                or scenario.kind not in FAULTS
                or scenario.decision == "restore_fixture"
                or scenario.kind == "intermittent_network"
                or (scenario.kind == "queue_backlog" and scenario.service != "notifications")
            ):
                raise ValueError(f"Unsupported deterministic synthetic scenario: {scenario.scenario_id}")
        cases = []
        db.engine.dispose()  # close the unused import-time engine
        for scenario in suite.scenarios:
            for attempt in range(1, suite.repeats + 1):
                # Each attempt is independently reproducible: fresh DB as well
                # as fresh identities. Prior case WAL size, history and locks
                # cannot affect the next case. Keep the real DB configuration.
                db.configure("sqlite:///" + str(Path(temp) / f"case-{uuid.uuid4()}.db"))
                try:
                    limits.clear()  # isolate demo request budget too
                    with TestClient(app) as client:
                        config = request(client, "GET", "/v1/config")
                        if (
                            config["provider"] != "deterministic"
                            or config["mode"] != "embedded"
                            or config["production"]
                        ):
                            raise RuntimeError("Isolated runtime not verified")
                        cases.append(
                            run_control_plane_case(scenario, attempt, client, temp)
                            if scenario.scope == "control_plane"
                            else run_case(scenario, attempt, client)
                        )
                finally:
                    db.engine.dispose()
    return {
        "schema_version": SCHEMA_VERSION,
        "suite_digest": digest(suite),
        "environment": "disposable_synthetic_api",
        "provider": "deterministic",
        "cases": cases,
        "passed": all(row["passed"] for row in cases),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario_file", nargs="?", type=Path)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        if args.worker:
            suite = parse_suite(sys.stdin.buffer.read(MAX_SPEC_BYTES + 1))
            report = worker(suite)
        else:
            if args.scenario_file is None:
                parser.error("scenario_file is required")
            suite = parse_suite(read_spec(args.scenario_file))
            # Timeout applies to the entire run, including sync API processing.
            # A killed worker cannot publish success or access operator state.
            with tempfile.TemporaryDirectory(prefix="argus-replay-run-") as worker_root:
                child = subprocess.run(
                    [sys.executable, "-m", "packages.evaluation.rehearsal", "--worker"],
                    input=suite.model_dump_json().encode(),
                    capture_output=True,
                    env={"PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": worker_root},
                    timeout=TIMEOUT_SECONDS,
                )
            if child.returncode not in (0, 1):
                print("Rehearsal worker refused specification or failed to run", file=sys.stderr)
                return 2
            report = json.loads(child.stdout)
            if report.get("suite_digest") != digest(suite) or report.get("environment") != "disposable_synthetic_api":
                raise ValueError("Rehearsal worker returned an invalid report")
        print(json.dumps(report, sort_keys=True, allow_nan=False))
        return 0 if report["passed"] is True else 1
    except (OSError, ValueError, ValidationError, RuntimeError, subprocess.TimeoutExpired) as exc:
        # Input/worker failures are distinct from scenario check failures.
        print(f"Rehearsal could not complete: {type(exc).__name__}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
