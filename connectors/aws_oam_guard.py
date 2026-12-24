"""Offline-testable OAM one-shot safety core. No SDK construction or CLI.

Clients are injected by tests. A production adapter, independent billing
monitoring and explicit activation review are not provided here.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import fcntl
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import stat
import time
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from argus.aws_metrics import number
from connectors.aws_cloudwatch import BUDGET_WINDOW_SECONDS, MAX_QUERIES, metric_queries
from connectors.aws_oam import (
    ApprovalManifest,
    OAMConfig,
    private_json,
    request_plan,
    validated,
    unique_object,
    reject_constant,
)

JOURNAL_HEADER = b"ARGUS-OAM-ATTEMPTS-v1\n"
MAX_JOURNAL_BYTES = 4 * 1024 * 1024
MAX_LEASE_SECONDS = 900


class Blocked(RuntimeError):
    """Sanitized refusal; never includes SDK error text or identifiers."""


class ExecutionLease(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    approval_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    role_arn: str = Field(pattern=r"^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$")
    role_id: str = Field(pattern=r"^AROA[A-Z0-9]{16,28}$")
    region: str
    not_before: int
    expires_at: int
    monitoring_cost_ceiling_minor: int = Field(gt=0)
    currency: str = Field(pattern=r"^[A-Z]{3}$")
    owner_monitoring_confirmed: Literal[True]
    owner_bounded_poll_confirmed: Literal[True]

    @field_validator("owner_monitoring_confirmed", "owner_bounded_poll_confirmed", mode="before")
    @classmethod
    def explicit_confirmation(cls, value):
        if value is not True:
            raise ValueError("Explicit boolean owner confirmation required")
        return value


def active(lease, stop_path, now):
    if (
        type(now) not in (float, int)
        or not math.isfinite(now)
        or not lease.not_before <= now < lease.expires_at
        or not 0 < lease.expires_at - lease.not_before <= MAX_LEASE_SECONDS
    ):
        raise Blocked("Lease is absent, expired or invalid")
    if private_json(stop_path) != {"state": "run"}:
        raise Blocked("Reader is stopped")


def check_clients(sts, cloudwatch, region):
    # No adapter is constructed here. Future SDK adapter must pin endpoints,
    # one shared temporary credential session, total_max_attempts=1 and timeouts.
    for client in (sts, cloudwatch):
        if client.meta.region_name != region or client.meta.config.retries.get("total_max_attempts") != 1:
            raise Blocked("Client region or retry policy mismatch")


def verify_identity(response, config, lease):
    if not isinstance(response, dict):
        raise Blocked("Monitoring identity invalid")
    prefix = f"arn:aws:sts::{config.monitoring_account_id}:assumed-role/"
    role_name = lease.role_arn.rsplit("/", 1)[-1]
    arn = response.get("Arn")
    user_id = response.get("UserId")
    expected = prefix + role_name + "/"
    if (
        response.get("Account") != config.monitoring_account_id
        or not isinstance(arn, str)
        or not arn.startswith(expected)
        or not re.fullmatch(r"[A-Za-z0-9+=,.@_-]{2,64}", arn[len(expected) :])
        or not isinstance(user_id, str)
        or user_id != lease.role_id + ":" + arn[len(expected) :]
    ):
        raise Blocked("Monitoring account or role mismatch")


def open_journal(path: Path):
    # A missing ledger fails closed; an operator must provision the initial
    # header once. Never silently recreate or truncate a lost ledger.
    directory = path.parent.stat()
    if directory.st_uid != os.getuid() or directory.st_mode & 0o077:
        raise Blocked("Journal directory must be owner-only")
    fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        mode = os.fstat(fd)
        if not stat.S_ISREG(mode.st_mode) or mode.st_uid != os.getuid() or mode.st_mode & 0o077 or mode.st_nlink != 1:
            raise Blocked("Journal must be a private regular file")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_journal(fd):
    raw = os.read(fd, MAX_JOURNAL_BYTES + 1)
    if len(raw) > MAX_JOURNAL_BYTES or not raw.startswith(JOURNAL_HEADER) or not raw.endswith(b"\n"):
        raise Blocked("Journal invalid or capacity exhausted")
    rows = []
    previous = 0
    for line in raw[len(JOURNAL_HEADER) :].splitlines():
        row = json.loads(line, object_pairs_hook=unique_object, parse_constant=reject_constant)
        if (
            not isinstance(row, dict)
            or set(row) != {"time", "source", "lease", "kind", "count"}
            or type(row["time"]) is not int
            or row["time"] < previous
            or not isinstance(row["source"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", row["source"])
            or not isinstance(row["lease"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", row["lease"])
            or row["kind"] not in ("identity", "metrics")
            or type(row["count"]) is not int
            or not 1 <= row["count"] <= MAX_QUERIES
            or (row["kind"] == "identity" and row["count"] != 1)
        ):
            raise Blocked("Journal invalid")
        previous = row["time"]
        rows.append(row)
    return rows


def reserve(fd, rows, source, lease_sha, kind, count, now, interval, cap):
    stamp = int(now)
    if rows and stamp < rows[-1]["time"]:
        raise Blocked("Clock moved backwards")
    if kind == "identity" and any(row["lease"] == lease_sha for row in rows):
        raise Blocked("One-shot lease already consumed")
    recent = [row for row in rows if row["source"] == source and row["time"] > stamp - BUDGET_WINDOW_SECONDS]
    # Budget is checked before even the identity call. Count attempted metrics,
    # not success; all leases for the same source share the same local ledger.
    metrics = [row for row in recent if row["kind"] == "metrics"]
    identities = [row for row in recent if row["kind"] == "identity"]
    if kind == "identity" and (
        len(identities) >= cap // count or (identities and stamp - identities[-1]["time"] < interval)
    ):
        raise Blocked("Identity attempt budget or cadence exhausted")
    if sum(row["count"] for row in metrics) + count > cap:
        raise Blocked("Approved metric-attempt budget exhausted")
    if metrics and stamp - metrics[-1]["time"] < interval:
        raise Blocked("Approved cadence not elapsed")
    row = {
        "time": stamp,
        "source": source,
        "lease": lease_sha,
        "kind": kind,
        "count": 1 if kind == "identity" else count,
    }
    raw = json.dumps(row, separators=(",", ":")).encode() + b"\n"
    if os.fstat(fd).st_size + len(raw) > MAX_JOURNAL_BYTES:
        raise Blocked("Journal capacity exhausted")
    if os.write(fd, raw) != len(raw):
        raise Blocked("Journal reservation incomplete")
    os.fsync(fd)
    rows.append(row)


def filter_metrics(config, plan, response):
    """Return only allowlisted aliases, metric names and validated numeric samples."""
    _, mapping = metric_queries(config.metrics)
    if (
        not isinstance(response, dict)
        or set(response) - {"MetricDataResults", "NextToken", "Messages", "ResponseMetadata"}
        or "NextToken" in response
        or response.get("Messages", []) != []
        or not isinstance(response.get("MetricDataResults"), list)
        or len(response["MetricDataResults"]) > len(mapping)
    ):
        raise Blocked("Unexpected metric response")
    output = {}
    for item in response["MetricDataResults"]:
        if not isinstance(item, dict) or set(item) - {"Id", "Label", "Timestamps", "Values", "StatusCode", "Messages"}:
            raise Blocked("Unexpected metric result")
        qid = item.get("Id")
        stamps, values = item.get("Timestamps"), item.get("Values")
        if (
            not isinstance(qid, str)
            or qid not in mapping
            or qid in output
            or item.get("StatusCode") != "Complete"
            or item.get("Messages", []) != []
            or ("Label" in item and (not isinstance(item["Label"], str) or len(item["Label"]) > 1024))
            or not isinstance(stamps, list)
            or not isinstance(values, list)
            or len(stamps) != len(values)
            or len(values) > 360
        ):
            raise Blocked("Invalid or incomplete metric result")
        points = {}
        for stamp, value in zip(stamps, values):
            if (
                not isinstance(stamp, datetime)
                or stamp.tzinfo is None
                or not plan["StartTime"] <= stamp < plan["EndTime"]
                or stamp.second
                or stamp.microsecond
                or not number(value)
                or stamp.timestamp() in points
            ):
                raise Blocked("Invalid metric sample")
            points[stamp.timestamp()] = value
        output[qid] = [{"observed": stamp, "value": value} for stamp, value in sorted(points.items())]
    return [
        {
            "resource": alias,
            "metric": metric,
            "samples": output.get(qid, []),
            "status": "observed" if output.get(qid) else "unknown",
        }
        for qid, (alias, metric) in mapping.items()
    ]


@dataclass(frozen=True)
class GuardedPollResult:
    """Trusted in-process envelope, not an external authentication token."""

    end: int
    approval_sha256: str
    lease_sha256: str
    rows_json: bytes
    binding_sha256: str

    def _digest(self):
        prefix = f"{self.end}:{self.approval_sha256}:{self.lease_sha256}:".encode()
        return hashlib.sha256(prefix + self.rows_json).hexdigest()

    def rows(self):
        if not hmac.compare_digest(self._digest(), self.binding_sha256):
            raise Blocked("Guarded result binding mismatch")
        return json.loads(self.rows_json, object_pairs_hook=unique_object, parse_constant=reject_constant)


def _bound_result(plan, rows, approval_sha256, lease_sha256):
    end = int(plan["EndTime"].timestamp())
    raw = json.dumps(rows, separators=(",", ":"), allow_nan=False).encode()
    envelope = GuardedPollResult(end, approval_sha256, lease_sha256, raw, "")
    return GuardedPollResult(end, approval_sha256, lease_sha256, raw, envelope._digest())


def guarded_once(
    *,
    config_path,
    approval_path,
    approval_sha256,
    lease_path,
    lease_sha256,
    stop_path,
    journal_path,
    sts,
    cloudwatch,
    clock=time.time,
    result_envelope=False,
    journal_identity=None,
):
    """One injected identity check and at most one injected metrics request.

    All inputs are local owner-only files. Digests must be independently
    confirmed; no billing guarantee or production adapter is provided.
    """
    fd = None
    try:
        if any(
            not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
            for digest in (approval_sha256, lease_sha256)
        ):
            raise Blocked("Independent digests required")
        approval = ApprovalManifest.model_validate(private_json(approval_path, approval_sha256))
        config = validated(OAMConfig.model_validate(private_json(config_path, approval.config_file_sha256)), approval)
        lease = ExecutionLease.model_validate(private_json(lease_path, lease_sha256))
        if (
            not hmac.compare_digest(lease.approval_sha256, approval_sha256)
            or lease.region != approval.region
            or not lease.role_arn.startswith(f"arn:aws:iam::{config.monitoring_account_id}:role/")
        ):
            raise Blocked("Lease scope mismatch")
        active(lease, stop_path, clock())
        check_clients(sts, cloudwatch, lease.region)
        source = hashlib.sha256(config.source_account_id.encode()).hexdigest()
        count = approval.metric_queries_per_poll
        fd = open_journal(journal_path)
        info = os.fstat(fd)
        if journal_identity is not None and (info.st_dev, info.st_ino) != journal_identity:
            raise Blocked("Canonical journal identity mismatch")
        rows = read_journal(fd)
        now = clock()
        active(lease, stop_path, now)
        reserve(
            fd,
            rows,
            source,
            lease_sha256,
            "identity",
            count,
            now,
            approval.poll_interval_seconds,
            approval.max_metric_queries_31_days,
        )
        active(lease, stop_path, clock())
        verify_identity(sts.get_caller_identity(), config, lease)
        now = clock()
        active(lease, stop_path, now)
        plan = request_plan(config, approval, now)
        reserve(
            fd,
            rows,
            source,
            lease_sha256,
            "metrics",
            count,
            now,
            approval.poll_interval_seconds,
            approval.max_metric_queries_31_days,
        )
        active(lease, stop_path, clock())
        response = cloudwatch.get_metric_data(**plan)
        # A stop or expiry during the request discards even a valid response.
        active(lease, stop_path, clock())
        rows = filter_metrics(config, plan, response)
        return _bound_result(plan, rows, approval_sha256, lease_sha256) if result_envelope else rows
    except Blocked:
        raise
    except Exception:
        raise Blocked("Guarded poll refused or failed; no result accepted") from None
    finally:
        if fd is not None:
            os.close(fd)
