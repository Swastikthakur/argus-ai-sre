"""Externally authorized recurring OAM tick supervisor. Never issues leases or schedules itself."""

from __future__ import annotations

import argparse
import json
import logging
import math
import os
import re
import stat
from pathlib import Path
import time
from typing import Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, StrictBool

from connectors import aws_oam_runtime as runtime
from connectors.aws_oam import ApprovalManifest, DIGEST, private_json, reject_constant, unique_object
from connectors.aws_oam_guard import Blocked, ExecutionLease, MAX_JOURNAL_BYTES, open_journal, read_journal

HEADER = b"ARGUS-OAM-SUPERVISOR-v1\n"
HEX64 = r"^[0-9a-f]{64}$"
HEX128 = r"^[0-9a-f]{128}$"
POLL_DIGESTS = ("approval", "lease", "runtime", "price", "activation", "source_link_receipt")


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Enrollment(StrictModel):
    """The source and monitoring account owners sign the same exact scope."""

    approval_sha256: str = Field(pattern=HEX64)
    source_owner_public_key: str = Field(pattern=HEX64)
    monitoring_owner_public_key: str = Field(pattern=HEX64)
    cost_watch_public_key: str = Field(pattern=HEX64)
    recurring_source_owner_authorized: StrictBool
    recurring_monitoring_owner_authorized: StrictBool
    independent_cost_watch_authorized: StrictBool
    not_before: int
    expires_at: int
    poll_interval_seconds: int = Field(ge=120, le=3600)
    supervisor_state_path: str
    supervisor_state_device: int
    supervisor_state_inode: int
    journal_path: str
    journal_device: int
    journal_inode: int
    stop_path: str


class SignedEnrollment(StrictModel):
    enrollment: Enrollment
    source_owner_signature: str = Field(pattern=HEX128)
    monitoring_owner_signature: str = Field(pattern=HEX128)


class PollTicket(StrictModel):
    enrollment_sha256: str = Field(pattern=HEX64)
    approval_sha256: str = Field(pattern=HEX64)
    lease_sha256: str = Field(pattern=HEX64)
    runtime_sha256: str = Field(pattern=HEX64)
    price_sha256: str = Field(pattern=HEX64)
    activation_sha256: str = Field(pattern=HEX64)
    source_link_receipt_sha256: str = Field(pattern=HEX64)
    cost_watch_sha256: str = Field(pattern=HEX64)
    not_before: int
    expires_at: int


class SignedTicket(StrictModel):
    ticket: PollTicket
    monitoring_owner_signature: str = Field(pattern=HEX128)


class CostWatch(StrictModel):
    enrollment_sha256: str = Field(pattern=HEX64)
    approval_sha256: str = Field(pattern=HEX64)
    lease_sha256: str = Field(pattern=HEX64)
    source_incremental_cost_minor: int = Field(ge=0)
    source_zero_incremental_charge_attested: StrictBool
    independent_watch_operational: StrictBool
    checked_at: int
    expires_at: int


class SignedCostWatch(StrictModel):
    evidence: CostWatch
    cost_watch_signature: str = Field(pattern=HEX128)


class StateRow(StrictModel):
    kind: Literal["attempt", "complete", "paused"]
    time: int
    lease_sha256: str | None = Field(default=None, pattern=HEX64)


def signing_bytes(domain, model):
    """Stable, domain-separated protocol bytes for external authority tools."""
    return ("ARGUS-OAM:" + domain + ":v1\n").encode() + json.dumps(
        model.model_dump(mode="json"), ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def verify_signature(domain, payload, signature, public_key):
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key)).verify(
            bytes.fromhex(signature), signing_bytes(domain, payload)
        )
    except Exception:
        raise Blocked("Independent approval signature invalid") from None


def signed_file(path, digest, model):
    if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        raise Blocked("Independent artifact digest required")
    return model.model_validate(
        json.loads(runtime.private_bytes(path, digest), object_pairs_hook=unique_object, parse_constant=reject_constant)
    )


def pinned_path(path, approved):
    if not path.is_absolute() or str(path) != approved or str(path.resolve(strict=True)) != approved:
        raise Blocked("Pinned supervisor state path required")


def verified_enrollment(args):
    signed = signed_file(args.enrollment, args.enrollment_sha256, SignedEnrollment)
    policy = signed.enrollment
    keyset = {policy.source_owner_public_key, policy.monitoring_owner_public_key, policy.cost_watch_public_key}
    if len(keyset) != 3:
        raise Blocked("Independent cost and owner key separation required")
    verify_signature("enrollment", policy, signed.source_owner_signature, policy.source_owner_public_key)
    verify_signature("enrollment", policy, signed.monitoring_owner_signature, policy.monitoring_owner_public_key)
    return policy


def enrollment_for(args, now):
    policy = verified_enrollment(args)
    if (
        not policy.recurring_source_owner_authorized
        or not policy.recurring_monitoring_owner_authorized
        or not policy.independent_cost_watch_authorized
        or not policy.not_before <= now < policy.expires_at
    ):
        raise Blocked("Independent recurring authority is not active")
    if args.approval_sha256 != policy.approval_sha256:
        raise Blocked("Recurring approval scope mismatch")
    approval = ApprovalManifest.model_validate(private_json(args.approval, policy.approval_sha256))
    if approval.poll_interval_seconds != policy.poll_interval_seconds:
        raise Blocked("Recurring cadence must match approved metric budget")
    return policy


def load_state(fd):
    raw = os.read(fd, MAX_JOURNAL_BYTES + 1)
    if not raw.startswith(HEADER) or not raw.endswith(b"\n") or len(raw) > MAX_JOURNAL_BYTES:
        raise Blocked("Supervisor ledger invalid")
    rows = []
    seen = set()
    for line in raw[len(HEADER) :].splitlines():
        row = StateRow.model_validate(json.loads(line, object_pairs_hook=unique_object, parse_constant=reject_constant))
        prev = rows[-1] if rows else None
        if row.time < 0 or (prev and (row.time < prev.time or prev.kind == "paused")):
            raise Blocked("Supervisor ledger sequence invalid")
        if row.kind == "attempt":
            if row.lease_sha256 is None or row.lease_sha256 in seen or (prev and prev.kind != "complete"):
                raise Blocked("Supervisor attempt history invalid")
            seen.add(row.lease_sha256)
        elif row.kind == "complete":
            if not prev or prev.kind != "attempt" or prev.lease_sha256 != row.lease_sha256:
                raise Blocked("Supervisor completion history invalid")
        elif row.lease_sha256 is not None:
            raise Blocked("Supervisor pause record invalid")
        rows.append(row)
    return rows


def append_state(fd, rows, kind, stamp, lease=None):
    if rows and stamp < rows[-1].time:
        raise Blocked("Clock moved backwards")
    row = StateRow(kind=kind, time=stamp, lease_sha256=lease)
    raw = row.model_dump_json().encode() + b"\n"
    if os.fstat(fd).st_size + len(raw) > MAX_JOURNAL_BYTES or os.write(fd, raw) != len(raw):
        raise Blocked("Supervisor ledger reservation incomplete")
    os.fsync(fd)
    rows.append(row)


def verify_per_poll(args, policy, now):
    signed = signed_file(args.ticket, args.ticket_sha256, SignedTicket)
    evidence = signed_file(args.cost_watch, args.cost_watch_sha256, SignedCostWatch)
    ticket, cost = signed.ticket, evidence.evidence
    verify_signature("poll", ticket, signed.monitoring_owner_signature, policy.monitoring_owner_public_key)
    verify_signature("cost-watch", cost, evidence.cost_watch_signature, policy.cost_watch_public_key)
    if (
        ticket.enrollment_sha256 != args.enrollment_sha256
        or cost.enrollment_sha256 != args.enrollment_sha256
        or ticket.cost_watch_sha256 != args.cost_watch_sha256
        or any(getattr(ticket, name + "_sha256") != getattr(args, name + "_sha256") for name in POLL_DIGESTS)
        or (cost.approval_sha256, cost.lease_sha256) != (ticket.approval_sha256, ticket.lease_sha256)
        or cost.source_incremental_cost_minor != 0
        or not cost.source_zero_incremental_charge_attested
        or not cost.independent_watch_operational
    ):
        raise Blocked("Fresh independent cost and per-poll approval required")
    lease = ExecutionLease.model_validate(private_json(args.lease, ticket.lease_sha256))
    activation = runtime.Activation.model_validate(private_json(args.activation, ticket.activation_sha256))
    if (
        (ticket.not_before, ticket.expires_at) != (lease.not_before, lease.expires_at)
        or not policy.not_before <= lease.not_before <= cost.checked_at <= now < lease.expires_at <= policy.expires_at
        or not lease.expires_at <= cost.expires_at <= policy.expires_at
        or cost.checked_at != activation.source_cost_checked_at
        or (activation.journal_path, activation.journal_device, activation.journal_inode, activation.stop_path)
        != (policy.journal_path, policy.journal_device, policy.journal_inode, policy.stop_path)
    ):
        raise Blocked("One-shot lease or fresh cost watch does not match enrollment")
    runtime.active(lease, args.stop, now)


def tick(args, clock=time.time, *, prepare=None, gate=None, broker=None, preflight_only=False):
    """At most one externally authorized attempt per supervisor wake. No catch-up."""
    if type(clock()) not in (int, float) or not math.isfinite(clock()):
        raise Blocked("Clock invalid")
    now = int(clock())
    # The enrollment identity is out-of-band pinned; never create/truncate a ledger.
    policy = verified_enrollment(args)
    pinned_path(args.supervisor_state, policy.supervisor_state_path)
    fd = open_journal(args.supervisor_state)  # same owner-only exclusive lock primitive
    rows = None
    try:
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) != (policy.supervisor_state_device, policy.supervisor_state_inode):
            raise Blocked("Supervisor ledger identity mismatch")
        rows = load_state(fd)
        if rows and rows[-1].kind in ("paused", "attempt"):
            raise Blocked("Supervisor paused or previous attempt unresolved")
        # Any failed authorization after the persistent ledger is locked latches pause.
        policy = enrollment_for(args, now)
        if (preflight_only or broker is not None or gate is not None) and prepare is None:
            raise Blocked("External launcher hooks require authenticated inbox preparation")
        if gate is not None:
            gate(now)
        pinned_path(args.journal, policy.journal_path)
        pinned_path(args.stop, policy.stop_path)
        if private_json(args.stop) != {"state": "run"}:
            raise Blocked("Reader is stopped")
        jf = open_journal(args.journal)
        try:
            ji = os.fstat(jf)
            if (ji.st_dev, ji.st_ino) != (policy.journal_device, policy.journal_inode):
                raise Blocked("Canonical attempt ledger identity mismatch")
            prior_attempts = read_journal(jf)
        finally:
            os.close(jf)
        if (rows and now < rows[-1].time) or (prior_attempts and now < prior_attempts[-1]["time"]):
            raise Blocked("Clock moved backwards")
        # Respect the existing canonical guard ledger too (including the first
        # manually authorized pilot before recurring enrollment). Waiting
        # against its latest attempt is conservative for a shared ledger.
        attempts = [row for row in rows if row.kind == "attempt"]
        last_attempt = max(
            attempts[-1].time if attempts else -policy.poll_interval_seconds,
            prior_attempts[-1]["time"] if prior_attempts else -policy.poll_interval_seconds,
        )
        if now < last_attempt + policy.poll_interval_seconds:
            return {"status": "waiting", "aws_calls": 0, "scheduler_enabled": False}
        runtime.clean_environment()
        if prepare is not None:
            prepare(args, policy, now)
        verify_per_poll(args, policy, now)
        if any(row.lease_sha256 == args.lease_sha256 for row in attempts):
            raise Blocked("Recurring lease already consumed")
        # Reserve before entering the existing one-shot runtime. A crash leaves
        # an unresolved attempt and cannot silently resume or double-submit.
        stamp = int(clock())
        if stamp < now or stamp < last_attempt + policy.poll_interval_seconds:
            raise Blocked("Clock moved backwards before reservation")
        verify_per_poll(args, policy, stamp)

        def bounded_clock():
            current = clock()
            if type(current) not in (int, float) or not math.isfinite(current) or current < stamp:
                raise Blocked("Clock moved backwards during poll")
            # The one-shot guard calls this before/after AWS requests and
            # ingestion. Withdrawal of the signed evidence prevents subsequent
            # calls or delivery even before the short lease expires.
            if verified_enrollment(args) != policy:
                raise Blocked("Recurring enrollment changed")
            if gate is not None:
                gate(int(current))
            verify_per_poll(args, policy, int(current))
            return current

        if prepare is not None:
            # Existing runtime's status path verifies full private input,
            # exact price, CA, source receipt and activation offline. Never
            # acquire credentials merely to discover a validation failure.
            args.mode = "status"
            checked = runtime.execute(args, clock=bounded_clock)
            if checked.get("status") != "local_inputs_valid" or checked.get("aws_calls") != 0:
                raise Blocked("Offline one-shot preflight failed")
            if preflight_only:
                return {"status": "preflight_ready", "aws_calls": 0, "scheduler_enabled": False}
            if broker is None:
                raise Blocked("No independently approved credential broker configured")
        stamp = int(bounded_clock())
        append_state(fd, rows, "attempt", stamp, args.lease_sha256)
        received_fd = None
        fd_identity = None
        try:
            if broker is not None:
                lease = ExecutionLease.model_validate(private_json(args.lease, args.lease_sha256))
                # No customer dimensions, tokens or source identifiers sent
                # to a broker; only the approved temporary monitoring role.
                bounded_clock()
                received_fd = broker(lease.role_arn, lease.role_id, lease.region, lease.expires_at, bounded_clock)
                if type(received_fd) is not int or received_fd < 3:
                    raise Blocked("Broker returned invalid descriptor")
                fd_info = os.fstat(received_fd)
                fd_identity = (fd_info.st_dev, fd_info.st_ino)
                anonymous = fd_info.st_nlink == 0
                if Path("/proc/self/fd").is_dir():
                    anonymous = bool(re.fullmatch(r"pipe:\[[0-9]+\]", os.readlink(f"/proc/self/fd/{received_fd}")))
                if not stat.S_ISFIFO(fd_info.st_mode) or fd_info.st_uid != os.getuid() or not anonymous:
                    raise Blocked("Broker must return an owner-only anonymous temporary pipe descriptor")
                args.credentials_fd = received_fd
                bounded_clock()
            args.mode = "once"
            report = runtime.execute(args, clock=bounded_clock)
        finally:
            # Runtime takes ownership when it reads the pipe. Close a still
            # open descriptor after a pre-read failure; never close a reused FD.
            if received_fd is not None and fd_identity is not None:
                try:
                    remaining = os.fstat(received_fd)
                    if (remaining.st_dev, remaining.st_ino) == fd_identity:
                        os.close(received_fd)
                except OSError:
                    pass
        # Delivery can be degraded by unknown samples; that is a successful
        # bounded observation, not permission for a retry. Only valid runtime
        # completion may transition from attempt to complete.
        if report.get("status") not in ("healthy", "degraded") or report.get("scheduler_enabled") is not False:
            raise Blocked("One-shot did not complete")
        completed = int(bounded_clock())
        append_state(fd, rows, "complete", completed, args.lease_sha256)
        return {**report, "supervisor": "one_attempt_complete"}
    except Exception:
        if rows is not None and (not rows or rows[-1].kind != "paused"):
            # Preserve crash/clock uncertainty as blocked even if the pause
            # append cannot complete. Never replace or truncate the ledger.
            try:
                append_state(fd, rows, "paused", max(int(clock()), rows[-1].time if rows else now))
            except Exception:
                pass
        raise Blocked("Recurring supervisor stopped; independent review required") from None
    finally:
        os.close(fd)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    # Intentionally a tick, not an installed daemon/scheduler. An external
    # independently authorized launcher must pass a fresh credential pipe.
    for name in (
        "config",
        "approval",
        "lease",
        "runtime",
        "price",
        "activation",
        "source-link-receipt",
        "stop",
        "journal",
        "control-ca",
        "connector-token",
        "enrollment",
        "ticket",
        "cost-watch",
        "supervisor-state",
    ):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in (
        "approval",
        "lease",
        "runtime",
        "price",
        "activation",
        "source-link-receipt",
        "enrollment",
        "ticket",
        "cost-watch",
    ):
        parser.add_argument("--" + name + "-sha256", required=True)
    parser.add_argument("--credentials-fd", type=int)
    args = parser.parse_args(argv)
    prior_logging = logging.root.manager.disable
    logging.disable(logging.CRITICAL)
    try:
        print(json.dumps(tick(args)), flush=True)
        return 0
    except Exception:
        print(json.dumps({"status": "stopped", "scheduler_enabled": False}), flush=True)
        return 1
    finally:
        logging.disable(prior_logging)


if __name__ == "__main__":
    raise SystemExit(main())
