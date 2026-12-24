"""Review-only host wake launcher. CLI is offline preflight only; no real broker or scheduler."""

from __future__ import annotations

import argparse
import json
import logging
import os
from pathlib import Path
import stat
import time
from types import SimpleNamespace
from typing import Literal

from pydantic import Field, StrictBool

from connectors import aws_oam_supervisor as sup
from connectors.aws_oam import DIGEST, private_json, reject_constant, unique_object
from connectors.aws_oam_guard import Blocked, MAX_JOURNAL_BYTES, open_journal

HEADER = b"ARGUS-OAM-LAUNCHER-v1\n"


class Enable(sup.StrictModel):
    """Separate owner-digest-pinned host enablement, never supplied by inbox."""

    enabled: StrictBool
    expires_at: int
    enrollment_sha256: str = Field(pattern=sup.HEX64)
    approval_sha256: str = Field(pattern=sup.HEX64)
    enrollment_path: str
    approval_path: str
    config_path: str
    stop_path: str
    journal_path: str
    supervisor_state_path: str
    control_ca_path: str
    connector_token_path: str
    inbox_path: str
    inbox_device: int
    inbox_inode: int
    diagnostic_path: str
    diagnostic_device: int
    diagnostic_inode: int


class Pointer(sup.StrictModel):
    ticket_sha256: str = Field(pattern=sup.HEX64)


class Diagnostic(sup.StrictModel):
    time: int
    kind: Literal["launching", "waiting", "preflight_ready", "complete", "paused"]
    stage: Literal["preflight", "supervisor", "broker", "finished"]


def private_directory(path):
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise Blocked("Canonical owner inbox directory required")
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise Blocked("Owner-only inbox directory required")
    return info


def pointer_at(inbox):
    # Pointer is not itself authority: it addresses a signed ticket, not
    # arbitrary paths or commands. The bundle is immutable while in use.
    raw = private_json(inbox / "current.json")
    pointer = Pointer.model_validate(raw)
    if not DIGEST.fullmatch(pointer.ticket_sha256):
        raise Blocked("Invalid inbox ticket address")
    return pointer.ticket_sha256


def diagnostic_rows(fd):
    raw = os.read(fd, MAX_JOURNAL_BYTES + 1)
    if len(raw) > MAX_JOURNAL_BYTES or not raw.startswith(HEADER) or not raw.endswith(b"\n"):
        raise Blocked("Launcher diagnostic ledger invalid")
    rows = []
    for line in raw[len(HEADER) :].splitlines():
        row = Diagnostic.model_validate(
            json.loads(line, object_pairs_hook=unique_object, parse_constant=reject_constant)
        )
        prev = rows[-1] if rows else None
        if row.time < 0 or (prev and (row.time < prev.time or prev.kind == "paused")):
            raise Blocked("Launcher diagnostic history invalid")
        if row.kind == "launching":
            if prev and prev.kind == "launching":
                raise Blocked("Unresolved launcher attempt")
        elif row.kind != "paused" and (not prev or prev.kind != "launching"):
            raise Blocked("Launcher diagnostic history invalid")
        rows.append(row)
    return rows


def add_diagnostic(fd, rows, now, kind, stage):
    row = Diagnostic(time=now, kind=kind, stage=stage)
    if rows and now < rows[-1].time:
        raise Blocked("Launcher clock moved backwards")
    data = row.model_dump_json().encode() + b"\n"
    if os.fstat(fd).st_size + len(data) > MAX_JOURNAL_BYTES or os.write(fd, data) != len(data):
        raise Blocked("Launcher diagnostic ledger full or incomplete")
    os.fsync(fd)
    rows.append(row)


def stable_args(enable):
    names = ("enrollment", "approval", "config", "stop", "journal", "supervisor_state", "control_ca", "connector_token")
    paths = {name: Path(getattr(enable, name + "_path")) for name in names}
    for name, path in paths.items():
        sup.pinned_path(path, getattr(enable, name + "_path"))
    return SimpleNamespace(
        **paths, enrollment_sha256=enable.enrollment_sha256, approval_sha256=enable.approval_sha256, credentials_fd=None
    )


def launch(enable_path, enable_sha256, *, clock=time.time, test_broker=None):
    """Single host wake, or offline preflight when no test broker supplied.

    No CLI path supplies a broker. Production broker/launchd integration is
    deliberately absent pending separately approved implementation.
    """
    enable = sup.signed_file(enable_path, enable_sha256, Enable)
    diagnostic_path = Path(enable.diagnostic_path)
    sup.pinned_path(diagnostic_path, enable.diagnostic_path)
    fd = open_journal(diagnostic_path)
    rows = None
    stage = "preflight"
    selected = None
    bundle_identity = None
    try:
        identity = os.fstat(fd)
        if (identity.st_dev, identity.st_ino) != (enable.diagnostic_device, enable.diagnostic_inode):
            raise Blocked("Launcher diagnostic ledger identity mismatch")
        rows = diagnostic_rows(fd)
        if rows and rows[-1].kind in ("paused", "launching"):
            raise Blocked("Launcher paused or previous wake unresolved")
        now = int(clock())
        inbox = Path(enable.inbox_path)

        def gate(stamp):
            current = sup.signed_file(enable_path, enable_sha256, Enable)
            if current != enable or enable.enabled is not True or stamp >= enable.expires_at:
                raise Blocked("Explicit host launcher enablement absent or expired")
            info = private_directory(inbox)
            if (info.st_dev, info.st_ino) != (enable.inbox_device, enable.inbox_inode):
                raise Blocked("Owner inbox identity changed")
            if selected is not None:
                if pointer_at(inbox) != selected:
                    raise Blocked("Independently signed inbox ticket withdrawn or replaced")
                bundle_info = private_directory(inbox / selected)
                if bundle_identity is None or (bundle_info.st_dev, bundle_info.st_ino) != bundle_identity:
                    raise Blocked("Authenticated inbox bundle identity changed")

        gate(now)
        args = stable_args(enable)
        add_diagnostic(fd, rows, now, "launching", stage)

        def prepare(params, policy, stamp):
            nonlocal selected, bundle_identity
            gate(stamp)
            selected = pointer_at(inbox)
            bundle = inbox / selected
            info = private_directory(bundle)
            bundle_identity = (info.st_dev, info.st_ino)
            params.ticket = bundle / "ticket.json"
            params.ticket_sha256 = selected
            signed = sup.signed_file(params.ticket, selected, sup.SignedTicket)
            sup.verify_signature(
                "poll", signed.ticket, signed.monitoring_owner_signature, policy.monitoring_owner_public_key
            )
            if (
                signed.ticket.enrollment_sha256 != params.enrollment_sha256
                or signed.ticket.approval_sha256 != params.approval_sha256
            ):
                raise Blocked("Inbox ticket not independently authorized for this enrollment")
            for name in ("lease", "runtime", "price", "activation", "source_link_receipt", "cost_watch"):
                setattr(params, name, bundle / (name.replace("_", "-") + ".json"))
                setattr(params, name + "_sha256", getattr(signed.ticket, name + "_sha256"))
            gate(stamp)

        def broker(*args):
            nonlocal stage
            stage = "broker"
            # Injection only from an offline synthetic test. Never resolve
            # a broker executable, credential profile or provider from inbox.
            descriptor = test_broker(*args)
            stage = "supervisor"
            return descriptor

        stage = "supervisor"
        report = sup.tick(
            args,
            clock=clock,
            prepare=prepare,
            gate=gate,
            broker=broker if test_broker is not None else None,
            preflight_only=test_broker is None,
        )
        kind = {
            "waiting": "waiting",
            "preflight_ready": "preflight_ready",
            "healthy": "complete",
            "degraded": "complete",
        }.get(report.get("status"))
        if kind is None:
            raise Blocked("Unexpected supervisor outcome")
        add_diagnostic(fd, rows, int(clock()), kind, "finished")
        return {**report, "launcher": kind, "production_broker_enabled": False}
    except Exception:
        if rows is not None and (not rows or rows[-1].kind != "paused"):
            try:
                add_diagnostic(fd, rows, max(int(clock()), rows[-1].time if rows else 0), "paused", stage)
            except Exception:
                pass
        raise Blocked("Host launcher stopped; independent review required") from None
    finally:
        os.close(fd)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--enable", type=Path, required=True)
    parser.add_argument("--enable-sha256", required=True)
    args = parser.parse_args(argv)
    prior = logging.root.manager.disable
    logging.disable(logging.CRITICAL)
    try:
        print(json.dumps(launch(args.enable, args.enable_sha256)), flush=True)
        return 0
    except Exception:
        print(
            json.dumps({"status": "stopped", "scheduler_enabled": False, "production_broker_enabled": False}),
            flush=True,
        )
        return 1
    finally:
        logging.disable(prior)


if __name__ == "__main__":
    raise SystemExit(main())
