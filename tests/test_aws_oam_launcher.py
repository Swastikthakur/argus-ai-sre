"""Launcher tests use synthetic owner artifacts, mock wire and a fake temporary pipe broker."""

import json
import os

import pytest

from connectors import aws_oam_launcher as launcher
from connectors.aws_oam_guard import Blocked, JOURNAL_HEADER, open_journal
from test_aws_oam_guard import write_private
from test_aws_oam_adapter import runtime  # noqa: F401
from test_aws_oam_runtime import fixture, wire, temporary_pipe  # noqa: F401
from test_aws_oam_supervisor import supervisor, mint, state, write_model  # noqa: F401


def publish(args, inbox):
    folder = inbox / args.ticket_sha256
    folder.mkdir(mode=0o700)
    for name in ("ticket", "lease", "runtime", "price", "activation", "source_link_receipt", "cost_watch"):
        write_private(folder / (name.replace("_", "-") + ".json"), getattr(args, name).read_bytes())
    write_private(inbox / "current.json", launcher.Pointer(ticket_sha256=args.ticket_sha256).model_dump_json().encode())
    return folder


@pytest.fixture
def host(supervisor):  # noqa: F811
    args, keys, now = supervisor
    root = args.config.parent
    inbox = root / "inbox"
    inbox.mkdir(mode=0o700)
    diagnostic = root / "launcher-ledger"
    write_private(diagnostic, launcher.HEADER)
    ident = diagnostic.stat()
    info = inbox.stat()
    enable = launcher.Enable(
        enabled=True,
        expires_at=now + 5000,
        enrollment_sha256=args.enrollment_sha256,
        approval_sha256=args.approval_sha256,
        **{
            n + "_path": str(getattr(args, n))
            for n in (
                "enrollment",
                "approval",
                "config",
                "stop",
                "journal",
                "supervisor_state",
                "control_ca",
                "connector_token",
            )
        },
        inbox_path=str(inbox),
        inbox_device=info.st_dev,
        inbox_inode=info.st_ino,
        diagnostic_path=str(diagnostic),
        diagnostic_device=ident.st_dev,
        diagnostic_inode=ident.st_ino,
    )
    path = root / "enable"
    digest = write_model(path, enable)
    folder = publish(args, inbox)
    return args, keys, now, inbox, folder, path, digest, diagnostic


def diagnostics(path):
    fd = open_journal(path)
    try:
        return launcher.diagnostic_rows(fd)
    finally:
        os.close(fd)


def fake_broker(calls, now):
    def get(role_arn, role_id, region, expires, clock):
        assert role_arn.endswith("fixture-role") and region == "ap-south-2"
        assert role_id.startswith("AROA") and clock() <= expires
        calls.append(clock())
        return temporary_pipe(now)

    return get


def test_cli_preflight_no_broker_or_wire(host, wire, capsys):  # noqa: F811
    args, _, _, _, _, path, digest, diagnostic = host
    assert launcher.main(["--enable", str(path), "--enable-sha256", digest]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "preflight_ready" and report["aws_calls"] == 0
    assert report["production_broker_enabled"] is False
    assert not wire[0] and not state(args)
    assert [r.kind for r in diagnostics(diagnostic)] == ["launching", "preflight_ready"]


def test_broker_after_verified_due_gates(host, wire):  # noqa: F811
    args, _, now, _, _, path, digest, diagnostic = host
    calls = []
    report = launcher.launch(path, digest, clock=lambda: now, test_broker=fake_broker(calls, now))
    assert report["launcher"] == "complete" and report["observations"] == 19
    assert calls == [now]
    assert [r.method for r in wire[0]] == ["GET", "GET", "POST"]
    assert [r.kind for r in state(args)] == ["attempt", "complete"]
    assert [r.kind for r in diagnostics(diagnostic)] == ["launching", "complete"]


@pytest.mark.parametrize(
    "bad",
    [
        "disabled",
        "expired-enable",
        "missing-pointer",
        "missing-ticket",
        "bad-ticket",
        "bad-cost",
        "bad-price",
        "stop",
        "stale-lease",
        "wrong-ca",
        "symlink-bundle",
    ],
)
def test_no_broker_or_aws_before_gates(host, wire, bad):  # noqa: F811
    args, keys, now, inbox, folder, path, digest, diagnostic = host
    if bad in {"disabled", "expired-enable"}:
        enabled = launcher.Enable.model_validate_json(path.read_text())
        enabled = enabled.model_copy(update={"enabled": False} if bad == "disabled" else {"expires_at": now})
        digest = write_model(path, enabled)
    elif bad == "missing-pointer":
        (inbox / "current.json").unlink()
    elif bad == "missing-ticket":
        (folder / "ticket.json").unlink()
    elif bad == "bad-ticket":
        (folder / "ticket.json").write_text("{}")
    elif bad == "bad-cost":
        mint(args, keys, now, source_incremental_cost_minor=1)
        publish(args, inbox)
    elif bad == "bad-price":
        (folder / "price.json").write_text("{}")
    elif bad == "stop":
        write_private(args.stop, b'{"state":"stop"}')
    elif bad == "stale-lease":
        now += 700
    elif bad == "wrong-ca":
        write_private(args.control_ca, b"wrong")
    else:
        hidden = inbox / "renamed"
        folder.rename(hidden)
        folder.symlink_to(hidden, target_is_directory=True)
    with pytest.raises(Blocked):
        launcher.launch(path, digest, clock=lambda: now, test_broker=lambda *a: pytest.fail("broker forbidden"))
    assert not wire[0]
    assert not any(r.kind == "attempt" for r in state(args))
    assert diagnostics(diagnostic)[-1].kind == "paused"


def test_early_wake_ignores_unissued_ticket(host, wire):  # noqa: F811
    args, _, now, inbox, _, path, digest, diagnostic = host
    row = {"time": now - 100, "source": "a" * 64, "lease": "b" * 64, "kind": "identity", "count": 1}
    write_private(args.journal, JOURNAL_HEADER + json.dumps(row).encode() + b"\n")
    (inbox / "current.json").unlink()
    report = launcher.launch(path, digest, clock=lambda: now, test_broker=lambda *a: pytest.fail("broker forbidden"))
    assert report["status"] == "waiting"
    assert not state(args) and not wire[0]
    assert diagnostics(diagnostic)[-1].kind == "waiting"


def test_sleep_resume_one_new_tick_no_catchup(host, wire, monkeypatch):  # noqa: F811
    args, keys, now, inbox, _, path, digest, diagnostic = host
    calls = []
    assert (
        launcher.launch(path, digest, clock=lambda: now, test_broker=fake_broker(calls, now))["launcher"] == "complete"
    )
    assert (
        launcher.launch(path, digest, clock=lambda: now + 100, test_broker=lambda *a: pytest.fail("early"))["status"]
        == "waiting"
    )
    after = now + 1980
    # Restricted Signal validates against server wall clock too; simulate the same wake time.
    monkeypatch.setattr("argus.db.now", lambda: after)
    mint(args, keys, after)
    publish(args, inbox)
    assert (
        launcher.launch(path, digest, clock=lambda: after, test_broker=fake_broker(calls, after))["launcher"]
        == "complete"
    )
    assert calls == [now, after]
    assert sum(r.method == "POST" for r in wire[0]) == 2
    assert [r.kind for r in state(args)] == ["attempt", "complete", "attempt", "complete"]
    assert diagnostics(diagnostic)[-1].kind == "complete"


def test_broker_failure_persists_no_restart(host, wire):  # noqa: F811
    args, _, now, _, _, path, digest, diagnostic = host

    def fail(*a):
        raise RuntimeError("synthetic broker error")

    with pytest.raises(Blocked):
        launcher.launch(path, digest, clock=lambda: now, test_broker=fail)
    assert diagnostics(diagnostic)[-1].kind == "paused" and diagnostics(diagnostic)[-1].stage == "broker"
    assert [r.kind for r in state(args)] == ["attempt", "paused"]
    with pytest.raises(Blocked):
        launcher.launch(path, digest, clock=lambda: now + 660, test_broker=lambda *a: pytest.fail("retry forbidden"))
    assert not wire[0]


def test_withdrawal_after_broker_blocks_network(host, wire):  # noqa: F811
    args, _, now, inbox, _, path, digest, diagnostic = host
    desc = []

    def broker(*a):
        fd = temporary_pipe(now)
        desc.append(fd)
        (inbox / "current.json").unlink()
        return fd

    with pytest.raises(Blocked):
        launcher.launch(path, digest, clock=lambda: now, test_broker=broker)
    assert not wire[0]
    assert [r.kind for r in state(args)] == ["attempt", "paused"]
    assert diagnostics(diagnostic)[-1].kind == "paused"
    with pytest.raises(OSError):
        os.fstat(desc[0])


def test_named_file_or_invalid_descriptor_refused(host, wire):  # noqa: F811
    args, _, now, _, _, path, digest, diagnostic = host

    def broker(*a):
        return os.open(path, os.O_RDONLY)

    with pytest.raises(Blocked):
        launcher.launch(path, digest, clock=lambda: now, test_broker=broker)
    assert not wire[0]
    assert [r.kind for r in state(args)] == ["attempt", "paused"]
    assert diagnostics(diagnostic)[-1].kind == "paused"


def test_single_launcher_process_lock(host, wire):  # noqa: F811
    _, _, now, _, _, path, digest, diagnostic = host
    fd = open_journal(diagnostic)
    try:
        with pytest.raises(OSError):
            launcher.launch(path, digest, clock=lambda: now, test_broker=lambda *a: pytest.fail("concurrent"))
        assert not wire[0]
    finally:
        os.close(fd)


def test_bundle_replacement_after_broker_refused(host, wire):  # noqa: F811
    args, _, now, inbox, folder, path, digest, diagnostic = host

    def broker(*a):
        moved = inbox / "old"
        folder.rename(moved)
        folder.mkdir(mode=0o700)
        for item in moved.iterdir():
            write_private(folder / item.name, item.read_bytes())
        return temporary_pipe(now)

    with pytest.raises(Blocked):
        launcher.launch(path, digest, clock=lambda: now, test_broker=broker)
    assert not wire[0]
    assert [r.kind for r in state(args)] == ["attempt", "paused"]
    assert diagnostics(diagnostic)[-1].kind == "paused"
