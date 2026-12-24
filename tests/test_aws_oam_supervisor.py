"""Recurring supervisor safety tests: synthetic signatures and mock or fake wire only."""

import json
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import pytest

from connectors import aws_oam_supervisor as sup
from connectors.aws_oam_guard import Blocked, open_journal
from test_aws_oam_guard import write_private
from test_aws_oam_adapter import runtime  # noqa: F401
from test_aws_oam_runtime import fixture, wire, temporary_pipe  # noqa: F401


def public(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def sign(key, domain, model):
    return key.sign(sup.signing_bytes(domain, model)).hex()


def write_model(path, model):
    return write_private(path, model.model_dump_json().encode())


@pytest.fixture
def supervisor(fixture):  # noqa: F811
    paths, activation, now = fixture
    root = paths["config"].parent
    keys = [Ed25519PrivateKey.generate() for _ in range(3)]
    args = SimpleNamespace(**{k.replace("-", "_"): v for k, v in paths.items()}, credentials_fd=None)
    for name in sup.POLL_DIGESTS:
        setattr(
            args,
            name + "_sha256",
            activation[name + "_sha256"]
            if name != "activation"
            else write_private(paths["activation"], json.dumps(activation).encode()),
        )
    args.supervisor_state = root / "supervisor"
    args.enrollment = root / "enrollment"
    args.ticket = root / "ticket"
    args.cost_watch = root / "cost-watch"
    write_private(args.supervisor_state, sup.HEADER)
    journal = args.journal.stat()
    state = args.supervisor_state.stat()
    policy = sup.Enrollment(
        approval_sha256=args.approval_sha256,
        source_owner_public_key=public(keys[0]),
        monitoring_owner_public_key=public(keys[1]),
        cost_watch_public_key=public(keys[2]),
        recurring_source_owner_authorized=True,
        recurring_monitoring_owner_authorized=True,
        independent_cost_watch_authorized=True,
        not_before=now - 5,
        expires_at=now + 5000,
        poll_interval_seconds=660,
        supervisor_state_path=str(args.supervisor_state),
        supervisor_state_device=state.st_dev,
        supervisor_state_inode=state.st_ino,
        journal_path=str(args.journal),
        journal_device=journal.st_dev,
        journal_inode=journal.st_ino,
        stop_path=str(args.stop),
    )
    signed = sup.SignedEnrollment(
        enrollment=policy,
        source_owner_signature=sign(keys[0], "enrollment", policy),
        monitoring_owner_signature=sign(keys[1], "enrollment", policy),
    )
    args.enrollment_sha256 = write_model(args.enrollment, signed)
    mint(args, keys, now)
    return args, keys, now


def mint(args, keys, now, **cost_overrides):
    """Only test fixture simulates external independent issuers."""
    lease = json.loads(args.lease.read_text())
    lease.update(not_before=now - 1, expires_at=now + 650)
    args.lease_sha256 = write_private(args.lease, json.dumps(lease).encode())
    price = json.loads(args.price.read_text())
    price["verified_at"] = now - 1
    args.price_sha256 = write_private(args.price, json.dumps(price).encode())
    rt = json.loads(args.runtime.read_text())
    rt.update(
        lease_sha256=args.lease_sha256,
        price_evidence_sha256=args.price_sha256,
        price_verified_at=now - 1,
        price_verified_until=now + 1000,
    )
    args.runtime_sha256 = write_private(args.runtime, json.dumps(rt).encode())
    act = json.loads(args.activation.read_text())
    act.update(
        lease_sha256=args.lease_sha256,
        runtime_sha256=args.runtime_sha256,
        price_sha256=args.price_sha256,
        source_cost_checked_at=now,
    )
    args.activation_sha256 = write_private(args.activation, json.dumps(act).encode())
    data = dict(
        enrollment_sha256=args.enrollment_sha256,
        approval_sha256=args.approval_sha256,
        lease_sha256=args.lease_sha256,
        source_incremental_cost_minor=0,
        source_zero_incremental_charge_attested=True,
        independent_watch_operational=True,
        checked_at=now,
        expires_at=now + 650,
    )
    evidence = sup.CostWatch(**(data | cost_overrides))
    args.cost_watch_sha256 = write_model(
        args.cost_watch,
        sup.SignedCostWatch(evidence=evidence, cost_watch_signature=sign(keys[2], "cost-watch", evidence)),
    )
    ticket = sup.PollTicket(
        enrollment_sha256=args.enrollment_sha256,
        **{k + "_sha256": getattr(args, k + "_sha256") for k in sup.POLL_DIGESTS},
        cost_watch_sha256=args.cost_watch_sha256,
        not_before=lease["not_before"],
        expires_at=lease["expires_at"],
    )
    args.ticket_sha256 = write_model(
        args.ticket, sup.SignedTicket(ticket=ticket, monitoring_owner_signature=sign(keys[1], "poll", ticket))
    )


def argv(args):
    output = []
    for key, value in vars(args).items():
        if value is not None and key != "mode":
            output.extend(["--" + key.replace("_", "-"), str(value)])
    return output


def state(args):
    fd = open_journal(args.supervisor_state)
    try:
        return sup.load_state(fd)
    finally:
        import os

        os.close(fd)


def test_actual_supervisor_entrypoint_mocked_wire(supervisor, wire, capsys):  # noqa: F811
    args, _, now = supervisor
    args.credentials_fd = temporary_pipe(now)
    assert sup.main(argv(args)) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["supervisor"] == "one_attempt_complete" and report["observations"] == 19
    assert [r.method for r in wire[0]] == ["GET", "GET", "POST"]
    assert [r.kind for r in state(args)] == ["attempt", "complete"]


def test_sleep_restart_no_catchup(supervisor, monkeypatch):
    args, keys, now = supervisor
    calls = []

    def fake_one_shot(params, clock):
        assert params.mode == "once"
        calls.append(clock())
        return {"status": "healthy", "scheduler_enabled": False}

    monkeypatch.setattr(sup.runtime, "execute", fake_one_shot)
    assert sup.tick(args, clock=lambda: now)["supervisor"] == "one_attempt_complete"
    assert sup.tick(args, clock=lambda: now + 659)["status"] == "waiting"
    # Three missed intervals while asleep -> exactly one fresh approved attempt.
    after = now + 1980
    mint(args, keys, after)
    assert sup.tick(args, clock=lambda: after)["supervisor"] == "one_attempt_complete"
    assert calls == [now, after]
    assert [r.kind for r in state(args)] == ["attempt", "complete", "attempt", "complete"]


@pytest.mark.parametrize(
    "bad",
    [
        "cost-missing",
        "cost-positive",
        "cost-watch-down",
        "cost-stale",
        "signature",
        "not-enrolled",
        "stop",
        "ticket-missing",
        "wrong-cadence",
    ],
)
def test_fail_closed_before_one_shot(supervisor, monkeypatch, bad):
    args, keys, now = supervisor
    monkeypatch.setattr(sup.runtime, "execute", lambda *a, **k: pytest.fail("one-shot forbidden"))
    if bad == "cost-missing":
        args.cost_watch.unlink()
    elif bad == "cost-positive":
        mint(args, keys, now, source_incremental_cost_minor=1)
    elif bad == "cost-watch-down":
        mint(args, keys, now, independent_watch_operational=False)
    elif bad == "cost-stale":
        mint(args, keys, now, expires_at=now)
    elif bad == "signature":
        ticket = json.loads(args.ticket.read_text())
        ticket["monitoring_owner_signature"] = "a" * 128
        args.ticket_sha256 = write_private(args.ticket, json.dumps(ticket).encode())
    elif bad in {"not-enrolled", "wrong-cadence"}:
        signed = sup.SignedEnrollment.model_validate_json(args.enrollment.read_text())
        policy = signed.enrollment.model_copy(
            update={"recurring_source_owner_authorized": False}
            if bad == "not-enrolled"
            else {"poll_interval_seconds": 120}
        )
        args.enrollment_sha256 = write_model(
            args.enrollment,
            sup.SignedEnrollment(
                enrollment=policy,
                source_owner_signature=sign(keys[0], "enrollment", policy),
                monitoring_owner_signature=sign(keys[1], "enrollment", policy),
            ),
        )
    elif bad == "stop":
        write_private(args.stop, b'{"state":"stop"}')
    elif bad == "ticket-missing":
        args.ticket.unlink()
    with pytest.raises(Blocked):
        sup.tick(args, clock=lambda: now)
    assert [r.kind for r in state(args)] == ["paused"]


def test_failure_latches_pause(supervisor, monkeypatch):
    args, keys, now = supervisor

    def crash(*a, **k):
        raise RuntimeError("synthetic failure")

    monkeypatch.setattr(sup.runtime, "execute", crash)
    with pytest.raises(Blocked):
        sup.tick(args, clock=lambda: now)
    assert [r.kind for r in state(args)] == ["attempt", "paused"]
    mint(args, keys, now + 660)
    monkeypatch.setattr(sup.runtime, "execute", lambda *a, **k: pytest.fail("pause must persist"))
    with pytest.raises(Blocked):
        sup.tick(args, clock=lambda: now + 660)


def test_unresolved_process_crash_persistent(supervisor, monkeypatch):
    args, keys, now = supervisor
    fd = open_journal(args.supervisor_state)
    try:
        sup.append_state(fd, [], "attempt", now, args.lease_sha256)
    finally:
        import os

        os.close(fd)
    mint(args, keys, now + 660)
    monkeypatch.setattr(sup.runtime, "execute", lambda *a, **k: pytest.fail("unresolved attempt forbidden"))
    with pytest.raises(Blocked):
        sup.tick(args, clock=lambda: now + 660)
    assert [r.kind for r in state(args)] == ["attempt", "paused"]


def test_concurrent_process_lock(supervisor, monkeypatch):
    args, _, now = supervisor
    fd = open_journal(args.supervisor_state)
    try:
        monkeypatch.setattr(sup.runtime, "execute", lambda *a, **k: pytest.fail("concurrent one-shot forbidden"))
        with pytest.raises(OSError):
            sup.tick(args, clock=lambda: now)
    finally:
        import os

        os.close(fd)


def test_receipt_revoked_before_completion(supervisor, monkeypatch):
    args, _, now = supervisor

    def fake(*a, **k):
        args.cost_watch.unlink()
        return {"status": "healthy", "scheduler_enabled": False}

    monkeypatch.setattr(sup.runtime, "execute", fake)
    with pytest.raises(Blocked):
        sup.tick(args, clock=lambda: now)
    assert [r.kind for r in state(args)] == ["attempt", "paused"]


def test_cost_feed_loss_after_identity_blocks_metrics(supervisor, wire, monkeypatch, capsys):  # noqa: F811
    args, _, now = supervisor
    original = sup.runtime.ExplicitSession
    sessions = []

    class LossAfterIdentity(original):
        def client(self, service, **kwargs):
            client = super().client(service, **kwargs)
            sessions.append((service, client))
            if service == "sts":
                client.after_identity = lambda: args.cost_watch.unlink()
            return client

    monkeypatch.setattr(sup.runtime, "ExplicitSession", LossAfterIdentity)
    args.credentials_fd = temporary_pipe(now)
    assert sup.main(argv(args)) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "stopped"
    assert [r.kind for r in state(args)] == ["attempt", "paused"]
    assert len(sessions) == 2
    assert sessions[0][1].identity_calls == 1
    assert sessions[1][1].metric_calls == 0
    assert [r.method for r in wire[0]] == ["GET"]


def test_respects_first_pilot_guard_history(supervisor, monkeypatch):
    args, _, now = supervisor
    raw = {
        "time": now - 100,
        "source": "a" * 64,
        "lease": "b" * 64,
        "kind": "identity",
        "count": 1,
    }
    from connectors.aws_oam_guard import JOURNAL_HEADER

    write_private(args.journal, JOURNAL_HEADER + json.dumps(raw).encode() + b"\n")
    monkeypatch.setattr(sup.runtime, "execute", lambda *a, **k: pytest.fail("prior pilot cadence has not elapsed"))
    assert sup.tick(args, clock=lambda: now)["status"] == "waiting"
    assert not state(args)
