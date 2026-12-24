"""Offline regression tests: no Docker, database, keys or customer data."""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from scripts import private_backup as backup


def protected_dir(path: Path):
    path.mkdir(mode=0o700)
    return path


def protected_file(path: Path, data=b"synthetic"):
    path.write_bytes(data)
    path.chmod(0o600)
    return path


def python(code):
    return [sys.executable, "-c", code]


def test_pipeline_validates_every_exit_and_bounds():
    env = backup.execution_environment()
    consumer = python("import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())")
    source = python("import sys; sys.stdout.buffer.write(b'fixture ciphertext')")
    stream = io.BytesIO()
    size, digest = backup.run_pipeline(source, consumer, env, stream)
    assert stream.getvalue() == b"fixture ciphertext"
    assert size == len(stream.getvalue())
    assert digest == hashlib.sha256(stream.getvalue()).hexdigest()
    with pytest.raises(ValueError, match="pipeline"):
        backup.run_pipeline(python("raise SystemExit(8)"), consumer, env, io.BytesIO())
    with pytest.raises(ValueError, match="pipeline"):
        backup.run_pipeline(source, python("raise SystemExit(4)"), env, io.BytesIO())
    with pytest.raises(ValueError, match="byte limit"):
        backup.run_pipeline(source, consumer, env, io.BytesIO(), max_bytes=3)
    with pytest.raises(TimeoutError):
        backup.run_pipeline(python("import time; time.sleep(5)"), consumer, env, io.BytesIO(), timeout=0.05)


def args_for(tmp_path, local_oidc=False):
    return SimpleNamespace(
        destination=protected_dir(tmp_path / "backups"),
        env_file=protected_file(tmp_path / "private.env"),
        recipient="age1" + "q" * 58,   # dummy; real recipient checksum is validated by age, never by a mock
        docker_context="local-fixture",
        local_oidc=local_oidc,
        local_model=False,
        restricted_metrics=local_oidc,
        max_bytes=100,
    )


@pytest.fixture
def fake_private_stack(monkeypatch):
    monkeypatch.setattr(backup.private, "read_config", lambda path: {})
    monkeypatch.setattr(backup.private, "validate", lambda *args, **kwargs: None)
    monkeypatch.setattr(backup, "private_compose_command", lambda *args: (["compose-fixture"], {}))


def test_backup_atomic_set_and_verification(tmp_path, fake_private_stack, monkeypatch):
    args = args_for(tmp_path, local_oidc=True)
    commands = []

    def pipeline(source, consumer, env, out=None, max_bytes=999):
        commands.append((source, consumer, max_bytes))
        if out is None:
            return 0, ""
        payload = b"synthetic encrypted archive"
        out.write(payload)
        return len(payload), hashlib.sha256(payload).hexdigest()

    monkeypatch.setattr(backup, "run_pipeline", pipeline)
    name = backup.backup(args)
    result = args.destination / name
    assert result.is_dir()
    assert result.stat().st_mode & 0o077 == 0
    assert {p.name for p in result.iterdir()} == {"argus.dump.age", "keycloak.dump.age", "manifest.json"}
    assert all(p.stat().st_mode & 0o077 == 0 for p in result.iterdir())
    assert [cmd[0][3] for cmd in commands] == ["postgres", "oidc-db"]
    assert all("pg_dump" in cmd[0] for cmd in commands)
    assert all(cmd[1][:2] == ["age", "--encrypt"] for cmd in commands)
    assert commands[1][2] < commands[0][2]  # combined size limit
    identity = protected_file(tmp_path / "identity")
    check = SimpleNamespace(backup_directory=result, identity=identity, expect_local_oidc=True)
    assert backup.verify(check) == 2
    assert commands[-1][1] == ["pg_restore", "--file=/dev/null", "--exit-on-error"]
    assert commands[-1][0][:2] == ["age", "--decrypt"]
    check.expect_local_oidc = False
    with pytest.raises(ValueError, match="expected database"):
        backup.verify(check)
    check.expect_local_oidc = True
    (result / "argus.dump.age").write_bytes(b"x" * len(b"synthetic encrypted archive"))
    with pytest.raises(ValueError, match="checksum"):
        backup.verify(check)


def test_failed_second_dump_never_publishes_partial_or_deletes_previous(tmp_path, fake_private_stack, monkeypatch):
    args = args_for(tmp_path, local_oidc=True)
    previous = protected_dir(args.destination / "previous")
    protected_file(previous / "preserve")

    def pipeline(source, consumer, env, out, max_bytes):
        if "oidc-db" in source:
            raise ValueError("synthetic failure")
        out.write(b"partial")
        return 7, hashlib.sha256(b"partial").hexdigest()

    monkeypatch.setattr(backup, "run_pipeline", pipeline)
    with pytest.raises(ValueError, match="synthetic failure"):
        backup.backup(args)
    assert set(p.name for p in args.destination.iterdir()) == {"previous", ".argus-backup.lock"}
    assert (previous / "preserve").read_bytes() == b"synthetic"


def test_concurrent_attempt_is_refused(tmp_path):
    destination = protected_dir(tmp_path / "backups")
    with backup.backup_lock(destination):
        with pytest.raises(BlockingIOError):
            with backup.backup_lock(destination):
                pytest.fail("second backup must not run")


def test_unsafe_paths_rejected(tmp_path):
    path = protected_file(tmp_path / "private")
    path.chmod(0o644)
    with pytest.raises(ValueError, match="owner-only"):
        backup.protected_path(path)
    path.chmod(0o600)
    link = tmp_path / "link"
    link.symlink_to(path)
    with pytest.raises(ValueError, match="symlink"):
        backup.protected_path(link)
    os.link(path, tmp_path / "hardlink")
    with pytest.raises(ValueError, match="single-link"):
        backup.protected_path(path)


def test_manifest_rejects_duplicates_and_unexpected_file_names(tmp_path):
    directory = protected_dir(tmp_path / "backup")
    path = protected_file(directory / "manifest.json", b'{"format":1,"format":1,"databases":{}}')
    with pytest.raises(ValueError, match="Duplicate"):
        backup.read_manifest(directory)
    path.write_text(json.dumps({"format": 1, "created_utc": "20261224T121212Z", "databases": {"../anything": {}}}))
    with pytest.raises(ValueError, match="Unexpected"):
        backup.read_manifest(directory)


def test_remote_context_and_env_override_are_rejected(tmp_path, monkeypatch):
    args = args_for(tmp_path)
    monkeypatch.setenv("DOCKER_HOST", "tcp://somewhere.invalid:2375")
    monkeypatch.setenv("DOCKER_CONTEXT", "other")
    monkeypatch.setenv("PGHOST", "db.invalid")
    monkeypatch.setenv("ARGUS_PRODUCTION", "0")
    monkeypatch.setenv("COMPOSE_PROJECT_NAME", "other")
    assert not any(
        key in backup.execution_environment()
        for key in ("DOCKER_HOST", "DOCKER_CONTEXT", "PGHOST", "ARGUS_PRODUCTION", "COMPOSE_PROJECT_NAME")
    )
    calls = []

    def run(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout='"tcp://remote.invalid:2375"')

    monkeypatch.setattr(backup.subprocess, "run", run)
    with pytest.raises(ValueError, match="non-local"):
        backup.private_compose_command(args.env_file, {}, args)
    assert len(calls) == 1 and calls[0][:4] == ["docker", "context", "inspect", args.docker_context]


def test_cli_suppresses_failure_detail(tmp_path, monkeypatch, capsys):
    def fail(args):
        raise ValueError("must not be printed")
    monkeypatch.setattr(backup, "verify", fail)
    with pytest.raises(SystemExit) as exc:
        backup.main(["verify", "--backup-directory", str(tmp_path), "--identity", str(tmp_path / "no-key")])
    assert exc.value.code == 1
    assert "must not be printed" not in capsys.readouterr().err
