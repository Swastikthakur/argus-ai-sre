"""Local-only encrypted PostgreSQL backups for the private ARGUS installation.

Dump bytes stream from the existing local private Compose services into age;
no plaintext dump is written to the host. Verification is an offline archive
decode, not a database restore or an availability guarantee.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import stat
import subprocess
import tempfile
import time
import uuid

if __package__:
    from . import private_compose as private
else:
    import private_compose as private

DATABASES = {"argus": "postgres", "keycloak": "oidc-db"}
FORMAT = 1
MAX_MANIFEST_BYTES = 8192
MAX_BACKUP_BYTES = 5 * 1024**3
TIMEOUT_SECONDS = 600


def protected_path(path: Path, *, directory: bool = False) -> Path:
    path = path.expanduser()
    if path.is_symlink():
        raise ValueError("Use an owner-controlled path, not a symlink")
    resolved = path.resolve(strict=True)
    if resolved.is_relative_to(private.ROOT):
        raise ValueError("Keep backup material outside the source checkout")
    info = resolved.stat()
    if (
        not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
        or (not directory and info.st_nlink != 1)
    ):
        raise ValueError("Require an owner-only directory or regular single-link file")
    return resolved


def execution_environment(config=None, local_oidc=False):
    return {
        key: value
        for key, value in private.compose_environment(config, local_oidc).items()
        if not key.startswith(("DOCKER_", "PG"))
    }


def private_compose_command(env_file, config, args):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", args.docker_context):
        raise ValueError("Invalid Docker context name")
    env = execution_environment(config, args.local_oidc)
    endpoint = subprocess.run(
        ["docker", "context", "inspect", args.docker_context, "--format", "{{json .Endpoints.docker.Host}}"],
        env=env,
        cwd=private.ROOT,
        check=True,
        capture_output=True,
        timeout=10,
        text=True,
    )
    try:
        host = json.loads(endpoint.stdout)
        if not isinstance(host, str) or not host.startswith("unix:///"):
            raise ValueError
    except (ValueError, TypeError):
        raise ValueError("Refusing a non-local Docker context") from None

    project = (
        "argus-private-metrics"
        if args.restricted_metrics
        else ("argus-private-local" if args.local_oidc else "argus-private")
    )
    base = [
        "docker", "--context", args.docker_context, "compose",
        "--project-name", project, "--project-directory", str(private.ROOT),
        "--env-file", str(env_file), "-f", str(private.ROOT / "compose.private.yaml"),
    ]
    if args.local_oidc:
        base += ["-f", str(private.ROOT / "compose.local-oidc.yaml")]
    if args.local_model:
        base += ["-f", str(private.ROOT / "compose.local-model.yaml")]
    if args.restricted_metrics:
        base += ["-f", str(private.ROOT / "compose.restricted-metrics.yaml")]
    subprocess.run(
        base + ["config", "--quiet"], env=env, cwd=private.ROOT,
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20,
    )
    return base, env


def run_pipeline(source, consumer, env, out=None, max_bytes=MAX_BACKUP_BYTES, timeout=TIMEOUT_SECONDS):
    """Execute only fixed arguments, fail on either stage, and stop on time/size bounds."""
    deadline = time.monotonic() + timeout
    processes = []

    def remaining():
        value = deadline - time.monotonic()
        if value <= 0:
            raise TimeoutError("Backup pipeline deadline elapsed")
        return value

    try:
        first = subprocess.Popen(
            source, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL
        )
        processes.append(first)
        assert first.stdout is not None
        second = subprocess.Popen(
            consumer, env=env, stdin=first.stdout,
            stdout=subprocess.PIPE if out is not None else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        processes.append(second)
        first.stdout.close()
        size = 0
        digest = hashlib.sha256()
        if out is not None:
            assert second.stdout is not None
            with selectors.DefaultSelector() as selector:
                selector.register(second.stdout, selectors.EVENT_READ)
                while True:
                    if not selector.select(remaining()):
                        raise TimeoutError("Backup pipeline deadline elapsed")
                    chunk = os.read(second.stdout.fileno(), 65536)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > max_bytes:
                        raise ValueError("Encrypted backup exceeded the configured byte limit")
                    digest.update(chunk)
                    out.write(chunk)
            second.stdout.close()
        for process in reversed(processes):
            if process.wait(timeout=remaining()) != 0:
                raise ValueError("Backup or verification pipeline failed")
        if out is not None and size == 0:
            raise ValueError("Empty encrypted backup")
        return size, digest.hexdigest()
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
        for process in processes:
            process.wait()
            if process.stdout is not None:
                process.stdout.close()


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def backup_lock(destination):
    lock = destination / ".argus-backup.lock"
    fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_nlink != 1:
            raise ValueError("Unsafe backup lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def backup(args):
    destination = protected_path(args.destination, directory=True)
    with backup_lock(destination):
        return create_backup(args, destination)


def create_backup(args, destination):
    env_file = protected_path(args.env_file)
    if not re.fullmatch(r"age1[023456789acdefghjklmnpqrstuvwxyz]{58}", args.recipient):
        raise ValueError("Use an independently approved native age X25519 public recipient")
    if not 1 <= args.max_bytes <= MAX_BACKUP_BYTES:
        raise ValueError("Maximum ciphertext size must be 1 byte to 5 GiB")
    config = private.read_config(env_file)
    private.validate(
        config, local_oidc=args.local_oidc, local_model=args.local_model,
        restricted_metrics=args.restricted_metrics,
    )
    base, env = private_compose_command(env_file, config, args)
    names = ["argus", "keycloak"] if args.local_oidc else ["argus"]
    created = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    final = destination / f"argus-{created}-{uuid.uuid4().hex[:12]}"
    stage = Path(tempfile.mkdtemp(prefix=".argus-incomplete-", dir=destination))
    entries = {}
    try:
        total = 0
        for name in names:
            path = stage / f"{name}.dump.age"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as out:
                # Read-only dump from the existing service; no credentials in argv.
                source = base + [
                    "exec", "-T", DATABASES[name], "pg_dump",
                    "-U", "postgres", "-d", name, "--format=custom", "--lock-wait-timeout=5s",
                ]
                consumer = ["age", "--encrypt", "--recipient", args.recipient]
                size, digest = run_pipeline(source, consumer, env, out, max_bytes=args.max_bytes - total)
                out.flush()
                os.fsync(out.fileno())
            entries[name] = {"size_bytes": size, "sha256": digest}
            total += size
        manifest = {"format": FORMAT, "created_utc": created, "databases": entries}
        with (stage / "manifest.json").open("x", encoding="utf-8") as out:
            os.fchmod(out.fileno(), 0o600)
            json.dump(manifest, out, sort_keys=True)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        sync_directory(stage)
        # Publish only a complete set. Randomized directory name prevents overwriting prior copies.
        if final.exists():
            raise ValueError("Unexpected backup-name collision")
        os.rename(stage, final)
        sync_directory(destination)
        return final.name
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate backup manifest key")
        result[key] = value
    return result


def read_manifest(backup_directory):
    path = protected_path(backup_directory / "manifest.json")
    if path.stat().st_size > MAX_MANIFEST_BYTES:
        raise ValueError("Oversized backup manifest")
    entry = json.loads(path.read_text(), object_pairs_hook=unique_pairs)
    if (
        not isinstance(entry, dict)
        or set(entry) != {"format", "created_utc", "databases"}
        or type(entry["format"]) is not int
        or entry["format"] != FORMAT
        or not isinstance(entry["created_utc"], str)
        or not re.fullmatch(r"\d{8}T\d{6}Z", entry["created_utc"])
        or not isinstance(entry["databases"], dict)
        or set(entry["databases"]) not in ({"argus"}, {"argus", "keycloak"})
    ):
        raise ValueError("Unexpected backup manifest format")
    return entry["databases"]


def verify(args):
    backup_directory = protected_path(args.backup_directory, directory=True)
    identity = protected_path(args.identity)
    entries = read_manifest(backup_directory)
    expected_databases = {"argus", "keycloak"} if args.expect_local_oidc else {"argus"}
    if set(entries) != expected_databases:
        raise ValueError("Backup lacks an independently expected database")
    expected_files = {"manifest.json"} | {f"{name}.dump.age" for name in entries}
    if {file.name for file in backup_directory.iterdir()} != expected_files:
        raise ValueError("Incomplete or unexpected backup contents")
    env = execution_environment()
    total = 0
    for name, metadata in entries.items():
        path = protected_path(backup_directory / f"{name}.dump.age")
        if (
            not isinstance(metadata, dict)
            or set(metadata) != {"size_bytes", "sha256"}
            or type(metadata["size_bytes"]) is not int
            or not 1 <= metadata["size_bytes"] <= MAX_BACKUP_BYTES
            or not isinstance(metadata["sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", metadata["sha256"])
        ):
            raise ValueError("Invalid backup manifest metadata")
        total += metadata["size_bytes"]
        if total > MAX_BACKUP_BYTES or path.stat().st_size != metadata["size_bytes"]:
            raise ValueError("Encrypted backup size mismatch")
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != metadata["sha256"]:
                raise ValueError("Encrypted backup checksum mismatch")
        # Unlike --list, decoding SQL to /dev/null reads the entire custom archive.
        # No database connection and no plaintext dump file is created.
        run_pipeline(
            ["age", "--decrypt", "--identity", str(identity), str(path)],
            ["pg_restore", "--file=/dev/null", "--exit-on-error"],
            env,
        )
    return len(entries)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    create = sub.add_parser("create")
    create.add_argument("--env-file", type=Path, required=True)
    create.add_argument("--destination", type=Path, required=True)
    create.add_argument("--recipient", required=True)
    create.add_argument("--docker-context", required=True)
    create.add_argument("--local-oidc", action="store_true")
    create.add_argument("--local-model", action="store_true")
    create.add_argument("--restricted-metrics", action="store_true")
    create.add_argument("--max-bytes", type=int, default=MAX_BACKUP_BYTES)
    check = sub.add_parser("verify")
    check.add_argument("--backup-directory", type=Path, required=True)
    check.add_argument("--identity", type=Path, required=True)
    check.add_argument("--expect-local-oidc", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.action == "create":
            name = backup(args)
            print(f"Encrypted backup completed: {name}; independent restore still required.")
        else:
            count = verify(args)
            print(f"Encrypted archive integrity and decode verified: {count} database(s); restore still required.")
    except (OSError, ValueError, subprocess.SubprocessError, UnicodeError):
        # Never print command argv, provider output, database details, secrets or filenames.
        parser.exit(1, "Private backup operation failed; inspect locally without exporting logs.\n")


if __name__ == "__main__":
    main()
