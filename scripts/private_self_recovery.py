"""Owner-side ARGUS self-recovery, never a customer remediation or cloud control API."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time

try:
    from scripts import private_compose as private
except ModuleNotFoundError:  # Direct script entry point.
    import private_compose as private


ROOT = Path(__file__).resolve().parents[1]
TARGETS = ("api", "worker", "dashboard")
BASE_SERVICES = {"postgres", "redis", "migrate", *TARGETS}
LOCAL_SERVICES = {"oidc-db", "keycloak", "local-tls"}
HEALTHY = ("running", "healthy")
MIN_SPACING = 30
OBSERVATION_RESET = 120
FAILURES_REQUIRED = 3
COOLDOWN = 300
WINDOW = 86400
GLOBAL_BUDGET = 3
SERVICE_BUDGET = 2
STATE_MAX = 65536
WATCH_INTERVAL = 45
ID_RE = re.compile(r"^[a-f0-9]{64}$")
CONTEXT_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
LABEL = "com.docker.compose."


class RecoveryError(Exception):
    """Sanitized message: callers must not disclose Docker/config output."""


@dataclass(frozen=True)
class Container:
    id: str
    name: str
    state: str
    health: str
    exit_code: int


@dataclass(frozen=True)
class Scope:
    project: str
    root: str
    context: str
    files: tuple[str, ...]
    local_oidc: bool

    def state_key(self):
        return {"project": self.project, "root": self.root, "context": self.context, "files": list(self.files)}


def make_scope(context: str, *, local_oidc=False, local_model=False) -> Scope:
    if not CONTEXT_RE.fullmatch(context) or (local_model and not local_oidc):
        raise RecoveryError("Invalid explicit local Docker context or profile")
    files = [str(ROOT / "compose.private.yaml")]
    if local_oidc:
        files += [str(ROOT / "compose.local-oidc.yaml")]
    if local_model:
        files += [str(ROOT / "compose.local-model.yaml")]
    # Deliberately NO restricted metrics project or arbitrary project name.
    return Scope("argus-private-local" if local_oidc else "argus-private", str(ROOT), context, tuple(files), local_oidc)


def _assert_scope(scope: Scope):
    expected = make_scope(
        scope.context,
        local_oidc=scope.local_oidc,
        local_model=str(ROOT / "compose.local-model.yaml") in scope.files,
    )
    if scope != expected:
        raise RecoveryError("Only the exact owner ARGUS project and profile are permitted")


def _pairs(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("duplicate field")
        result[k] = v
    return result


def _bad_constant(_):
    raise ValueError("invalid JSON constant")


def _json(raw):
    return json.loads(raw, object_pairs_hook=_pairs, parse_constant=_bad_constant)


def _integer(value):
    return type(value) is int and 0 <= value <= 2**53


def new_state(scope: Scope):
    return {
        "version": 1,
        "scope": scope.state_key(),
        "last_tick": 0,
        "observed": {},
        "attempts": [],
        "last_recovered": {},
    }


def validate_state(state, scope: Scope):
    try:
        if set(state) != {"version", "scope", "last_tick", "observed", "attempts", "last_recovered"}:
            raise ValueError
        if (
            type(state["version"]) is not int
            or state["version"] != 1
            or state["scope"] != scope.state_key()
            or not _integer(state["last_tick"])
        ):
            raise ValueError
        for service, row in state["observed"].items():
            if (
                service not in TARGETS
                or set(row) != {"id", "count", "when"}
                or not ID_RE.fullmatch(row["id"])
                or not _integer(row["count"])
                or not 1 <= row["count"] <= FAILURES_REQUIRED
                or not _integer(row["when"])
                or row["when"] > state["last_tick"]
            ):
                raise ValueError
        previous = -1
        if not isinstance(state["attempts"], list) or len(state["attempts"]) > GLOBAL_BUDGET:
            raise ValueError
        for row in state["attempts"]:
            if (
                set(row) != {"service", "id", "when"}
                or row["service"] not in TARGETS
                or not ID_RE.fullmatch(row["id"])
                or not _integer(row["when"])
                or not previous < row["when"] <= state["last_tick"]
            ):
                raise ValueError
            previous = row["when"]
        for service, when in state["last_recovered"].items():
            if service not in TARGETS or not _integer(when) or when > state["last_tick"]:
                raise ValueError
    except (TypeError, ValueError, KeyError, AttributeError):
        raise RecoveryError("Recovery state invalid; stop and inspect locally") from None


def _healthy(snap, name):
    row = snap.get(name)
    return row is not None and (row.state, row.health) == HEALTHY


def _eligible(snap, scope: Scope, service):
    row = snap.get(service)
    if row is None or (row.state, row.health) != ("running", "unhealthy"):
        return False
    migrate = snap.get("migrate")
    if not (migrate and migrate.state == "exited" and migrate.exit_code == 0):
        return False
    if not all(_healthy(snap, dependency) for dependency in ("postgres", "redis")):
        return False
    if scope.local_oidc:
        # No health check on the proxy; require running, not silently "healthy".
        proxy = snap.get("local-tls")
        if not (_healthy(snap, "oidc-db") and _healthy(snap, "keycloak") and proxy and proxy.state == "running"):
            return False
    return service != "dashboard" or _healthy(snap, "api")


def decide(state, snap, scope: Scope, now: int):
    """Record spaced observations, return at most one action; no effects."""
    _assert_scope(scope)
    validate_state(state, scope)
    if not _integer(now) or now < state["last_tick"]:
        raise RecoveryError("Clock reversed; suspend automatic recovery")
    if not all(isinstance(r, Container) for r in snap.values()):
        raise RecoveryError("Unrecognized container observations")
    state["last_tick"] = now
    state["attempts"] = [a for a in state["attempts"] if now - a["when"] < WINDOW]
    last_attempt = state["attempts"][-1] if state["attempts"] else None
    observations = state["observed"]
    status = {}
    candidates = []
    for service in TARGETS:
        row = snap.get(service)
        previous = observations.get(service)
        attempts = [a for a in state["attempts"] if a["service"] == service]
        if row is None:
            status[service] = "missing; operator attention"
        elif _healthy(snap, service):
            if attempts and attempts[-1]["id"] == row.id:
                recovered = state["last_recovered"].get(service, -1)
                if recovered <= attempts[-1]["when"] and now > attempts[-1]["when"]:
                    state["last_recovered"][service] = now
            status[service] = "healthy"
        elif row.state != "running" or row.health != "unhealthy":
            status[service] = "not ready; observe only"
        elif not _eligible(snap, scope, service):
            status[service] = "blocked by dependency; operator attention"
        else:
            if not previous or previous["id"] != row.id or now - previous["when"] > OBSERVATION_RESET:
                observations[service] = {"id": row.id, "count": 1, "when": now}
            elif now - previous["when"] >= MIN_SPACING:
                observations[service] = {
                    "id": row.id,
                    "count": min(FAILURES_REQUIRED, previous["count"] + 1),
                    "when": now,
                }
            if len(attempts) >= SERVICE_BUDGET or len(state["attempts"]) >= GLOBAL_BUDGET:
                status[service] = "restart budget exhausted; operator attention"
            elif last_attempt and now - last_attempt["when"] < COOLDOWN:
                status[service] = "restart cooldown; awaiting health"
            elif observations[service]["count"] < FAILURES_REQUIRED:
                status[service] = "unhealthy; collecting evidence"
            else:
                status[service] = "eligible for bounded restart"
                candidates.append(row)
            continue
        observations.pop(service, None)
    return (candidates[0] if candidates else None), status


class LocalDocker:
    """Only local Docker, exact project metadata, and restart of a full selected ID."""

    def __init__(self, scope: Scope, run=subprocess.run):
        _assert_scope(scope)
        self.scope = scope
        self.run = run
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("DOCKER_", "COMPOSE_", "ARGUS_"))}

    def _command(self, args, *, context=True, timeout=12):
        try:
            result = self.run(
                ["docker"] + (["--context", self.scope.context] if context else []) + args,
                env=self.env,
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
                timeout=timeout,
            )
            if len(result.stdout) > STATE_MAX:
                raise RecoveryError("Docker observation too large; stop")
            return result.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            raise RecoveryError("Docker unavailable or command failed; inspect locally") from None

    def assert_local(self):
        raw = self._command(
            ["context", "inspect", self.scope.context, "--format", "{{json .Endpoints.docker.Host}}"], context=False
        )
        try:
            address = _json(raw)
            if not isinstance(address, str) or not re.fullmatch(r"unix:///[^\r\n?#]+", address):
                raise ValueError
        except (ValueError, TypeError):
            raise RecoveryError("Only an explicit local Unix-socket Docker context is permitted") from None

    def snapshot(self):
        self.assert_local()
        ids = self._command(
            ["ps", "-a", "--no-trunc", "--filter", f"label={LABEL}project={self.scope.project}", "--format", "{{.ID}}"]
        ).splitlines()
        expected = BASE_SERVICES | (LOCAL_SERVICES if self.scope.local_oidc else set())
        if len(ids) > len(expected) or any(not ID_RE.fullmatch(i) for i in ids) or len(set(ids)) != len(ids):
            raise RecoveryError("Unexpected project containers; operator attention")
        if not ids:
            return {}
        fmt = "\t".join(
            [
                "{{json .Id}}",
                '{{json (index .Config.Labels "' + LABEL + 'project")}}',
                '{{json (index .Config.Labels "' + LABEL + 'service")}}',
                '{{json (index .Config.Labels "' + LABEL + 'project.working_dir")}}',
                '{{json (index .Config.Labels "' + LABEL + 'project.config_files")}}',
                "{{json .State.Status}}",
                '{{with index .State "Health"}}{{json .Status}}{{else}}""{{end}}',
                "{{json .State.ExitCode}}",
            ]
        )
        raw = self._command(["inspect", "--type", "container", "--format", fmt, *ids])
        snap = {}
        try:
            returned = set()
            for line in raw.splitlines():
                cid, project, service, workdir, files, state, health, exit_code = map(_json, line.split("\t"))
                if (
                    cid not in ids
                    or cid in returned
                    or project != self.scope.project
                    or service not in expected
                    or service in snap
                    or workdir != self.scope.root
                    or files.split(",") != list(self.scope.files)
                    or state not in {"created", "running", "paused", "restarting", "removing", "exited", "dead"}
                    or health not in {"", "starting", "healthy", "unhealthy"}
                    or not _integer(exit_code)
                ):
                    raise ValueError
                returned.add(cid)
                snap[service] = Container(cid, service, state, health, exit_code)
            if returned != set(ids):
                raise ValueError
        except (TypeError, ValueError, AttributeError):
            raise RecoveryError("Project identity, container metadata, or service count changed; no action") from None
        return snap

    def restart(self, candidate):
        if not isinstance(candidate, Container) or candidate.name not in TARGETS or not ID_RE.fullmatch(candidate.id):
            raise RecoveryError("Invalid restart identity")
        fresh = self.snapshot()
        if fresh.get(candidate.name) != candidate or not _eligible(fresh, self.scope, candidate.name):
            raise RecoveryError("Restart target is no longer an eligible ARGUS service")
        # The deprecated --time spelling can print a warning to stdout,
        # contaminating the otherwise exact full-ID success receipt.
        if self._command(["restart", "--timeout", "10", candidate.id], timeout=25) != candidate.id:
            raise RecoveryError("Restart receipt not verified; preserve cooldown and inspect locally")


def _secure_dir(path: Path):
    if path.is_symlink():
        raise RecoveryError("Recovery state directory may not be a symlink")
    path = path.resolve(strict=True)
    st = path.stat()
    if path.is_relative_to(ROOT) or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise RecoveryError("Recovery state requires an owner-only directory outside Git")
    return path


def _secure_open(path, flags):
    fd = os.open(path, flags | os.O_NOFOLLOW, 0o600)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077 or st.st_nlink != 1:
        os.close(fd)
        raise RecoveryError("Recovery ledger or lock is not owner-only regular data")
    return fd


def _atomic_write(path, state):
    fd, temp = tempfile.mkstemp(prefix=".recovery-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as dst:
            json.dump(state, dst, separators=(",", ":"), allow_nan=False)
            dst.flush()
            os.fsync(dst.fileno())
        os.replace(temp, path)
        dirfd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def _read_state(path, scope):
    fd = _secure_open(path, os.O_RDONLY)
    try:
        with os.fdopen(fd, "rb") as src:
            raw = src.read(STATE_MAX + 1)
        if len(raw) > STATE_MAX:
            raise ValueError
        result = _json(raw)
        validate_state(result, scope)
        return result
    except (ValueError, UnicodeError):
        raise RecoveryError("Recovery ledger corrupt; no restart") from None


def init_state(state_dir, scope):
    _assert_scope(scope)
    state_dir = _secure_dir(state_dir)
    # O_EXCL: cannot silently reset a previous budget.
    fd = _secure_open(state_dir / "state.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    with os.fdopen(fd, "w") as dst:
        json.dump(new_state(scope), dst)
        dst.flush()
        os.fsync(dst.fileno())
    dfd = os.open(state_dir, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def tick(docker, scope, state_dir, *, apply=False, now_fn=lambda: int(time.time())):
    """One durable tick; commands are limited to one pre-reserved restart."""
    _assert_scope(scope)
    path = _secure_dir(state_dir)
    fd = _secure_open(path / "lock", os.O_WRONLY | os.O_CREAT)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise RecoveryError("Recovery loop already running") from None
    try:
        state = _read_state(path / "state.json", scope)
        try:
            snapshot = docker.snapshot()
        except RecoveryError:
            # Observation gaps break the required streak. Preserve old budgets.
            state["observed"] = {}
            _atomic_write(path / "state.json", state)
            raise
        now = now_fn()
        candidate, status = decide(state, snapshot, scope, now)
        _atomic_write(path / "state.json", state)
        report = {
            "observed_at": now,
            "automatic_local_restart": apply,
            "services": status,
            "restart": "none",
            "dependencies": {
                service: {"state": row.state, "health": row.health, "exit_code": row.exit_code}
                for service, row in snapshot.items()
                if service in (BASE_SERVICES | LOCAL_SERVICES) - set(TARGETS)
            },
            "last_healthy_observation_after_attempt": state["last_recovered"],
        }
        if not apply or candidate is None:
            return report
        if os.path.lexists(path / "pause"):
            report["restart"] = "paused"
            return report
        try:
            fresh = docker.snapshot()
        except RecoveryError:
            state["observed"] = {}
            _atomic_write(path / "state.json", state)
            raise
        if (
            fresh.get(candidate.name) != candidate
            or not _eligible(fresh, scope, candidate.name)
            or os.path.lexists(path / "pause")
        ):
            state["observed"].pop(candidate.name, None)
            _atomic_write(path / "state.json", state)
            report["restart"] = "suppressed: state changed"
            return report
        # Charge the attempt before side effects, including command failure/timeout.
        state["attempts"].append({"service": candidate.name, "id": candidate.id, "when": now})
        state["observed"].pop(candidate.name, None)
        state["last_recovered"].pop(candidate.name, None)
        _atomic_write(path / "state.json", state)
        if os.path.lexists(path / "pause"):
            report["restart"] = "paused after reservation"
            return report
        try:
            docker.restart(candidate)
        except RecoveryError:
            report["restart"] = f"{candidate.name}: command outcome uncertain; cooldown enforced"
        else:
            report["restart"] = f"{candidate.name}: restart accepted; awaiting fresh health"
        return report
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", required=True, type=Path)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--docker-context", required=True)
    parser.add_argument("--local-oidc", action="store_true")
    parser.add_argument("--local-model", action="store_true")
    parser.add_argument("--apply", action="store_true", help="Explicitly authorize bounded local stateless restarts")
    parser.add_argument("action", choices=("init", "tick", "watch"))
    args = parser.parse_args()
    if args.action == "init" and args.apply:
        parser.error("--apply is only valid for tick/watch")
    try:
        cfg = private.read_config(args.env_file)
        private.validate(cfg, local_oidc=args.local_oidc, local_model=args.local_model)
        scope = make_scope(args.docker_context, local_oidc=args.local_oidc, local_model=args.local_model)
        if args.action == "init":
            init_state(args.state_dir, scope)
            print("Owner-only recovery state initialized; no Docker action")
            return
        docker = LocalDocker(scope)
        while True:
            try:
                print(json.dumps(tick(docker, scope, args.state_dir, apply=args.apply)), flush=True)
            except (OSError, RecoveryError):
                print('{"restart":"none","status":"monitor unavailable; inspect owner-only state"}', flush=True)
                if args.action == "tick":
                    return 1
            if args.action == "tick":
                return 0
            time.sleep(WATCH_INTERVAL)
    except (OSError, ValueError, RecoveryError):
        parser.exit(2, "Private self-recovery configuration or local state rejected; no restart\n")


if __name__ == "__main__":
    raise SystemExit(main())
