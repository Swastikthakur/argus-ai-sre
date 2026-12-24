from dataclasses import replace
import json
import os
import subprocess

import pytest

from scripts import private_self_recovery as sr


def container(service, index, state="running", health="healthy", exit_code=0):
    return sr.Container(f"{index:064x}", service, state, health, exit_code)


def snapshot():
    return {
        "postgres": container("postgres", 1),
        "redis": container("redis", 2),
        "migrate": container("migrate", 3, "exited", "", 0),
        "api": container("api", 4),
        "worker": container("worker", 5),
        "dashboard": container("dashboard", 6),
    }


def bad(snap, name="worker"):
    snap[name] = replace(snap[name], health="unhealthy")
    return snap


class Fake:
    def __init__(self, snap):
        self.snap = snap
        self.started = []
        self.calls = 0
        self.fail_snapshot_at = None
        self.replace_at = None
        self.fail_restart = False

    def snapshot(self):
        self.calls += 1
        if self.calls == self.fail_snapshot_at:
            raise sr.RecoveryError("offline")
        if self.calls == self.replace_at:
            self.snap["worker"] = container("worker", 90, health="unhealthy")
        return self.snap.copy()

    def restart(self, candidate):
        self.started.append(candidate.id)
        if self.fail_restart:
            raise sr.RecoveryError("uncertain")


@pytest.fixture
def setup(tmp_path):
    tmp_path.chmod(0o700)
    scope = sr.make_scope("default")
    sr.init_state(tmp_path, scope)
    fake = Fake(bad(snapshot()))
    return tmp_path, scope, fake


def tick(setup, when, apply=True):
    path, scope, fake = setup
    return sr.tick(fake, scope, path, apply=apply, now_fn=lambda: when)


def test_three_spaced_observations_then_one_restart_and_fresh_recovery(setup):
    _, _, fake = setup
    assert tick(setup, 100)["restart"] == "none"
    assert tick(setup, 101)["restart"] == "none"
    assert tick(setup, 130)["restart"] == "none"
    report = tick(setup, 160)
    assert report["restart"] == "worker: restart accepted; awaiting fresh health"
    assert report["last_healthy_observation_after_attempt"] == {}
    assert fake.started == [fake.snap["worker"].id]
    assert tick(setup, 200)["restart"] == "none"
    fake.snap["worker"] = replace(fake.snap["worker"], health="healthy")
    report = tick(setup, 205)
    assert report["services"]["worker"] == "healthy"
    assert report["last_healthy_observation_after_attempt"] == {"worker": 205}


def test_observe_only_does_not_restart(setup):
    _, _, fake = setup
    for now in [100, 130, 160]:
        tick(setup, now, apply=False)
    assert not fake.started


@pytest.mark.parametrize("dependency", ["postgres", "redis", "migrate"])
def test_dependency_failures_never_restart(setup, dependency):
    _, _, fake = setup
    fake.snap[dependency] = replace(fake.snap[dependency], state="exited", exit_code=1)
    for now in [100, 130, 160, 190]:
        assert tick(setup, now)["restart"] == "none"
    assert not fake.started


def test_manual_stop_or_pause_never_restarts(setup):
    _, _, fake = setup
    for state in ["exited", "paused", "restarting", "created", "dead"]:
        fake.snap["worker"] = replace(fake.snap["worker"], state=state)
        for now in [100, 130, 160]:
            # Reset clock for each independently via pure policy.
            policy = sr.new_state(setup[1])
            action, _ = sr.decide(policy, fake.snap, setup[1], now)
            assert action is None
    assert not fake.started


def test_missing_service_is_not_created(setup):
    _, _, fake = setup
    del fake.snap["worker"]
    for now in [100, 130, 160]:
        result = tick(setup, now)
        assert result["services"]["worker"] == "missing; operator attention"
    assert not fake.started


def test_dashboard_only_restarts_when_api_healthy(setup):
    _, _, fake = setup
    fake.snap = bad(bad(snapshot(), "dashboard"), "api")
    for now in [100, 130, 160]:
        result = tick(setup, now)
    assert result["services"]["dashboard"] == "blocked by dependency; operator attention"
    assert fake.started == [fake.snap["api"].id]


def test_worker_restart_budget_and_cooldown_persist_across_new_driver(setup):
    path, scope, fake = setup
    for now in [100, 130, 160]:
        tick(setup, now)
    fake2 = Fake(fake.snap)
    setup2 = path, scope, fake2
    for now in [190, 220, 250, 280, 310, 340, 370, 400, 430]:
        assert tick(setup2, now)["restart"] == "none"
    assert tick(setup2, 460)["restart"].startswith("worker:")
    assert fake2.started == [fake.snap["worker"].id]
    for now in range(490, 900, 30):
        report = tick(setup2, now)
        assert report["restart"] == "none"
    assert report["services"]["worker"] == "restart budget exhausted; operator attention"
    # Attempt ledger has owner-only permissions and cannot be reinitialized.
    assert path.joinpath("state.json").stat().st_mode & 0o077 == 0
    with pytest.raises(FileExistsError):
        sr.init_state(path, scope)


def test_ambiguous_snapshot_resets_streak_and_no_action(setup):
    _, _, fake = setup
    tick(setup, 100)
    tick(setup, 130)
    fake.fail_snapshot_at = 3
    with pytest.raises(sr.RecoveryError):
        tick(setup, 160)
    tick(setup, 190)
    assert tick(setup, 220)["restart"] == "none"
    assert not fake.started


def test_new_container_before_action_suppresses_restart(setup):
    _, _, fake = setup
    tick(setup, 100)
    tick(setup, 130)
    fake.replace_at = 4
    assert tick(setup, 160)["restart"] == "suppressed: state changed"
    assert not fake.started


def test_pause_file_prevents_restart(setup):
    path, _, fake = setup
    tick(setup, 100)
    tick(setup, 130)
    (path / "pause").touch()
    assert tick(setup, 160)["restart"] == "paused"
    assert not fake.started


def test_failure_counts_reserved_before_effect(setup):
    path, _, fake = setup
    fake.fail_restart = True
    for now in [100, 130, 160]:
        report = tick(setup, now)
    assert "uncertain" in report["restart"]
    state = json.loads((path / "state.json").read_text())
    assert state["attempts"] == [{"service": "worker", "id": fake.snap["worker"].id, "when": 160}]
    assert tick(setup, 220)["restart"] == "none"
    assert len(fake.started) == 1


def test_host_sleep_does_not_turn_old_evidence_into_action(setup):
    tick(setup, 100)
    tick(setup, 130)
    assert tick(setup, 10000)["restart"] == "none"


def test_clock_reversal_and_corruption_fail_closed(setup):
    path, _, fake = setup
    tick(setup, 100)
    with pytest.raises(sr.RecoveryError, match="Clock"):
        tick(setup, 90)
    (path / "state.json").write_text('{"version":1,"version":1}')
    with pytest.raises(sr.RecoveryError):
        tick(setup, 160)
    assert not fake.started


def test_opening_owner_state_with_foreign_permissions_or_symlink_is_rejected(setup):
    path, _, fake = setup
    ledger = path / "state.json"
    ledger.chmod(0o644)
    with pytest.raises(sr.RecoveryError):
        tick(setup, 100)
    ledger.chmod(0o600)
    ledger.rename(path / "moved")
    ledger.symlink_to(path / "moved")
    with pytest.raises(OSError):
        tick(setup, 130)
    assert not fake.started


def test_local_identity_dependencies_are_required():
    scope = sr.make_scope("desktop-linux", local_oidc=True)
    snap = bad(snapshot())
    snap["oidc-db"] = container("oidc-db", 7)
    snap["keycloak"] = container("keycloak", 8, health="unhealthy")
    snap["local-tls"] = container("local-tls", 9, health="")
    state = sr.new_state(scope)
    for now in [100, 130, 160]:
        candidate, result = sr.decide(state, snap, scope, now)
        assert result["worker"] == "blocked by dependency; operator attention"
        assert candidate is None


@pytest.mark.parametrize("project", ["argus-private-metrics", "knowvo", "another-project", "argus-private-local"])
def test_restricted_and_unrelated_docker_projects_rejected(project):
    scope = replace(sr.make_scope("default"), project=project)
    with pytest.raises(sr.RecoveryError, match="exact owner"):
        sr.LocalDocker(scope, run=lambda *args, **kwargs: pytest.fail("external action"))


class Runner:
    def __init__(self, scope, *, endpoint="unix:///var/run/docker.sock", change=None):
        self.scope = scope
        self.endpoint = endpoint
        self.change = change
        self.commands = []
        self.snap = snapshot()

    def __call__(self, argv, **kwargs):
        self.commands.append((argv, kwargs))
        if "context" in argv:
            data = json.dumps(self.endpoint)
        elif "ps" in argv:
            data = "\n".join(row.id for row in self.snap.values())
        elif "inspect" in argv:
            # Docker's raw-inspect fallback enables missingkey=error. Migration
            # has no Health key; select that optional map entry via index.
            fmt = argv[argv.index("--format") + 1]
            assert '{{with index .State "Health"}}{{json .Status}}{{else}}""{{end}}' in fmt
            data = []
            for row in self.snap.values():
                fields = [
                    row.id,
                    self.scope.project,
                    row.name,
                    self.scope.root,
                    ",".join(self.scope.files),
                    row.state,
                    row.health,
                    row.exit_code,
                ]
                if self.change and row.name == "worker":
                    idx, val = self.change
                    fields[idx] = val
                data.append("\t".join(json.dumps(field) for field in fields))
            data = "\n".join(data)
        elif "restart" in argv:
            data = argv[-1]
        else:
            pytest.fail("unknown Docker command")
        return subprocess.CompletedProcess(argv, 0, data + "\n", "")


def test_actual_docker_command_shape_scoped_to_local_allowlisted_project(monkeypatch):
    scope = sr.make_scope("desktop-linux")
    monkeypatch.setenv("DOCKER_HOST", "tcp://remote.invalid:2375")
    monkeypatch.setenv("COMPOSE_PROJECT_NAME", "knowvo")
    monkeypatch.setenv("ARGUS_PUBLIC_DEMO", "1")
    run = Runner(scope)
    run.snap = bad(run.snap)
    driver = sr.LocalDocker(scope, run=run)
    snap = driver.snapshot()
    assert set(snap) == sr.BASE_SERVICES
    driver.restart(snap["worker"])
    argv = [a for a, _ in run.commands]
    assert argv[1] == [
        "docker",
        "--context",
        scope.context,
        "ps",
        "-a",
        "--no-trunc",
        "--filter",
        "label=com.docker.compose.project=argus-private",
        "--format",
        "{{.ID}}",
    ]
    assert argv[-1] == ["docker", "--context", scope.context, "restart", "--timeout", "10", snap["worker"].id]
    for _, kwargs in run.commands:
        assert not {"DOCKER_HOST", "COMPOSE_PROJECT_NAME", "ARGUS_PUBLIC_DEMO"} & kwargs["env"].keys()


@pytest.mark.parametrize("address", ["tcp://remote:2375", "ssh://root@remote", "unix://not-absolute", "npipe://remote"])
def test_nonlocal_docker_context_never_queries_container(address):
    scope = sr.make_scope("default")
    run = Runner(scope, endpoint=address)
    driver = sr.LocalDocker(scope, run=run)
    with pytest.raises(sr.RecoveryError, match="local Unix"):
        driver.snapshot()
    assert len(run.commands) == 1


@pytest.mark.parametrize(
    "change",
    [
        (1, "argus-private-metrics"),
        (2, "external-workload"),
        (3, "/other/project"),
        (4, "/other/compose.yaml"),
        (4, "compose.restricted-metrics.yaml"),
        (0, "c" * 64),
        (5, "invented"),
        (6, "invented"),
        (7, -1),
    ],
)
def test_foreign_labels_or_malformed_container_inspection_prevent_action(change):
    scope = sr.make_scope("default")
    run = Runner(scope, change=change)
    driver = sr.LocalDocker(scope, run=run)
    with pytest.raises(sr.RecoveryError, match="metadata"):
        driver.snapshot()
    assert all("restart" not in cmd for cmd, _ in run.commands)


def test_unsafe_id_never_reaches_docker():
    scope = sr.make_scope("default")
    run = Runner(scope)
    driver = sr.LocalDocker(scope, run=run)
    with pytest.raises(sr.RecoveryError):
        driver.restart("--all")
    assert run.commands == []


def test_concurrent_lock_prevents_another_tick(setup):
    path, scope, fake = setup
    fd = os.open(path / "lock", os.O_CREAT | os.O_WRONLY, 0o600)
    try:
        sr.fcntl.flock(fd, sr.fcntl.LOCK_EX | sr.fcntl.LOCK_NB)
        with pytest.raises(sr.RecoveryError, match="already running"):
            sr.tick(fake, scope, path, apply=True)
    finally:
        os.close(fd)
    assert not fake.started


def test_restart_method_rechecks_allowlisted_target_and_health():
    scope = sr.make_scope("default")
    run = Runner(scope)
    driver = sr.LocalDocker(scope, run=run)
    with pytest.raises(sr.RecoveryError, match="identity"):
        driver.restart(run.snap["redis"])
    with pytest.raises(sr.RecoveryError, match="no longer"):
        driver.restart(run.snap["worker"])
    assert all("restart" not in cmd for cmd, _ in run.commands)


def test_restart_receipt_requires_exact_id_even_if_command_returns_success():
    scope = sr.make_scope("default")
    run = Runner(scope)
    run.snap = bad(run.snap)
    target = run.snap["worker"]

    def noisy_receipt(argv, **kwargs):
        result = run(argv, **kwargs)
        if "restart" in argv:
            # Docker deprecated --time output really does prepend text to stdout.
            return subprocess.CompletedProcess(argv, 0, "warning\n" + result.stdout, "")
        return result

    driver = sr.LocalDocker(scope, run=noisy_receipt)
    with pytest.raises(sr.RecoveryError, match="receipt"):
        driver.restart(target)
