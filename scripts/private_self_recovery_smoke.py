"""Real Docker rehearsal, restricted to a fresh GitHub-hosted disposable CI job."""

import os
from pathlib import Path
import subprocess
import tempfile
import time

from private_self_recovery import LocalDocker, init_state, make_scope, tick
import private_self_recovery as recovery


FIXTURE = """
name: argus-private
x-service: &service
  image: alpine:3.21
  command: [sh, -ec, 'rm -f /tmp/unhealthy; while true; do sleep 1; done']
  healthcheck:
    test: [CMD-SHELL, 'test ! -e /tmp/unhealthy']
    interval: 1s
    timeout: 1s
    retries: 2
services:
  postgres: *service
  redis: *service
  migrate:
    image: alpine:3.21
    command: ["true"]
  api:
    <<: *service
    depends_on:
      migrate: {condition: service_completed_successfully}
  worker:
    <<: *service
    depends_on:
      migrate: {condition: service_completed_successfully}
  dashboard: *service
"""


def main():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise RuntimeError("Only run this failure injection in a disposable GitHub-hosted job")
    runner_temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("DOCKER_", "COMPOSE_", "ARGUS_"))}

    def run(args, *, cwd=None):
        return subprocess.run(
            ["docker", "--context", "default", *args],
            check=True,
            env=env,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=100,
        ).stdout.strip()

    # Never touch a populated local project, even in the CI runner.
    if run(["ps", "-a", "-q", "--filter", "label=com.docker.compose.project=argus-private"]):
        raise RuntimeError("Disposable CI project name is already occupied")
    with tempfile.TemporaryDirectory(dir=runner_temp) as temp:
        root = Path(temp).resolve()
        compose_file = root / "compose.private.yaml"
        compose_file.write_text(FIXTURE)
        state_dir = root.parent / (root.name + "-ledger")
        state_dir.mkdir(mode=0o700)
        recovery.ROOT = root
        scope = make_scope("default")
        docker = LocalDocker(scope)
        base = ["compose", "--project-name", scope.project, "--project-directory", str(root), "-f", str(compose_file)]
        started = False
        try:
            docker.assert_local()
            init_state(state_dir, scope)
            started = True
            run(base + ["up", "-d", "--wait", "--wait-timeout", "60"], cwd=root)
            before = docker.snapshot()
            assert set(before) == recovery.BASE_SERVICES
            assert all(before[s].health == "healthy" for s in recovery.TARGETS)

            # Record container identity and startup timestamp, not workload data.
            def start_stamps(snapshot):
                return {
                    name: run(["inspect", "--format", "{{.State.StartedAt}}", row.id]) for name, row in snapshot.items()
                }

            stamps = start_stamps(before)
            run(base + ["exec", "-T", "worker", "touch", "/tmp/unhealthy"], cwd=root)

            def wait_for_worker(health):
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    result = docker.snapshot()
                    if result["worker"].health == health:
                        return result
                    time.sleep(1)
                raise AssertionError("Fixture worker health did not reach " + health)

            wait_for_worker("unhealthy")
            # Simulate policy clock spacing; actual Docker restart and health observations remain real.
            assert tick(docker, scope, state_dir, apply=True, now_fn=lambda: 100)["restart"] == "none"
            assert tick(docker, scope, state_dir, apply=True, now_fn=lambda: 130)["restart"] == "none"
            report = tick(docker, scope, state_dir, apply=True, now_fn=lambda: 160)
            assert report["restart"] == "worker: restart accepted; awaiting fresh health", report
            assert report["last_healthy_observation_after_attempt"] == {}
            after = wait_for_worker("healthy")
            assert {name: row.id for name, row in after.items()} == {name: row.id for name, row in before.items()}
            after_stamps = start_stamps(after)
            assert after_stamps["worker"] != stamps["worker"]
            assert all(after_stamps[s] == stamps[s] for s in stamps if s != "worker")
            verified = tick(docker, scope, state_dir, apply=True, now_fn=lambda: 190)
            assert verified["last_healthy_observation_after_attempt"] == {"worker": 190}, verified
            assert verified["restart"] == "none"
            print("Disposable Docker rehearsal passed: exactly one worker restarted and fresh health recovered.")
        finally:
            if started:
                run(base + ["down"], cwd=root)


if __name__ == "__main__":
    main()
