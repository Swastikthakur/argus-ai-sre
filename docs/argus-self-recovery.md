# ARGUS monitors itself

ARGUS's own control plane can be the first Autopilot target. A customer
monitoring integration remains read-only, with no customer execution
credentials, no customer control plane mutation, and no customer data going
to cloud LLMs. The independent public availability monitor is separate from a
private single-host supervisor.

## Local self-recovery (opt-in)

Run the supervisor on the owner-approved host, outside the containers, with
the same repository checkout and validated private environment as the existing
private stack. It never mounts a Docker socket into an API, exposes a remediation
endpoint, accepts arbitrary commands or lets an LLM authorize runbooks.
A local Unix-socket Docker context is required; TCP/SSH and different projects,
foreign service labels, duplicate services and unexpected Compose file sets
are refused. The separate `argus-private-metrics` customer project is excluded:
there is deliberately no restricted-metrics or arbitrary project switch.

Create an owner-only recovery directory outside the repository. The following
uses the local identity profile as an example; omit `--local-oidc` for the
standard private stack; use `--local-model` only if that exact optional overlay
is actually in the running private project. Choose the approved context from
`docker context ls`, for example `desktop-linux` on Docker Desktop or `default`
for a standard local Unix socket. Do not copy the sample values blindly.

```sh
mkdir -m 700 "$HOME/.argus-self-recovery"
python scripts/private_self_recovery.py --env-file /path/outside/git/private.env \
  --state-dir "$HOME/.argus-self-recovery" --docker-context desktop-linux --local-oidc init
python scripts/private_self_recovery.py --env-file /path/outside/git/private.env \
  --state-dir "$HOME/.argus-self-recovery" --docker-context desktop-linux --local-oidc watch
```

The initial state is created once, never overwritten by `init`. The default
is observe-only, with one check every 45 seconds. After reviewing healthy and
unhealthy observations, proving recovery on a disposable installation and
authorizing the owner scope, stop the observe-only process and explicitly add
`--apply` before `watch`. Use an owner-controlled local process supervisor for
persistent start-on-login, a single process, log rotation and outage alerts.
This script does not install a startup agent or change the Mac's sleep settings.

Only already-running `api`, `worker` and `dashboard` containers in the exact
owner project are eligible for the sole permitted action: restart that exact
full container ID. All applicable dependencies must be healthy (the local TLS
proxy must be running; it has no health check), migrations must have completed
successfully, and the dashboard requires a healthy API. Keycloak, the identity
DB, the application DB, Redis, the proxy, migration jobs and any telemetry
collector are not automatic targets. Missing, stopped and paused containers
stay untouched; Docker's existing restart policy handles service process exits,
while intentional operator stops are not reversed.

An unhealthy candidate requires three spaced observations, with at least 30
seconds between counts. Long gaps and failed Docker observations reset the
streak. A fresh metadata and health snapshot must still identify the same
candidate before the attempt; its identity is rechecked again at execution.
Only one service can restart per tick. The owner-only ledger is atomically
updated and flushed before any side effect, under a nonblocking exclusive lock.
Every attempt, including an uncertain command result, consumes the budget:
at most two per service and three globally per rolling 24 hours, with five
minutes between all restarts. A changed/replaced container, dependencies down,
or exhausted budget means operator attention, not more aggressive recovery.

The report separates health, dependency states, restart acceptance, and a
subsequent fresh healthy observation. A successful command does not prove a
service recovered; even a healthy observation after an attempt doesn't prove
the attempt caused recovery. An uncertain command result remains subject to
cooldown. Reports contain no credentials, logs, labels, incident payloads or
customer data. Monitor failure itself produces an unavailable status rather than
inventing a healthy service.

Before maintenance, create the `pause` file inside the private recovery state
directory and stop the supervisor process. This suppresses automatic attempts;
no host-side process can safely guarantee a concurrent in-flight command never
races maintenance, so wait for that process to terminate before changes.
To resume, verify the stack, restart the approved supervisor, and remove the
pause file. Do not delete the recovery ledger or reset its budget as a routine
response to failures. Corrupt, foreign or insecure state fails closed.

## Public service, process bursts and code-fix fallback

Probe the public website and API health/config from an independent monitor.
A public Vercel deployment is not a private Docker container; the local
supervisor cannot restart it. If the public API readiness or frontend fails,
check provider/deployment status and fresh endpoint results. Retain the
last-known-good commit/deployment and test rollback against a synthetic
environment. If a rollback or redeploy is needed, stage the exact change and
use the owner-approved deployment or rollback mechanism. No automatic Git push,
merge or Vercel/AWS mutation is performed by this supervisor.

Known bounded application protections (request buffering limits, existing
authentication/rate controls and durable leased queues) remain active. A burst,
rate-limit response, unhealthy dependency, full disk, sustained saturation,
unknown bug or network outage is not evidence for changing customer systems or
indefinite restarting. Bound request/queue work, investigate the actual
bottleneck, then apply a tested service-specific remedy or reviewed capacity
change. Never bypass limits or disable security as a "recovery".

For a code defect, use a sanitized self-owned reproduction, deterministic
checks, and the best permitted local or synthetic-only model to propose a patch.
Run lint, unit/integration tests, a fault-injection rehearsal and a review
against the precise commit. The owner decides whether to merge/deploy or roll
back. Verify exact post-deployment health independently and keep the previous
known-good release. Model suggestions are not commands; fallback to deterministic
reasoning/manual escalation if model providers are unavailable or out of quota.
Real customer telemetry remains outside cloud providers.

## Verification and availability boundary

Offline policy tests cover restart threshold, spacing, dependency checks,
local context, exact project identity, restricted and foreign projects, pause,
replacement races, locks, state integrity and durable budget across process
restarts. A separate CI job on a fresh disposable GitHub-hosted Docker runner
injects a synthetic unhealthy worker and checks that only that exact container
restarts, while other services retain their startup timestamps. The policy
clock is accelerated in the CI fixture; production thresholds remain unchanged.
This does not certify production deployment, HA, actual uptime, the owner's
Mac running unattended or the state of any real customer integration. True
host failover requires a separate approved always-on host and independently
tested backups, restoration, failover and paging.
