# Private recurring host launcher (offline review only)

This is a single-wake launcher prototype stacked on the guarded recurring
supervisor. The CLI is deliberately **offline preflight only**. No launchd
plist, timer, daemon, service, automatic restart, external credential
provider, signature generator or AWS call is installed or enabled. The
only broker injection is a Python test seam exercised with synthetic
anonymous credential pipes and mocked clients. Do not use that seam to
plug in an unreviewed production provider.

## Owner enablement and prerequisites

The bounded first-pilot approval does not authorize this launcher, ongoing
polls, billing checks or credential issuing operations. Before any future
production integration, independently authenticated source and monitoring
owners must approve ongoing scope/cadence and sign the recurring enrollment;
establish a genuinely independent signed cost-watch feed and reviewed
temporary monitoring-role credential broker, with its own credential
issuance/STS costs accounted for. A successful pilot or delayed billing
dashboard is not proof of zero incremental source charges. The source
owner's watcher must immediately activate the already approved stop
switch and withdraw pending approval receipts if any source charge,
revocation, outage or uncertainty is detected. Never manufacture a zero
cost attestation.

The local host owner must separately review and digest-pin the exact
`Enable` manifest model in `connectors/aws_oam_launcher.py`, including
explicit `enabled: true`, expiry, independently confirmed enrollment and
approval digests, canonical absolute paths for enrollment, approval, metric
config, stop, canonical guard ledger, supervisor state, private CA/connector
token, inbox and diagnostic ledger, plus inbox and diagnostic device/inode.
The owner must provision the diagnostic ledger once (exact header
`ARGUS-OAM-LAUNCHER-v1\n`) and keep all artifacts outside source control,
directories mode 0700 and files mode 0600 belonging to the approved local
host account. The existing canonical guard and supervisor ledgers must be
preserved. Do not recreate/truncate or move any ledger, hardcode a customer
or place temporary credentials in the files.

## Independently authenticated inbox

An external, independently approved publisher provides one fresh signed
poll ticket and cost-watch receipt as defined by the recurring supervisor.
The launcher authenticates the monitoring-owner ticket's signature using
the independently verified public key in the signed enrollment. It also
validates the independently signed cost evidence, exact enrollment and
scope, signed digests and time validity via the existing supervisor.
A pointer is merely a reference, never authority.

Inside the pinned owner-only inbox directory, an external publisher builds
an owner-only private temporary directory containing exactly the required
fixed-name artifacts `ticket.json`, `lease.json`, `runtime.json`,
`price.json`, `activation.json`, `source-link-receipt.json`,
`cost-watch.json`. All are exact artifacts independently approved through
the existing protocols, not produced or signed by ARGUS. After review and
file synchronization, publish by atomically renaming the ready directory to
its identifier (the exact lowercase hex SHA-256 of the signed ticket file),
and then atomically replacing `current.json` with
`{"ticket_sha256":"<64 hex digest>"}`. Keep the bundle immutable while any
tick is active; do not replace its directory or pointer until the tick has
completed. Withdraw the pointer/cost evidence and activate the stop switch
immediately upon revocation or watch loss. Never place credentials or
arbitrary commands, paths, or owner private keys in this inbox.

The launcher chooses no arbitrary file path from the pointer except the
strict content-addressed basename. It rejects noncanonical/symlink
directories and pins the selected bundle's actual device/inode while in
use. The fixed file names must have the exact digests inside the
authenticated ticket; existing runtime verification independently checks
lease, approval, price, activation, source-link receipt, restricted local
control CA and managed credential. The launcher rechecks the enablement
digest, immutable inbox identity and unchanged pointer/bundle along the
existing guard boundaries; the recurring supervisor revalidates the
signatures, cost feed and stop status. A withdrawn or replaced bundle
blocks subsequent AWS requests or delivery, but an in-flight request
cannot be unsent.

## Offline entry point and safety behavior

Invoke `python -m connectors.aws_oam_launcher --help`. The only CLI takes the
owner-only enable file and its independently confirmed SHA-256 digest. It
does not run a real broker or poll; reports are aggregate status. An
authorized offline preflight first holds the pinned diagnostic ledger
exclusive lock, checks enablement, then runs the recurring supervisor
under its own exclusive lock. Early wake before the exact configured
cadence returns `waiting`, without consuming any inbox ticket, acquiring
credentials or making network requests. The prior bounded pilot already
in the canonical guard ledger also counts toward the cadence. A due
preflight checks the authenticated inbox and independently signed fresh
cost/lease, then invokes only the existing one-shot "status" path to verify
all local inputs without network. `preflight_ready` is not connected or
authorized production polling; it consumes no supervisor attempt.

In offline synthetic tests only, an injected broker callback is invoked
under the supervisor lock **after** the full due/stop/approval/lease/price/
receipt/CA preflight and durable supervisor attempt reservation. The callback
is handed only the verified monitoring-role ARN/immutable role ID, region,
lease expiry and live gate-checking clock function. It must return a fresh
owner-only anonymous read pipe descriptor; no external executable,
credential profile, provider chain, temporary credential file, or
persistent token is accepted through the inbox. The existing one-shot guard
performs actual identity verification and restricts AWS collection. Invalid
descriptor or pre-read failure closes any still-owned descriptor, without
retry. No broker acquisition is made by the real CLI.

The diagnostic ledger is append-only and fsynced: timestamp, aggregate
stage and result, no customer data or credential material. It persistently
latches pause on a rejected due ticket/failed gate/broker/runtime, unresolved
crash, or stop, and no new tick can automatically reset it. The recurring
supervisor and guard preserve their separate durable attempt histories.
Missing, invalid, locked or corrupt state also stops; the system cannot
always append diagnostics when the trusted state is unavailable. Recovery
requires independently reviewed repair preserving all ledgers, not
truncation or force restart. No auto-retry is provided.

## Future host integration (not shipped/enabled)

A separately reviewed launchd integration should run as the owner of the
private artifacts, not a different privileged account. It needs to invoke
one tick per approved interval and after eligible wake/restart only when a
fresh independent ticket/cost receipt exists. Do not install an unconditional
restart policy, accumulate queued tickets, catch up on missed intervals,
or issue credentials on early/failed gates. A Mac asleep cannot continuously
poll; normal sleep/restart after a successful completion coalesces to
one due fresh authorized tick. A process crash/unresolved attempt or an
expired approval stops instead of retrying. Verify macOS wake behavior and
real temporary credential descriptor transport under renewed explicit
authorization, separately from the synthetic tests. Until the genuine
independent receipt issuer, source-cost watcher and approved broker/scheduler
exist, the launcher is offline preflight only and recurrence stays stopped.

No production key, customer configuration, AWS data/calls, real credentials,
Mac state or scheduling was used to implement this prototype.
