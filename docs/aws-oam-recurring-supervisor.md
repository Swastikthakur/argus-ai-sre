# Recurring metrics supervisor: review-only, disabled

This change provides a single lightweight, externally launched tick atop
the existing bounded OAM reader. It **does not** install launchd, schedule
polling, renew approval, obtain credentials, generate owner signatures or
start AWS collection. An approval for the first bounded pilot is not ongoing
authority. If there is no independently authorized cost-watch feed and
per-poll approval issuer, recurring collection must remain stopped.

## Independent ongoing authority

Before operation, the source owner and monitoring owner separately approve
the exact recurring metric scope and cadence, stable approval digest, valid
time window and independent cost-watch protocol. They review prior pilot
results and delayed billing reconciliation; never infer zero source cost just
from a successful poll or the current monitoring account's balance.

The owner provisions one private stable canonical supervisor ledger
(initial contents exactly `ARGUS-OAM-SUPERVISOR-v1\n`) and preserves the existing
attempt ledger and stop-switch file. Use dedicated owner-only directory
0700 and files 0600 outside the checkout. No ledger creation, truncation,
replacement, automatic rotation or history reset is provided by the runtime.
Their paths/device/inode, exact approval SHA-256 and cadence all belong in
the independently approved enrollment. A path change, missing/corrupt/
full ledger, or changed inode must stop collection.

The protocol models in `connectors.aws_oam_supervisor` define exact types:

- `Enrollment` pins the recurring approval digest, approved cadence and
  start/expiry, exact durable ledger identities and stop path, explicit
  source/monitoring ongoing approval and independent cost-watch authority,
  and **three distinct Ed25519 public keys** (source owner, monitoring
  owner/lease issuer, and independent cost watcher). The source owner and
  monitoring owner independently sign the same payload. The signed
  envelope is `SignedEnrollment`. The owner must verify all three actual
  public-key identities and confirm the exact signed enrollment file digest
  out of band; do not elect local/self-generated keys or simply hash
  unreviewed input. No signing capability or private-key storage is shipped.
- `SignedTicket` is issued independently by the monitoring owner per due
  tick. Its signed `PollTicket` pins the enrollment digest, independently
  approved approval/lease/runtime/price/activation/source-link receipt
  digests, exact cost-watch receipt digest, and exact one-shot lease validity.
  It never extends the ongoing enrollment or other one-shot approval.
- `SignedCostWatch` is issued by the independently authorized cost watcher
  only after a fresh cost check. Its signed `CostWatch` pins the enrollment,
  exact approval and exact one-shot lease digests, check and expiration
  times, source incremental cost minor units (must equal zero), explicit
  zero incremental source-charge attestation and operational status.
  The receipt's timestamp must equal the activation's existing
  `source_cost_checked_at`; its validity must cover the whole short poll
  lease. No fake zero, expired receipt or presumed free tier.

All signatures are Ed25519 on the bytes defined by the public
`signing_bytes(domain, model)` protocol: domain-separated, canonical JSON
over the strict payload. Independent authorities use their own separately
reviewed signing tools and key custody. Signature authenticity confirms
the holder's attestation, not the correctness of its billing measurement.
The source cost-watch must immediately set the approved immutable-path
stop control to `{"state":"stop"}` and withdraw pending receipts for any
incremental source charge, watch loss, revocation, or unclear status.
AWS metering may lag; owner must reconcile costs independently, and
collection cannot guarantee zero source charges from observations alone.

## Operation and sleep/restart semantics

The executable is `python -m connectors.aws_oam_supervisor --help`. It takes
the same owner-only one-shot manifest paths/digests, exact private endpoint,
and inherited temporary credential pipe requirements as the approved
one-shot module. Additional required arguments are enrollment, ticket,
cost-watch, their independently confirmed SHA-256 digests, and the
canonical supervisor state file. There is no command to manufacture their
contents or bypass signature validation. The existing one-shot guard remains
the only runtime identity verification, cost-budget and metrics/ingestion
path; no separate AWS access exists in the supervisor.

A future independently reviewed owner-controlled launcher may invoke
exactly one tick at an approved cadence after wake/restart, using fresh
externally issued artifacts and a previously acquired temporary role
credential pipe (never saved to disk or environment). Do not install that
launcher until separate authorization. The launcher should never run
missed historical ticks, queue multiple leases or refresh signatures and
credentials itself. The supervisor enforces the cadence from the approved
manifest, rather than assuming a fixed interval (e.g. 660 seconds when that
is the approved configuration). No timers run inside this small executable.

The supervisor obtains an exclusive nonblocking lock on its owner-only
ledger, verifies the pinned inode and approval, checks stop and the
canonical attempt ledger, then reads its last durable attempt. An early
wake returns `waiting` without credential access or network; revocation
via the stop switch is checked even on an early wake. A due wake with a
missing, invalid, expired or revoked lease/ticket/cost-watch fails closed
and latches the supervisor paused. It validates all signed inputs again
immediately before the durable append+fsync reservation, then invokes
the same one-shot guard. Revalidation is wired into the guard's clock
boundaries before/after AWS calls and before restricted delivery, so cost
receipt withdrawal during the pilot blocks subsequent requests. An
in-flight request cannot be unsent. No retry is attempted automatically.

A successful one-shot (including degraded/unknown samples) records durable
completion. Normal sleep/restart after successful completion allows just
one new attempt with fresh signed artifacts when the cadence is due,
even if many intervals were missed. Failure, stale approval while active,
clock rollback, withdrawn cost watch or previous unresolved attempt latches
persistent pause, never automatic retry/resume. An invalid/untrusted
enrollment, unavailable lock, corrupted/missing ledger or failed write is
a hard stop; because trust or the lock may be absent, a pause record may
not be writable. Do not automatically recreate it. Recovery from a
latched/unresolved state requires a new independently reviewed recovery
protocol and preservation of both ledgers; this change deliberately
provides no reset or force-resume command. Successful completion does not
claim verified actual source billing. If billing changes later, the same
independent stop requirement applies.

## Current operational blockers

- No ongoing source-owner and monitoring-owner signed enrollment.
- No production independent cost-watch feed/issuer or verified key custody.
- No independently approved recurring credential/lease launcher and no
  approved Mac sleep/restart schedule installed.
- A bounded first-pilot approval cannot be used to fabricate recurring
  approvals or extend cost-watch receipts.

All tests use synthetic keys, signature receipts, timestamps, and mocked
AWS/control wire clients. No real account, source metrics, cost data,
credential, owner key, scheduler, or Mac production state was accessed.
