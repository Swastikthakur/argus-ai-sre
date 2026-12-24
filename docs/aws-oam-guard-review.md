# One-shot OAM safety core (offline review)

This is not a live collector. The existing OAM CLI remains dry-only.
`guarded_once` accepts injected STS/CloudWatch mock clients for offline
tests; it never constructs a real client, makes an SDK session, configures
credentials, activates a poll/watch, or submits data to ARGUS. No live entry
point is supplied.

The core requires the independently confirmed, owner-only approval manifest
and raw configuration of the dry planner, plus an independently confirmed
owner-only execution lease (SHA-256 pinned out of band). The lease binds the
approval digest, exact monitoring role ARN and immutable IAM role ID,
region, a fresh bounded UTC window (at most 15 minutes), explicit owner
confirmation of the bounded poll and source billing monitoring, and an
explicit positive authorized monitoring-account cost ceiling in currency
minor units. The ceiling is a prerequisite acknowledgement **not a pricing
calculator, charge guarantee or AWS billing monitor**. A real adapter must
enforce its independently approved cost controls before use.

A separate owner-only stop file must contain exactly `{"state":"run"}`;
absent, corrupt or stopped files fail closed, as does lease expiry. The
same private, durable ledger must be provisioned once by an operator, with
header `ARGUS-OAM-ATTEMPTS-v1\n`, mode 0600 in a mode-0700 directory.
Missing, corrupt, oversized, public, linked, or busy ledgers fail closed;
never silently recreate, truncate, rotate or restore an old ledger. Its
nonblocking exclusive lock spans both calls. Append-only, fsynced
reservations precede each attempted call; errors/interruptions do not
refund attempts. The identity attempt consumes the lease before STS;
persistent cadence and rolling 31-day counts are scoped by source account
across leases in the same ledger, not success counters. No pagination or
retry is initiated. Invalid identity, region, retry configuration, stop
switch, expiry or exceeded budget prevents the metric request. Clock
rollback relative to the ledger fails closed.

The response is filtered by the exact query mapping to anonymous aliases,
fixed metric names, bounded timestamped nonnegative finite numbers and
unknown for absent samples. Unknown/duplicate query IDs, excessive
datapoints, invalid timestamps/values, partial results, errors or pagination
cause total rejection. Labels, AWS metadata, resource identifiers, exception
text and tokens are never emitted. Stop/expiry after the request discards
the result. No sample is manufactured.

## Required before any separately reviewed live adapter

- Operator and customer verify independent billing ownership, exact sink and
  link scopes, identity and private host approvals, AWS cost model and
  ongoing owner-operated source charge monitoring. Any actual incremental
  source charge must trigger immediate local reader stop and request the
  source owner remove their link; ARGUS must never change their AWS
  resources or audit logging. Billing visibility may be delayed, so this
  cannot guarantee absence of a first charge.
- A trusted adapter pins AWS service endpoints and verified TLS, uses one
  shared temporary credential session for both clients, checks session
  expiry, disables retry including SDK defaults, sets finite network
  deadlines and verifies caller identity. The core checks injected client
  region/retry metadata and STS identity, but **cannot prove** that arbitrary
  injected objects actually use that credential or never retry internally.
- Provision one canonical private ledger per installation, with secure
  ownership, durable storage, owner-controlled access, backup/recovery and
  no rollback. The ledger is not tamper-proof against the host owner,
  filesystem rollback, alternate ledger paths or multiple machines.
  Corruption causes refusal; do not restore a stale copy and continue.
  A real deployment must enforce these operational requirements.
- The stop condition is checked immediately before each request and after
  the metric response, not an atomic remote kill switch. An in-flight
  request cannot be recalled. Owner billing confirmation needs an explicit
  communication path and ongoing operational responsibility.
- Real accounting must reserve against a validated monetary ceiling as
  well as the attempt limits; it must distinguish monitoring account costs
  from source audit-storage/delivery costs. No new AWS resources are
  created by this core.
- Review a bounded first poll with owner authorization and no continuous
  mode. No automatic watch/daemon activation, publication, or production
  ingestion is provided by this patch.
