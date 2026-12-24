# Offline OAM adapter and restricted ingestion contract

No live CLI, watch process, real AWS Session or ingestion HTTP transport
is provided. This patch extends the independently pinned dry planner
and guarded one-shot core with two callable contracts tested entirely using
synthetic injected factories, clients and sinks.

## Approved runtime and price

The adapter opens the same owner-only config, approval and execution lease
files as the guard, verifies their independent digests, exact monitoring
account scope, region, active short lease and local stop state **before**
calling an injected session factory. A separate independently confirmed
runtime manifest binds approval and lease SHA-256, non-default named
profile, credential method (SSO or assumed role), region, currency, positive
conservative unit prices and bounded price verification dates. It pins the
SHA-256 of an owner-only price-evidence record containing the exact
region/currency, prices, verification timestamp and reviewed HTTPS source
reference. Evidence is not downloaded and a digest is not proof of the
price's accuracy: an operator must verify the official regional pricing and
authorize the cost ceiling separately.

Unit prices are integer nano-minor currency units (one minor unit equals
1,000,000,000 nano-minor units); round the whole upper-bound estimate up
to a minor unit. It uses the approved rolling 31-day metric attempt cap
plus at most the corresponding identity-attempt cap, not free-tier credits
or successful results. Refuse when the estimate exceeds the lease's
monitoring-account ceiling or evidence is stale/mismatched. A verified
price must conservatively include applicable monitoring-account charges,
taxes and fees or the operator must reserve additional headroom. No billing
API is queried, and this estimate is **not** actual metering, pricing
guarantee, or source-account audit-cost control.

The injected session must match the approved profile/region and return
a supported temporary provider, a nonempty frozen credential triplet and
a verified expiration beyond the lease. Both client construction requests
use exactly the same frozen temporary triplet with official regional STS
and CloudWatch HTTPS endpoints, v4 signing, TLS verification, 3-second
connect/8-second read phase timeouts, no proxy, no configured endpoint
override and one total SDK attempt. Ambient credential, endpoint, proxy,
and custom CA overrides are refused. The guarded core independently checks
the actual STS identity and its durable reservation before its injected
calls.

## Restricted numeric output

Convert only the exact approved alias/metric pairs produced by the guarded
core into existing `Signal`/ `Batch` contracts and run the restricted
server-side validator locally. The guard's opt-in `result_envelope=True` returns the actual issued
query's EndTime, independently approved manifest and lease digests, and
serialized sanitized data bound together by an integrity checksum. Default
guard callers still receive the original list. Delivery accepts only that
trusted in-process envelope, never a separate caller-supplied timestamp.
The checksum detects accidental mutation; it is not authentication against
an adversarial code process or external API callers. The newest expected minute is used for inventory;
missing observations remain empty/missing (unknown), not zero/healthy.
ALB windows require every minute of both counters and validated totals;
no logs, alarms, identifiers, events or inferred metrics. Injected
ingestion refuses anything but private production restricted-metrics mode
with deterministic engine. It reloads independently digest-pinned config
and lease and checks the stop state and lease before sink profile access
and immediately before sink acceptance. It sends only the validated batch and reports
aggregate counts/status without SDK/local error body text. No real control
endpoint or credential is supplied.

## Remaining operational blockers

The real deployment still requires an independently verified, isolated
temporary-credential broker and private profile files with no unsafe
credential process, static keys or refresh fallback; do not pass an
arbitrary boto3 session factory in production. The test contract checks
metadata and requested SDK options but cannot attest arbitrary factory
behavior, host CA integrity, DNS, HTTP response size or overall SDK
deadline. Real preparation must use already-acquired credentials (credential
retrieval itself can otherwise make unbudgeted identity calls), verify
actual client configuration, and prevent all bypass paths. Preserve the trusted bound envelope across the local in-process result
handoff and use an authenticated, pinned, private local sink transport with managed connector authorization. Preserve
the same canonical durable ledger and fail-closed stop state from the
guard; no automatic polling or fallback.

Before any live request: verify account activation, approved sink and
namespace link, exact config transfer, owner-monitoring protocol and
independently authorized conservative cost allowance; require separate
review/authorization for a one-shot poll. Actual source charges may appear
with delay. Immediately stop ARGUS on any reported incremental source
charge and ask the source owner to remove its link; never modify or delete
the source's infrastructure/audit logging.
