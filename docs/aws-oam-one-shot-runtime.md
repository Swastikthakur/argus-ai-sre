# OAM one-shot pilot runtime (review only; not activated)

The guarded runtime is a runnable composition of the existing approved OAM
planner, attempt ledger, read-only guard and restricted adapter. It is not a
24/7 service, a credentials issuer, or a source-charge guarantee. This PR
must not be interpreted as customer authorization. No IAM resource,
billing resource, OAM sink/link, real role credentials or customer metrics
were used to implement or test it.

## Before a bounded pilot

1. The monitoring account must be active and authorized for the exact region.
   Independently confirm the official regional price/currency/fees and
   conservative ceiling. Do not presume free-tier eligibility.
2. The source owner must explicitly confirm the exact approved source-only,
   metric-only OAM link and the monitoring owner must confirm its exact sink.
   Approval must bind the canonical config, namespace/resource allowlist,
   nonoverlapping source and monitoring account, and STS role ARN and immutable
   role ID. No customer alarms, logs, trace data, or cloud AI providers.
3. The source owner must independently attest no incremental source charges
   attributable to ARGUS, with a fresh cost check within the lease. The
   independent cost watch must be authorized and operational before issuing
   the activation. AWS metering may be delayed; attestation is not proof of
   zero cost. If any incremental source charge is reported, the owner must
   immediately stop ARGUS and coordinate link removal. ARGUS never disables
   CloudTrail or modifies source infrastructure.
4. Configure a dedicated private production restricted-metrics deployment
   with deterministic processing, active managed connector and workspace.
   The HTTPS server must listen on an approved loopback IP/port, with a
   certificate bearing that exact IP SAN and the reviewed private CA.
   Public/shared endpoints, hostname DNS paths, plain HTTP, redirects,
   proxies, and ambient CA overrides are unsupported. The current local
   deployment may require a compatible IP SAN before pilot activation.
5. The owner must provision a persistent, owner-only journal once and a
   private stop switch; never recreate, truncate, relocate or replace the
   ledger. The activation pins the exact canonical journal path, device and
   inode, and stop file path. Store all manifests and tokens outside source
   control, with mode 0600 in a 0700 local directory. Journal header must be
   exactly the constant in the guarded core. A stopped switch, absent file,
   malformed approval, invalid lease, or exhausted ledger fails closed.
6. Supply a previously acquired **temporary assumed-role** session from an
   independently reviewed owner-controlled broker. This executable cannot
   acquire or refresh credentials, run a credential process, read an AWS
   profile or persistent key file, or invoke arbitrary provider code. The
   verified broker's direct launcher must pass the credential envelope in an
   anonymous inherited pipe with an EOF and never log or persist the
   triplet. Its JSON keys are AccessKeyId, SecretAccessKey, SessionToken and
   Expiration (timezone-aware ISO-8601). The triplet must be temporary and
   expire beyond the approved lease; actual account, role name and immutable
   role ID are checked by the guarded STS call before any metric retrieval.
   Broker deployment/provenance and OS-specific descriptor behavior require
   independent operator review. Linux anonymous pipe behavior was tested;
   macOS was not. Never fall back to an arbitrary credential_process or
   permanent access keys.

## Entry point

Run the module's `--help` for the required arguments. Both modes require paths
for config, approval, lease, runtime, price evidence, activation, stop,
canonical journal, private CA and managed connector token; approval, lease,
runtime, price and activation each require their independently communicated
SHA-256 digest. Config is pinned by its approval. CA and token are pinned by
activation. The `Activation` model is the source of truth for exact fields.
Do not produce an approval by simply hashing unreviewed local input.

`status` performs local file/schema/price/cost-attestation/lease/ledger/TLS
input checks only; it neither reads the credential pipe nor calls any network.
It reports `local_inputs_valid`, not "connected" or "source cost verified".

`once` additionally requires the inherited `--credentials-fd`. It does an
authenticated, read-only local control-plane readiness check before AWS
access, explicitly constructs regional TLS-verified STS and CloudWatch
clients with the same frozen credential triplet, and uses the existing
durable one-shot guard before each call. No discovery, pagination or retries;
one STS identity call and at most one GetMetricData call. The controller
checks the managed-token/workspace binding and private restricted profile
before collection and again before ingestion. It accepts only the approved
numeric batch, with unknown samples preserved as unknown. A bounded, strict
response acknowledgement must match the posted observation count. Console
output contains only aggregate status/counts, not SDK errors, tokens,
resource IDs or customer measurements. No heartbeat or automatic polling
is started. The operator can inspect accepted observations privately.

If collection or delivery fails, the lease remains consumed as soon as its
identity attempt was durably reserved. Do not reuse a failed lease or
manually reset the journal. Stop before any follow-up and review costs and
diagnostics privately; a new approved lease is required to make another
attempt. A stop received during an AWS request discards its response after
the request returns; an in-flight request cannot be unsent. TLS/read
timeouts are phase timeouts, not a guaranteed overall wall deadline. Local
response bytes are capped; botocore's AWS wire parser itself does not enforce
a streaming response-size ceiling, and the SDK/package and local machine
must remain trusted.

## Review blockers

Independently verify the already-acquired credential broker, owner cost
watch, source approval/link, exact cost and billing account, deployed
restricted control profile, private CA/IP SAN and local filesystem state.
The CLI supports only one manually approved lease, never an automatic watch
or a cloud fallback. A real pilot, independent billing reconciliation
(including metering delay), and explicit authorization are mandatory before
any recurring operation. Synthetic test results do not prove live AWS,
macOS credentials transport, source cost, customer connection, or delivery.
