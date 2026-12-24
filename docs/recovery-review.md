# Evidence-gated recovery review (private synthetic lab)

This is a small first step toward earned autonomy, not autonomous production
remediation. It records the first verification outcome of each separately
manually approved, single-fault synthetic restore. It never executes commands,
deploys code, calls an LLM, connects to AWS, or receives a simulator report from
a client. Failed samples cannot be overwritten by retries.

Enable only in a disposable, private synthetic API instance with
`ARGUS_RECOVERY_EVIDENCE=1` and `ARGUS_RECOVERY_RELEASE` set to the actual
40-character lowercase source commit SHA of that running build. A missing
release, public demo, production, restricted metrics or organization workspace
disables the feature. Do not enable it for Knowvo or any customer.

The captured scope is tenant, service, fault class and intensity, fixed restore
operation, verified runbook identity/content digest, operator-provided immutable
release identifier and current deployment version. Only persisted, fresh
same-tenant origin and clean probe spans can count toward a passing sample.
Candidate-version rollback is recorded conservatively as insufficient rather
than assuming equivalence across an intentional deployment change.

Use the normal synthetic lifecycle, then use a separately provisioned
`approver` scoped credential for POST `/v1/recovery-review/policies`:

```json
{"service":"payments","fault_kind":"service_crash","intensity":1,"minimum_trials":3,"ttl_seconds":3600}
```

POST `/v1/recovery-review/evaluate` with the same service, fault and intensity
(as a workspace member) to see whether the recent evidence satisfies this
review policy. A policy expires no later than its approving credential; a
revoked credential or material scope drift invalidates eligibility. It checks
at most 20 latest matching trials from the last 24 hours using a composite
index. All required samples must pass. No statistical confidence or production
availability claim is made, and `execution_authorized` is always false.

The current release identifier is asserted by the operator, not signed release
attestation. Future real automation needs independently attested runtime
identity, replay and held-out test evidence, a separately authorized target and
executor, dry-run checks, action leases and rollback. This initial feature
does not promote or automatically execute a remediation.
