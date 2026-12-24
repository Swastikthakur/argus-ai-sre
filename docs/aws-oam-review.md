# Cross-account CloudWatch metric handoff (offline only)

This release adds an offline plan and policy validator, not a live collector.
It creates no AWS clients or resources. Both `--live` and `--watch` are
intentionally unsupported; do not route OAM inputs through the existing
direct CloudWatch polling CLI.

Privately verify the decrypted local file's SHA-256 independently with its
sender. An operator must review the exact account IDs, resource identities,
scope and costs and independently prepare an owner-only approval manifest:
`config_file_sha256` (decrypted bytes), `config_canonical_sha256` (the
`canonical_digest(OAMConfig.model_validate(...))` helper includes exact
validated dimensions and accounts), `region`, `resource_counts` (positive
counts by supported resource kind), `namespaces` (exact matching AWS
namespaces), `poll_interval_seconds`, `metric_queries_per_poll`,
`max_metric_queries_31_days`, and `source_alarms: false`. Independently
confirm the approval manifest's own SHA-256 out of band. A customer config
cannot choose its own approved scope or expand an existing scope. Do not
accept an approval file or its digest from an untrusted bundle alone.

```sh
python -m connectors.aws_oam --config /private/oam.json \
  --approval /private/approved-scope.json \
  --approval-sha256 <independently-confirmed-manifest-sha256> \
  --sink-policy /private/sink-policy.json
```

The policy file is optional for config-only validation. The command prints
only aggregate counts, not customer identifiers or policy content. A passing
check does not attest that a sink exists, that the sender is authentic, that
AWS accepted the policy, or that any deployment/credentials are ready. The
config wraps the existing numeric schema as `metrics`, with distinct
`source_account_id` and `monitoring_account_id`, and
`poll_interval_seconds`. It must use `get_metric_data`, anonymous aliases
and no alarms. The approved region, cadence, exact resource identities and
counts are tenant-specific data, not application constants. The offline
plan constructs one GetMetricData batch with explicit source AccountId
per metric and 360 datapoints per query at most. The calculated maximum
number of attempts fits the operator-approved cap, assuming one process,
the approved interval, no retries, no pagination. This is an attempt bound,
**not** a dollar limit or a persistent accounting mechanism.

The exact sink policy template restricts the source account principal and
permits CreateLink/UpdateLink only for a non-null resource-type set containing
metrics only (no logs or traces). It must be attached to the specific sink,
not implemented as an unrestricted IAM identity policy. Its template
comparison intentionally rejects even equivalent alternate policies so that
authorization must be explicit. The source owner must separately configure
the approved metric namespaces; sink policy alone cannot enforce
per-resource selection. The query plan uses only the approved private
allowlist; no metric discovery/search, source role assumption, alarm
retrieval or inference, SDK retries, or pagination exists. Tests validate
SDK request shape with local Stubber and synthetic placeholders only.

## Blocking activation prerequisites

- Approved private host in the authorized jurisdiction, verified full-disk encryption, private HTTPS,
  authenticated OIDC/MFA, no cloud LLM access to data; retention and
  deletion on disconnect.
- Independently billed monitoring-account activation verified; exact
  monitoring identity, temporary role credentials, expected account/region;
  no long-lived key or source-account fallback.
- Owner-approved link scoped to the exact source and approved metric
  namespaces; verified sink policy and owner-confirmed encrypted config
  transfer/checksum. No private identifiers in source or Git.
- Written owner confirmation of approved scope and incremental cost risk;
  full billing-awareness and source monitoring confirmed by owner. No
  guarantee of zero audit storage/delivery charges is made.
- A separately reviewed live runner with a persistent, fail-closed attempt
  budget and single-instance lock before any AWS request, bounded
  owner/user-approved one-time poll, strict response filtering, no retry or
  pagination, and review before any watch activation. Independently
  authorized monitoring-account cost ceiling.
- A persistent fail-closed stop switch checked ahead of every request,
  immediate local stop after any reported actual incremental source charge,
  and notification to the source owner asking them to remove their link.
  ARGUS never deletes customer infrastructure or alters security logging.
  Source billing is delayed and cost attribution may not be immediate: a
  stop switch cannot guarantee no initial charge. Until an operational
  owner-monitoring/stop protocol is verified, do not enable polling.

Sources: [AWS OAM](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-Unified-Cross-Account.html),
[MetricDataQuery](https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_MetricDataQuery.html),
[OAM filter scope](https://docs.aws.amazon.com/OAM/latest/APIReference/API_MetricConfiguration.html),
[CloudTrail caveat](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/logging_cw_api_calls.html),
[AWS pricing](https://aws.amazon.com/cloudwatch/pricing/).
