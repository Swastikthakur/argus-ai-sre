# Offline incident rehearsal

Rehearse the current ARGUS incident-response implementation on synthetic data before granting any operational authority. The command exercises the actual FastAPI endpoints, embedded demo services, telemetry detection, approvals and persistence, not fabricated report rows. A separate control-plane case intentionally points the disposable SQLite connection at a directory so the API really hits a connection failure; it verifies that readiness fails while liveness remains healthy, then restores the original disposable database connection and verifies prior state.

Run from the installed repository:

```sh
python -m packages.evaluation.rehearsal packages/evaluation/rehearsal_examples.json > /tmp/argus-rehearsal.json
```

The example contains six synthetic scenarios, each repeated twice. A new operator-provided JSON spec can select a supported demo service, fault, intensity, sample counts and decision. `scope: "demo"` is the default. `scope: "control_plane"` currently permits exactly `service: "argus-api"`, `kind: "database_unavailable"`, and `decision: "restore_fixture"` with intensity 1. Fixture reset is **not** a production remediation. Unsupported scopes, duplicate JSON fields, unknown fields and invalid values fail before rehearsal actions. `intermittent_network` is excluded until the demo's randomized failure decision can be seeded safely. No URL, tenant, database path, shell command, credential or provider selection is accepted. The existing demo service/fault allowlist remains authoritative.

## Isolation and bounds

The CLI launches a fresh subprocess without inherited ARGUS credentials, DB connections, proxies, Redis or telemetry exporters. It uses the deterministic investigator and embedded ASGI transport exclusively. Each attempt has its own temporary SQLite database and fresh workspaces; the parent cleans up the entire worker temporary directory even after a timeout. Case count including repeats is capped at 24, specification size at 32 KiB, request counts at five, duration at 300 seconds and overall CLI time at 180 seconds. No cloud models, external telemetry, production, AWS, paid services or customer connections are accessed.

## Machine-checkable report contract (schema 1)

The stdout JSON contains `schema_version`, `suite_digest`, `environment`, `provider`, `cases` and `passed`. Digests are SHA-256 over the canonical normalized JSON specification, not a signature or proof of provenance. Each case has a generated `run_id`, `scenario_id`, `scenario_digest`, `attempt`, `scope`, `service`, `kind`, `intensity`, `decision`, `checks`, `evidence`, `elapsed_seconds`, `passed` and `recovery_verified`. Failed cases may have incomplete checks and evidence and include an exception-type `failure` marker. Demo attempts report bounded baseline, other-workspace and fresh-probe coverage/anomaly details even when verification fails; host latency or missing trace evidence can legitimately fail the rehearsal. Runs do not retry a failed case to silently turn it into a success.

Demo cases check a healthy baseline, actual originating telemetry, detection, supported root cause, grounded citations, explicit approval requirement, viewer/cross-tenant denial, an unaffected second workspace, enforcement of rejection and stop, and validated audit chain. Approved synthetic cases check the postmortem's recovery assertion **against fresh observed target traces** and a distinct held-out probe set, including no new incident. The runner uses the actual telemetry anomaly rule for each target rather than imposing one arbitrary latency threshold on all services. Resolution requires evidence, not an HTTP 200 alone. Reject/stop cases can pass their expectations but must never claim `recovery_verified: true`. Control-plane fixture resets prove only local readiness/liveness behavior and state preservation, not an automated production repair.

Exit status: `0` all checks passed, `1` one or more executed scenarios failed, `2` invalid input, unsupported specification or worker failure/timeout. No partial success report is emitted on timeout. Random identifiers and measured timings differ across repetitions; normalized spec digests remain stable. Rehearsal report evidence is scoped to the temporary DB and may be archived by the caller as *synthetic observations*. It must never be accepted as production authority, an autonomous action permission, a signed receipt or proof of current customer health. Retaining and verifying future real operational evidence requires a separate authenticated persistence boundary and explicit environment/action release policy.

The suite does not reproduce arbitrary tenant topology, production Postgres/Redis, the public deployment, host power failure, or all failure modes. Those require isolated platform-specific tests and authorization. The independent real disposable Compose and Kubernetes checks remain separate.
