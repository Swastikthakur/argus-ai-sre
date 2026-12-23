<div align="center">

# ◈ ARGUS
### Find the failure. Restore trust.

**Agentic AI SRE and controlled incident response** · development preview

[Architecture](docs/ARCHITECTURE.md) · [Verification](docs/VERIFICATION.md) · [Feature checklist](docs/FEATURES.md) · [Walkthrough](docs/DEMO.md) · [Production monitoring](docs/PRODUCTION-MONITORING.md)

</div>

ARGUS runs a synthetic commerce workload, collects actual request telemetry, opens incidents from observed failures and latency, investigates with a bounded LangGraph pipeline, and proposes explicitly authorized restoration. The demonstration never sends real payment or notification actions and cannot run arbitrary shell commands.

## Run the incident lifecycle

```bash
docker compose up --build -d
```

Open **http://localhost:3000**. Launch the isolated laboratory and follow the guided tour.

1. Generate healthy traffic.
2. Inject a controlled payments error; generate more traffic.
3. Investigate the detected incident. Check the originating service and downstream symptoms.
4. Inspect the action payload and approve only the synthetic restore.
5. Verify fresh healthy requests and inspect the postmortem.

The full Compose profile uses independently running HTTP services, PostgreSQL/pgvector, Redis, Prometheus, Grafana, Loki and Jaeger. The portable embedded profile uses the actual service apps in one process via HTTPX ASGI transport.

## Measured results

**105 measured fault variants**, 19 local backend tests; the initial 11-test suite measured 81% overall statement coverage. The constrained embedded evaluation achieved 100% root-component identification and verified recovery against the known synthetic faults; this is not a production or live-LLM accuracy claim.

See [actual evaluation results](docs/evaluation-results.json) and [verification](docs/VERIFICATION.md). Results are synthetic test measurements, not production reliability or real-LLM accuracy guarantees.

## Self-hosted continuous monitoring

Authenticated external telemetry, multiwindow SLO burn alerts, robust dynamic baseline, maintenance windows, deduplication, incident correlation, and missing-telemetry detection are implemented. External investigation is read-only. See the [connector installation and safety boundaries](docs/PRODUCTION-MONITORING.md).

## Safety and limitations

Every fault is scoped to an isolated demo workspace and automatically expires. Destructive external actions and production credentials are prohibited. Tokens are hashed and scoped credentials are revocable. Optional enterprise OIDC enforces explicit roles. Audit integrity is verifiable with HMAC when a signing secret is configured. Approval precedes remediation. The emergency stop clears active demo faults and blocks further traffic/actions. See [security policy](SECURITY.md), [known limitations](docs/FEATURES.md) and [deployment guide](docs/DEPLOYMENT.md).

MIT licensed.
