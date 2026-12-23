<div align="center">

# ◈ ARGUS
### Find the failure. Restore trust.

**Agentic AI SRE and controlled incident response** · development preview

[Product](https://argus-ai-sre-kappa.vercel.app/) · [Try sandbox](https://argus-ai-sre-kappa.vercel.app/demo) · [Self-hosted installation](docs/self-hosted.md) · [Architecture](docs/ARCHITECTURE.md) · [Verification](docs/VERIFICATION.md) · [Feature checklist](docs/FEATURES.md) · [Walkthrough](docs/DEMO.md) · [Production monitoring](docs/PRODUCTION-MONITORING.md) · [Enterprise release gates](docs/RELEASE-GATES.md)

</div>

ARGUS separates its public synthetic laboratory from an installable enterprise control plane. Organizations, workspaces and role-scoped operators can connect an outbound telemetry collector to their own infrastructure; monitored data is not accepted by the hosted public sandbox. External investigation uses bounded evidence, competing hypotheses and explicit uncertainty. Approved staging changes require a separate scoped connector and independent application recovery evidence. Production readiness requires deployment-specific validation; no customer production deployment is claimed.

- **Company installation:** [Helm, OIDC, PostgreSQL, Redis and connector setup](docs/self-hosted.md). [Private single-host Docker Compose installation](docs/private-single-host.md).
- **External investigation:** [grounding, evaluation and checkpointing](docs/EXTERNAL-INVESTIGATION.md).
- **Public sandbox:** real synthetic workload, bounded LangGraph investigation and approval-gated synthetic restoration. No real payments, notifications or arbitrary shell commands.

A disposable Kubernetes staging run [passed](https://github.com/Swastikthakur/argus-ai-sre/actions/runs/51324089274): real Kubernetes and Prometheus discovery, 70 observed HTTP 503s, automatic deterministic investigation, a separate approval-gated Deployment restart, 12 fresh HTTP 200s and 19 verified signed audit events. The historical SLO alert correctly remained uncertain rather than being declared cleared. [Raw staging evidence](docs/staging-actual-results.json). A second actual run in production mode [also passed](https://github.com/Swastikthakur/argus-ai-sre/actions/runs/51325079251), verifying real HTTPS JWKS, signed OIDC tokens, subject-bound invitation and separate operator/approver roles; 70 HTTP failures, 12 fresh successful requests and 21 valid audit events. [Production-mode staging evidence](docs/staging-oidc-actual-results.json). External incident investigation in Kind used deterministic ranking because the optional CI model key was not configured; separately, the [five live LLM replays](docs/external-live-reranked-results.json) returned grounded hypotheses in all five.

<div align="center">
  <img src="docs/captures/01-landing.jpg" width="850" alt="ARGUS real laboratory landing page"/>
  <br/>
  <a href="docs/captures/walkthrough.mp4"><strong>▶ Watch the actual incident workflow recording</strong></a>
  · <a href="https://github.com/Swastikthakur/argus-ai-sre/actions/runs/51325079251">Verified distributed CI</a>
  <br/>
  <sub>Full real browser recording from passing distributed CI, slowed 5× to 36 seconds for readability; no synthetic screenshots.</sub>
</div>

| Evidence-backed investigation | Approval-gated remediation |
|---|---|
| ![Investigation](docs/captures/02-investigation.jpg) | ![Approval](docs/captures/03-approval.jpg) |
| **Verified postmortem** | **Service topology** |
| ![Postmortem](docs/captures/04-postmortem.jpg) | ![Topology](docs/captures/05-topology.jpg) |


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

**105 measured fault variants**, 22 local backend tests; the initial 11-test suite measured 81% overall statement coverage. The constrained embedded evaluation achieved 100% root-component identification and verified recovery against the known synthetic faults; this is not a production or live-LLM accuracy claim.

See [actual evaluation results](docs/evaluation-results.json), [hosted end-to-end verification](docs/live-hosted-results.json) and [verification](docs/VERIFICATION.md). Results are synthetic test measurements, not production reliability or real-LLM accuracy guarantees.

## Self-hosted continuous monitoring

Authenticated external telemetry, multiwindow SLO burn alerts, robust dynamic baseline, maintenance windows, deduplication, incident correlation, and missing-telemetry detection are implemented. External investigation is read-only. See the [connector installation and safety boundaries](docs/PRODUCTION-MONITORING.md).

## Safety and limitations

Every fault is scoped to an isolated demo workspace and automatically expires. Destructive external actions and production credentials are prohibited. Tokens are hashed and scoped credentials are revocable. Optional enterprise OIDC enforces explicit roles. Audit integrity is verifiable with HMAC when a signing secret is configured. Approval precedes remediation. The emergency stop clears active demo faults and blocks further traffic/actions. See [security policy](SECURITY.md), [known limitations](docs/FEATURES.md) and [deployment guide](docs/DEPLOYMENT.md).

MIT licensed.

### AWS-native telemetry (private installations)

The optional [read-only CloudWatch connector](infrastructure/aws/README.md) supports explicitly scoped ALB, ECS, RDS, SQS and EC2 metrics and existing alarms with a bounded polling budget. Test using synthetic responses before real deployment. It is not wired to a customer account by default; cloud calls require approval and a dedicated IAM role. No raw log or customer-record access, AWS-side writes or automated remediation.
