# Continuous monitoring (self-hosted)

The public laboratory intentionally disables external ingestion.

1. Start the self-hosted Compose control plane, create a workspace, and open
   **Infrastructure**. Issue a scoped connector credential and store it in your
   existing secret manager. It expires after 30 days, and can be revoked in Infrastructure.
2. Configure an exact namespace/service SLO: objective, request minimum,
   missing-data interval, escalation interval and optional maintenance end.
3. Install the read-only connector in a permitted namespace. It polls
   Kubernetes pod status, Prometheus request counters, Loki logs, and an
   optional fixed GitHub repository every 30 seconds. No shell actions.
4. Alertmanager can POST to `/v1/monitor/alertmanager` with the connector Bearer
   credential; configure namespace/service labels. An OTLP HTTP JSON client
   can send traces to `/v1/otlp/traces?namespace=staging`. The collector removes
   common secrets and emails, and the server redacts again. These are bounded
   heuristics, not a guarantee of comprehensive PII removal.
5. Fast and slow error-budget alerts require both windows to exceed burn-rate
   thresholds, with enough requests. A dynamic baseline compares three recent
   samples with a median/MAD of at least twelve historical five-minute buckets.
   No trained anomaly model is claimed. Missing signals and escalation are
   detected by the worker sweep; escalation is recorded in audit, not sent
   to an external pager. Maintenance suspends new policy firing.
6. The dashboard shows connector inventory and observations. Connected incident
   investigation uses actual received evidence and records uncertainty. External
   incidents cannot execute demo recovery. A cleared alert is not proof of
   remediation or an operator-confirmed recovery.

Production deployment requires independent approval of credentials, TLS,
network policies, retention, authentication, staging tests and operational
runbooks. Configuration and unit tests do not constitute a company pilot.

Managed connector registration and monitoring integrations are now documented in
[the enterprise installation guide](self-hosted.md). The separate optional
staging action connector is deliberately not covered by the read-only observer's
permissions and requires explicit enrollment and separate approval.
