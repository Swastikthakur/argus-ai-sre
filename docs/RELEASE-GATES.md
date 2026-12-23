# Enterprise release readiness

ARGUS offers a separately hosted synthetic laboratory and an installable enterprise
control plane. A disposable staging test does not certify any customer deployment.

| Gate | Current evidence | Status |
|---|---|---|
| Required CI checks | Latest GitHub Actions status is authoritative | [Actions](https://github.com/Swastikthakur/argus-ai-sre/actions) |
| Kubernetes staging | Actual Helm installation, Kubernetes and Prometheus discovery, outage and Deployment restart; 12 fresh healthy HTTP responses | [Disposable Kind verification](staging-actual-results.json) |
| External telemetry | Actual Kubernetes and Prometheus telemetry; request-derived OTLP spans; bounded Loki, Alertmanager and GitHub connector contract tests | Customer integration verification pending |
| Enterprise identity | Verified RSA OIDC tokens, organization onboarding, subject-bound invitations, role restrictions; actual TLS JWKS fixture in [production-mode Kind staging](staging-oidc-actual-results.json) | Corporate IdP and turnkey SSO setup remain deployment-specific |
| Tenant isolation | Cross-workspace authorization tests, scoped connector grants, strict staging workspace checks | Tested; independent penetration test pending |
| Production secrets | Secret-backed configuration, hashed/revocable connector tokens, HMAC signing, optional independent audit anchor | Customer key management and anchor deployment pending |
| Abandoned worker | Durable external incident checkpointing and lease fencing; actual demo subprocess-recovery test | Tested; production failover not certified |
| Staging remediation | Separate action connector and approver, Kubernetes dry-run, exact target and plan hash, rollout and fresh application verification | Actual restart verified; scale/rollback verified with mocked K8s; customer production writes never permitted |
| LLM investigation | [Five live grounded replay cases](external-live-reranked-results.json), 3/4 raw and 4/4 evidence-ranked service matches; earlier weaker results retained | Limited replay, not independent accuracy benchmark |
| Distributed controls | DB-backed rate allowance, bounded retention and tamper-evident external audit-head service | Tests pass locally; customer load and DR rehearsal pending |
| Recovery/backup | Disposable PostgreSQL backup/restore in CI | Customer backup schedule and recovery objective not certified |
| Independent security review | Dependency/credential checks, explicit safeguards | Independent audit outstanding |
| Actual company pilot | No authorized company environment, data or corporate credentials supplied | Not performed |

Production mode deliberately denies synthetic fault mutations. Staging writes require
an explicitly classified staging workspace, scoped Kubernetes credentials, operator
proposal, separate approver, exact dry-run hash, bounded action and fresh application
evidence. An application recovery observation does not automatically clear an SLO alert.
