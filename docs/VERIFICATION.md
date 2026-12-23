# Verification

Initial measured local results:
- 11 backend tests passed, 81% overall statement coverage. Critical API 86%, database 98%, safety 87%, remediation 93%, detection 98%, investigation 92%, demo services 81%, telemetry collection 87%. Optional connector and exporter paths have lower coverage.
- TypeScript and two frontend unit tests passed. Production Next.js compilation passed; local dependency symlinks prevented a clean standalone bundle trace, so CI builds from a fresh npm install. Browser checks must still be verified.
- 105 evaluation scenarios executed actual ASGI request handlers; see [raw results](evaluation-results.json). Observed 100% detection, top-1 and top-3 root component identification, grounded evidence and recovery, with no false alerts during baseline probes. Gateway and single-component baselines each scored 51.43%. These synthetic, known-fault scenarios deliberately expose structured origin evidence; do not generalize results to production or LLM accuracy.
- Median detection 0.0975 s, investigation 0.0616 s, recovery 0.1240 s on the measured local embedded evaluation. Numbers depend on fault type and environment.
- Compose/Kubernetes/cloud, observability exporters and live provider must be checked independently. Do not count a configured connector as a verified live integration.

- Three live Groq provider attempts: the payments case produced a grounded Groq hypothesis; inventory returned ungrounded model evidence and used the deterministic fallback; notification backlog hit an HTTP provider error and used fallback. All three identified the expected component, but only one was a first-pass live-provider result. See [raw live-provider results](live-provider-results.json). Two targeted retries with short citation aliases both produced grounded Groq hypotheses matching the expected components. Report first-pass 1/3 separately; 3/3 distinct components eventually received correct grounded live-provider results.

- GitHub run 51308979720 passed frontend and evaluation jobs. Its actual distributed Compose smoke test also passed: payment root cause, verified recovery, seven collected traces, real PostgreSQL and Redis connections, and Prometheus returned scrape data. The overall run was not green because MyPy and the browser test locator failed. Both defects were corrected; a new CI run is required.

## Verified distributed CI
[Run 51310138527](https://github.com/Swastikthakur/argus-ai-sre/actions/runs/51310138527)
passed all four jobs: backend tests, typing, security checks, frontend type
checks, Vitest, fresh build and npm audit, distributed Compose/browser workflow,
and an evaluation sample. The distributed smoke explicitly verified Jaeger
trace retrieval, Loki log retrieval, Prometheus scrape query, PostgreSQL
pgvector extension and Redis. These are real local containers on the CI runner;
not external customer production infrastructure.

## Production monitoring implementation
The self-hosted control plane now accepts authenticated, redacted Kubernetes,
Prometheus, Loki, Alertmanager, OTLP JSON and GitHub observations. Per-service
SLO policies pair 5m/1h and 30m/6h burn windows, use a robust historical median
and median absolute deviation baseline with a minimum sample count, deduplicate
alerts, correlate incidents, honor maintenance windows and detect missing
telemetry. Alert recovery is distinguished from operator-verified recovery.
External investigations are read-only and never invoke demo remediation.
The 17-test local suite includes alert lifecycle, tenant and connector
separation, dynamic baseline, redaction, and never-seen service telemetry.
Live customer staging validation, production identity, independent security
review, production rollback and real company pilot remain release gates.

- Enterprise identity and audit chain: the local 19-test suite verifies signed RS256 token validation, wrong audience/expiration/unmapped subject rejection, authorization, and tampering detection with a test HMAC key. No actual corporate IdP has been contacted. CI [run 51312184442](https://github.com/Swastikthakur/argus-ai-sre/actions/runs/51312184442) passed all four jobs, including the browser media capture and disposable PostgreSQL backup/restore. The backup test confirms matching workspace, incident and audit row counts in a fresh restored database; it is not a production disaster recovery test.

- Worker interruption test: an independent process acquires an investigation lease and is forcibly killed before graph execution. After advancing the stored lease for a fast test, the worker retries, identifies the correct component, and creates exactly one approval. This verifies whole-investigation retry, not real distributed LangGraph checkpoint continuation or production service failover.

- Continuous monitoring CI [run 51311524849](https://github.com/Swastikthakur/argus-ai-sre/actions/runs/51311524849) passed all four jobs.
- [Read-only concurrency smoke](load-smoke-results.json): 50 simultaneous ASGI requests against SQLite, 50 successful, median 441.71 ms, p95 479.19 ms, 89.73 requests/s measured in one local run. This does not define production capacity or network latency.
- [Enterprise release gate checklist](RELEASE-GATES.md) distinguishes implemented, tested, and environment-blocked work.

## Hosted public smoke check
Using the deployed dashboard proxy, the live backend created an isolated
workspace, generated healthy traffic, introduced the controlled payments
error, detected an incident, and returned a grounded live Groq hypothesis
(1,465 tokens). Human-authorized restoration then verified fresh traffic,
resolved the incident, and recorded a verified postmortem and six trace groups.
The cloud audit check initially exposed a floating-point timestamp round-trip
mismatch; new audit records use an exactly representable whole-second timestamp
and monotonically ordered per-tenant sequence. The old test chains were not
rewritten. On repeat against the fixed live deployment, Groq used 1,310 tokens, payments was identified correctly, recovery resolved the incident, postmortem verification passed, and all six HMAC-SHA256 audit records verified successfully. See [hosted verification results](live-hosted-results.json).
