# Enterprise release readiness

This project is a tested incident laboratory with a self-hosted read-only monitoring mode.
Code and simulated checks are not a substitute for verification in an actual authorized
company environment.

| Gate | Current evidence | Status |
|---|---|---|
| All required CI checks | Runs 51311524849 and 51312184442 passed; later changes need their own green run | Previously passed; latest pending |
| Kubernetes staging | Namespace-scoped read-only manifests supplied | Not deployed |
| External telemetry investigation | Authenticated protocol ingestion and tests; actual distributed demo Prometheus/Loki/Jaeger | Real customer connector unverified |
| Enterprise identity | Cryptographically signed local RSA test tokens, role restrictions | Live corporate IdP unverified |
| Tenant isolation | Cross-workspace application/connector authorization tests | Local verified; independent review pending |
| Production secrets | Server-side config, hashed scoped tokens, HMAC signing, revocation | Vercel sensitive backend variables and private Supabase schema verified |
| Abandoned worker | Actual subprocess killed, expired lease recovered, exactly one approval | Local verified |
| Staging remediation/rollback | Only bounded demo restoration approved and verified | No authorized staging writes |
| Malicious actions blocked | Invalid external target, ungrounded model, and prompt injection checks | Tested in lab |
| Live LLM | Three distinct grounded cases eventually; first pass one of three; raw results published | Limited sample; no general accuracy claim |
| Load | 50 concurrent in-process read-only requests, all returned 200 | Local smoke, not production load certification |
| Recovery/backup | Disposable PostgreSQL restore matched workspace, incident and audit counts | CI verified; actual production DR unverified |
| Independent security review | Automated credential/dependency checks pass in previous CI | Independent audit outstanding |
| Actual company pilot | No company environment or credentials supplied | Not performed |

No enterprise readiness or uptime guarantee is claimed. The production mode
deliberately denies synthetic fault mutations and external write remediation.
