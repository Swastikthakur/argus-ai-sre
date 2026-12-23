# Feature completion and limitations

- Implemented: six actual demonstration service apps; gateway-led commerce request flow; stored logs/spans and metrics; 15 bounded fault types; tenant-scoped incident detection/grouping; structured hypotheses; LangGraph stage tracking; manual approval; allowlisted restoration; fresh-traffic verification; postmortem and audit trail; runbook retrieval; public-safe instant workspace and viewer tokens; emergency stop; dashboard pages, guided tour and responsive design.
- Verified in green distributed CI: six independent HTTP services, approved recovery, PostgreSQL, Redis, Prometheus, Loki and Jaeger, and a browser end-to-end workflow. Optional learned MiniLM mode and cloud deployment remain separately unverified. Real Groq produced grounded results for three distinct cases across first-pass and targeted retries.
- Partial: faults mimic specific failure symptoms inside the workload rather than crashing containers, exhausting host resources, restarting production processes, or severing a real database. Queue backlog suppresses notification processing; CPU/memory pressure is deliberately bounded. No production infrastructure control.
- Public demo (if deployed): embedded service apps run within one serverless process. It exercises real request handlers and persistent database telemetry; it is not a deployed Kubernetes cluster. No private data.
- Optional Kubernetes service manifests and Terraform namespace/quota are supplied, not a claim of an independently validated full Kubernetes cluster.
- Not implemented: automated code patch generation and PR creation; production write permissions; complete durable LangGraph external checkpointing; production incident SLAs, cost estimates without pricing data. No v1 release until those claims can be verified.

- Implemented and locally tested: authenticated read-only connector ingestion, multiwindow SLO policies, robust dynamic baseline, deduplication, maintenance, missing telemetry, and tenant-scoped external investigations. Actual company cluster deployment and independent operational validation remain unverified.

## Enterprise extension

The new self-hosted control plane adds OIDC-backed organizations and memberships,
managed outbound connectors, external incident checkpoints and grounded live
hypotheses, operator/approver-separated staging remediation, and independently
corroborated application recovery. See [installation](self-hosted.md),
[staging evidence](staging-actual-results.json) and [release gates](RELEASE-GATES.md).
The public laboratory remains separate and cannot access enterprise telemetry or
stage actions. No actual customer production deployment is claimed.
