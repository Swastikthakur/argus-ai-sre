# Architecture

```mermaid
flowchart LR
    UI[Next.js dashboard] --> API[FastAPI]
    API --> DB[(Postgres / pgvector)]
    API --> G[Gateway]
    G --> U[Users]
    G --> O[Orders]
    O --> I[Inventory]
    O --> P[Simulated payments]
    O --> N[Notification service]
    N --> Q[(Durable notification jobs)]
    Q --> W[Worker]
    N -. wake hint .-> Redis[(Redis)]
    G & U & O & I & P & N --> T[Structured spans]
    T --> DB
    T --> Prom[Prometheus]
    T --> Loki
    T --> Jaeger
    API --> D[Deterministic detection]
    D --> L[LangGraph investigation]
    L --> A{Operator approval}
    A --> R[Allowlisted demo restore]
    R --> V[Fresh traffic verification]
    V --> M[Postmortem]
```

Compose deploys six service processes with internal HTTP endpoints. Embedded mode uses separate ASGI apps connected by HTTPX's in-process transport (not independent network processes). Each operation records actual start, end, parent ID, status and error code. Prometheus scrapes service metrics; the optional configured exporters send traces and logs to Jaeger and Loki. The application stores scoped evidence for user-facing analytics independent of those tools.

The database contains workspace, token, fault, telemetry span, alert, incident, investigation, evidence, ranked hypothesis, approval, remediation, deployment, runbook, order, notification job, budget and audit tables. Runtime schema is created in the dedicated ARGUS database; no production database is used.

```mermaid
stateDiagram-v2
    [*] --> open: Observe anomaly
    open --> investigating
    investigating --> uncertain: Evidence insufficient
    investigating --> awaiting_approval
    awaiting_approval --> cancelled: Reject/cancel
    awaiting_approval --> verifying: Approve
    verifying --> resolved: Fresh requests recover
    verifying --> verification_failed
```

Provider mode is deterministic by default. An OpenAI-compatible provider ranks hypotheses with an evidence-ID allowlist; contradictory or ungrounded proposals are rejected and the deterministic evidence baseline takes precedence. Graph stage state is persisted in ARGUS tables. In-memory LangGraph checkpoints are appropriate for a bounded single-request run; durable external checkpointer support is not yet verified.
