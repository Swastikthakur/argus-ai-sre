# Evidence-first automatic onboarding and topology

In ordinary private installations, creating a workspace and connecting an approved collector makes service inventory appear as valid telemetry arrives. The console refreshes a bounded evidence snapshot every 30 seconds while visible. The server selects recent OpenTelemetry traces independently of metric traffic; it never guesses dependencies from names, correlated metrics or an LLM. It reports the evidence window, truncation, last observation, source/kind, matched edges, and unresolved parent references. An older service remains historically discovered, not automatically healthy. A missing edge is unknown. Operator-declared edges stay visibly separate.

Monitoring recommendations in the console are advisory: a window observation calls for reviewing request/error coverage and freshness thresholds, not automatically setting an objective. No connector or monitor policy is created by opening the graph. The snapshot uses only retained ARGUS records, sends no new requests to monitored systems, and returns no raw payload or trace identity.

## Remaining product roadmap

1. Customer-approved connector onboarding: guide the operator through least-privilege identity, exact data types, allowed scope, estimated request budget, and bounded first connection test. Never infer permission from a pasted credential. Show missing permissions or stale connections explicitly.
2. Resource inventory: extend supported collectors to discover resources and documented relationships only within the explicitly approved read scopes. Use stable sanitized identifiers, incremental upserts, last seen timestamps and evidence provenance. Define connector-specific limits and measure scale with synthetic fixtures.
3. Relationship evidence: merge verified provider relationships and matched traces with distinct source semantics. Mark disagreements, sampling gaps, aged data and unknown coverage; add drilldown to authorized evidence. Avoid claiming a complete architecture from metrics.
4. Monitoring suggestions: derive candidates from actual metric types, sampling intervals and availability; explain why each monitor is proposed and require operator review before activation. Provide explicit rollback for ARGUS-side policy changes. Never alter monitored resources.
5. Evaluate end to end using multiple synthetic connector types, clock skew, late data, partial outages and tenant isolation. Only then run approved bounded live verification on the customer's chosen private host.

Restricted numeric-only installations are deliberately excluded from observed topology and this roadmap's expanded telemetry. Expanding their data types or access requires new customer authorization and a reviewed contract. The public synthetic demo remains separate from private onboarding. Automatic topology does not require cloud inference or access to any customer source code.
