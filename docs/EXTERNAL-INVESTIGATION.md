# External incident investigation

An external alert opens a durable tenant-scoped incident. The worker polls open incidents and expired investigations; Redis is not required for correctness. An uncertain investigation is automatically refreshed when additional affected-service telemetry arrives, with a five-minute cooldown. Emergency-stop workspaces are skipped.

## Evidence and uncertainty

1. Collect a maximum of 150 namespace observations, with preference for the affected service and a one-hour pre-detection lookback. Observations are scoped to tenant, namespace, and snapshot time. Cross-service failed parent/child links require unique, matching trace and span identifiers; duplicate identities do not establish a link.
2. Correlate failed spans and observed degradation. Deployments are associated only when they preceded the first observed failure in the window; the resulting hypothesis is explicitly tentative. Subsequent deployments cannot support a causal claim.
3. Send bounded, redacted, field-allowlisted observations and short-lived evidence aliases to the configured LLM, provided a provider key exists and the configured provider budget permits it. Log text is untrusted. The model has no action tools.
4. Validate all citations, service membership, actual degraded evidence, healthy counterevidence and temporal deployment citations. Invalid model hypotheses are discarded. Valid model proposals have a `live_model` basis; competing deterministic alternatives have a `deterministic` basis. A rejected response or unavailable provider produces `deterministic_fallback` with a safe error type.
5. Assess causal sufficiency independently of model confidence. A leading service must be the incident target or a traced failed dependency, not a caller with an observed failing child. It needs either two different technical degradation signal kinds (failed traces, error logs or error-bearing request windows) within five minutes of each other, or failed dependency links on two distinct traces within five minutes. Alert counts, duplicate signals and deployment proximity alone are insufficient. Multiple corroborated services, or no corroborated service, yield explicit abstention. A unique corroborated candidate remains tentative; it is not a confirmed cause.
6. Store findings with no confirmed root cause and operator escalation. No external approval, remediation or production write is dispatched by this investigation. The monitor can independently record recovery; a late investigation cannot revert a recovered incident.

The additive incident API field `causal_assessment` contains `status` (`leading_candidate` or `insufficient_evidence`), nullable candidate `service`, a reason, and the supporting observation IDs. The console distinguishes that assessment from the hypothesis list, whose first row is only a rank. Previously stored incidents without an assessment remain unassessed. The synthetic laboratory has a separate `observed_origin` state for its explicit instrumentation; it withholds demo remediation if the evidence shows more than one originating service or none.

Citation validation is not semantic proof of causality: a plausible model mechanism can still be wrong. The operator should inspect cited evidence and verify a causal mechanism before any corrective action. The one-hour lookback and evidence limits can also exclude relevant older or high-volume data; absence of evidence is not evidence of absence.

## Durability

An existing Investigation row holds the checkpoint stage, snapshot, intermediate hypotheses and provider metadata. A renewable 90-second lease and unique ownership token fence expired workers. The worker resumes after the last committed checkpoint instead of re-reading or reranking already committed evidence. A crash during a provider request can cause one retry after the lease expires; the provider call itself cannot be atomic with the database checkpoint.

## Evaluation

```bash
PYTHONPATH=. python scripts/evaluate_external_investigation.py
# With an explicitly configured authorized provider in the environment:
PYTHONPATH=. python scripts/evaluate_external_investigation.py --live
pytest tests/test_external_investigation.py tests/test_production_monitoring.py
```

The five replay cases use realistic fabricated telemetry with no origin/root labels in the prompt (dependency timeout, deployment regression, competing saturation, an ambiguous alert, and a deployment occurring after failure). Expected services live only in the scorer. The output records citation resolution, uncertainty, late-deployment exclusion, top-service agreement, explicit leading-candidate agreement and ambiguous-case abstention, token reporting, actual live-provider use and fallback. The live run exits nonzero if any case falls back or violates grounding invariants. It is not a benchmark on a real customer's production traffic. Deterministic and live results must be reported separately.

### Actual external replay result (five cases)

The configured Groq GPT-OSS provider returned grounded hypotheses in **5/5** replay cases; all citations resolved, all five retained uncertainty, and all five excluded post-failure deployments from causal evidence. The first-ranked service matched the expected service in **1/4** scored cases (the ambiguous case is unscored). This is an important limitation: valid citations do not mean a model's ranking is reliable. Operator verification remains mandatory. See the [raw results](external-live-results.json).

### Evidence-ranked follow-up replay

The follow-up implementation preserves the provider's first suggestion separately, while ranking competing hypotheses by observed direct failure and parent/child correlation rather than model self-confidence. On a fresh live replay of the same five cases, all **5/5** returned grounded proposals; the raw model's first service matched **3/4** scored scenarios, and evidence-ranked first service matched **4/4**. All citation validity and uncertainty checks passed. This limited, reused replay is not an independent holdout benchmark, and no model suggestion is a confirmed causal mechanism. See [the follow-up raw result](external-live-reranked-results.json).

### Deterministic abstention regression

The same five synthetic cases now explicitly measure whether ARGUS can name a uniquely corroborated **candidate** while preserving operator verification. An isolated alert with a healthy HTTP request window remains a useful degradation observation but produces no leading candidate. Additional regression tests cover repeated windows, duplicate span identities, multiple independently corroborated dependencies, unlinked or time-distant events, model proposals based only on one alert, and withholding a demo action when originating services compete. This is a targeted regression suite, not independent evidence of real-world accuracy.
