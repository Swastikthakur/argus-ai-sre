# Native local evidence evaluation
Opt-in only on a dedicated native (not Compose/VM) synthetic ARGUS runtime:
`ARGUS_PROVIDER=local_evidence ARGUS_SYNTHETIC_EVALUATION=1 ARGUS_PUBLIC_DEMO=0 ARGUS_PRODUCTION=0`.
Install the local model first; default `qwen3.5:4b-q4_K_M`; override with
`ARGUS_LOCAL_EVIDENCE_MODEL` only for an already downloaded local model.
The endpoint is fixed to loopback Ollama, with no credential or proxy.
One in-flight request per host/user temp directory, no waiting on busy,
context 1024, output 220, temperature 0, thinking disabled, unload afterward.
A 40-second overall HTTP deadline cancels stalled async I/O; phase timeout
is 35 seconds. Reported prompt and generation counts are validated; absent
counts are unknown, not zero, including the aggregate dashboard total.
Duplicate JSON fields and nonfinite JSON constants are rejected.
Only fixed synthetic service/signal/status values and short aliases leave the
investigation; no arbitrary logs, deployments, customer data, or runbooks.
Output is a same-service observed citation selection, not causal proof;
invalid, null, unavailable or busy model responses fall back deterministically.
Production, public, restricted and organization workspaces cannot use it;
generic external investigations remain deterministic under this mode.
This complements existing native lab testing; no change to Compose,
customer data processing, or Knowvo's restricted integration.
