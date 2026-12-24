# Synthetic AI provider fallback

Opt-in with `ARGUS_PROVIDER=synthetic_fallback`. The mode rejects production,
organization workspaces, external telemetry and arbitrary signal text. It
retains grounded evidence validation and deterministic incident assessment.
No cloud model is available to restricted customer metrics.

Public synthetic demo order: OpenRouter GLM 5.3 free, Groq GPT-OSS 120B,
deterministic evidence. The NVIDIA hosted prototype endpoint is restricted to
a separate private synthetic evaluation (not public access or customer monitoring).

Private synthetic evaluation order: GLM 5.3 free, NVIDIA Nemotron 3 Ultra,
Groq GPT-OSS 120B, deterministic evidence. Set
`ARGUS_SYNTHETIC_EVALUATION=1`, `ARGUS_PUBLIC_DEMO=0`, `ARGUS_PRODUCTION=0` and
`ARGUS_NVIDIA_TRIAL_CONFIRMED=1` only after confirming current trial terms,
remaining free quota and no paid billing. Run in an isolated demo database.
Set `ARGUS_OPENROUTER_API_KEY`, `ARGUS_NVIDIA_API_KEY`, and `ARGUS_LLM_API_KEY`
via server-side secrets; no supplied or exposed credentials belong in source.
Use separate free-only accounts with BYOK disabled and no paid fallback.
Missing keys are skipped. Each actual attempt is reserved against the existing
daily provider budget, with a bounded timeout and no retry on the same endpoint.
GLM uses an explicit zero-price provider routing ceiling and requires reported
zero cost and no BYOK; an unverified cost response stops evaluation.
Model errors, rate limits and ungrounded results fail over to the next eligible
provider. Actual provider and model are recorded with the outcome. No cloud
access is enabled merely by merging this change.

Provider documentation:
- https://openrouter.ai/z-ai/glm-5.3:free
- https://openrouter.ai/docs/guides/routing/provider-selection
- https://build.nvidia.com/nvidia/nemotron-3-ultra-550b-a55b/build
- https://developer.nvidia.com/legal/terms
