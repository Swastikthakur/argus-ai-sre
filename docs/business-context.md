# Owner-confirmed workspace business context

The private enterprise console has a **Business context** section for each organization workspace. An authenticated organization owner can define the business purpose, service importance and KPI objectives. Organization members can review the declarations. Existing monitored-service aliases must match the selected workspace. New telemetry, integrations, alerts and remediation permissions are never provisioned by a context update. The metrics-only installation and public demo do not offer this capability.

This is a first, deterministic intelligence layer: no business facts are guessed from telemetry, no profile is shared between tenants, and no profile data enters a cloud model prompt. The owner must approve the contents explicitly and enable local-only analysis. Investigations with enabled context only use the existing TLS-validated private Ollama relay when explicitly configured, otherwise the deterministic local path. The relay receives bounded owner-declared metadata as untrusted text, never evidence or instructions. Candidate citations are validated and any model-generated explanation is discarded in favor of deterministic evidence. No cloud fallback is allowed. A disabled or absent profile does not imply that any business objective is known. Model provider behavior for other investigations is unchanged.

## API onboarding

Use the private authenticated route GET or PUT:

`/v1/enterprise/organizations/{org_id}/workspaces/{workspace_id}/business-context`

Select the matching workspace, authenticate with verified OIDC, and send the revision from GET as `expected_revision` in PUT. Revision 0 means no existing profile. A stale revision returns HTTP 409; reload and reconcile before editing. A sample **synthetic** request, only valid if the referenced service exists in that workspace:

```json
{
  "expected_revision": 0,
  "profile": {
    "business_purpose": "Fulfill synthetic customer orders",
    "analysis_policy": "local_only",
    "services": [
      {"namespace": "staging", "service": "checkout", "purpose": "Accept orders", "criticality": "critical"}
    ],
    "kpis": [
      {
        "key": "success",
        "name": "Successful checkout requests",
        "service": {"namespace": "staging", "service": "checkout"},
        "priority": "critical",
        "comparator": "at_least",
        "target": 99.5,
        "unit": "percent",
        "metric_ref": {"source": "prometheus", "window": "5m", "metric": "request_success_rate"}
      },
      {
        "key": "conversion",
        "name": "Completed orders",
        "priority": "high",
        "comparator": "at_least",
        "target": 100,
        "unit": "count"
      }
    ]
  }
}
```

The permitted metric mappings are approved existing window request/error counts and derived request success/error percentages. They require a service, source, exact window and matching units. Rates require a positive configured minimum denominator. Stale, future, contradictory or invalid data stays unknown. An unmapped KPI is only a configured objective, not a measured business outcome. A workspace-wide business KPI is displayed in the profile, not attributed to individual service incidents without an explicit mapping. No financial loss is extrapolated.

An incident's historical context is tied to the revision at observation. A changed revision at investigation finalization is reported as changed rather than current. Review priority prioritizes known service criticality and objective breaches; it never sets incident severity, confirms a cause or grants execution. Observed topology shows owner-declared context separately from measured dependency evidence.

Do not provide credentials, personal records, raw logs, private identifiers or unsupported categorization. Treat all declarations as owner statements, never evidence of causality. To stop active use, set the analysis policy to disabled and replace the profile with an empty profile where appropriate; historical incident summaries remain historical records. The existing retention job prunes raw telemetry, not owner configuration or historical incident summaries. Context is not enabled on metrics-only deployments, which refuse startup against a database containing business context. Deployment operators must handle retention/deletion of historical incident summaries under their own approved policy; this slice adds no new retention or disconnect automation.

Migration 0008 depends on the verified recovery migration 0007. Test the migration first against an isolated copy, not a customer database.
