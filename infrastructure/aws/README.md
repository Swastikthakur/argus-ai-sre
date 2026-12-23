# AWS CloudWatch metrics-only connector

A customer-controlled, outbound-only collector for AWS-native workloads. It is **not** an AWS deployment or an automatic remediation tool. A private ARGUS control plane and an approved AWS identity are prerequisites. Do not install it in a public demo or on a workload's request path.

## Onboarding and tenant isolation

1. Deploy ARGUS on company-controlled infrastructure with `ARGUS_PRODUCTION=1`, `ARGUS_PUBLIC_DEMO=0`, a verified OIDC issuer and audience, PostgreSQL, and Redis. Keep `ARGUS_PROVIDER=deterministic` for sensitive customer deployments. See the enterprise onboarding instructions. Never share corporate tokens with the public sandbox.
2. An approved OIDC subject creates an organization with the enterprise console, names a production workspace dynamically, and invites other verified OIDC subjects to operator, viewer, or approver roles. No shared admin password or hardcoded organization name is needed.
3. In the private console, register a managed connector for the production workspace. Store its one-time ingest credential in the customer's own secret store. This token cannot read the incident console or dispatch remediation.
4. Create a **dedicated** AWS read-only role with only the attached policy template, substitute the approved region, and use the normal AWS temporary-credential chain. The customer controls the role trust and permission boundary; do not attach additional policies or broad user credentials. Neither code nor ARGUS receives the AWS role's credentials. `GetMetricData` and `DescribeAlarms` require a wildcard resource scope for this use; the application applies an explicit resource list locally and the policy restricts the region. AWS admins should verify IAM and review CloudTrail independently.
5. Copy `metrics-config.example.json` to a private location outside the repo. Replace example dimensions with actual CloudWatch dimension values, and choose non-identifying aliases. Enable only approved resources and existing alarms; do not export tags, names, ARNs, log messages, alarm descriptions, payloads, host addresses, student records or customer identifiers. Each config is limited to 20 resources, 80 metric queries and 30 alarms. Multiple independently authorized namespaces can cover a larger estate. Do not use aliases containing personal or confidential details.

## Run

```sh
pip install -e '.[aws]'
# No AWS request or outbound ingest is made by this validation:
python -m connectors.aws_cloudwatch --config /path/to/private-config.json
```

Only after the customer approves the read-only role, private data residency, and polling cost, run the collector with the private control-plane URL and token file:

```sh
export ARGUS_CONTROL_URL=https://argus.company.example
export ARGUS_CONNECTOR_TOKEN_FILE=/run/secrets/argus_ingest
export ARGUS_MANAGED_CONNECTOR=1
# One bounded, read-only poll:
python -m connectors.aws_cloudwatch --config /path/to/private-config.json --live
# Separately approved continuous poll (minimum 120 seconds between cycles):
python -m connectors.aws_cloudwatch --config /path/to/private-config.json --live --watch
```

The connector refuses the public demo and non-production control plane. It validates credentials are configured before contacting AWS. It uses only `GetMetricData` and `DescribeAlarms`; no discovery, log reads, database queries, SQS messages, task definitions, or write operations. The AWS SDK has bounded retries. The read operations can incur AWS charges; validate the proposed number of metrics, polling rate, and company pricing before enabling scheduling.

## What is supported

- ALB target-selected request counts and 5xx target responses, healthy/unhealthy host counts, p95 target response time.
- ECS CPU and memory utilization, RDS CPU/connections/memory/storage/read & write latency, SQS visible queue depth and oldest message age, EC2 CPU and status-check failures.
- Existing metric and composite alarm states. Missing/insufficient-data stays unknown; no alarm reason or description is transferred.
- 5m, 30m, 1h and 6h error windows only when each one-minute point is actually present. Metrics may arrive late or be missing and are not silently zero-filled. These windows cover **requests with a chosen target**, not all client requests, and exclude load balancer-originated failures. Do not call this end-to-end availability.
- Authenticated connector heartbeat, discovered alias inventory, observation evidence, independently configured SLO policies and read-only incident correlation. CloudWatch evidence is constrained to numeric/fixed-enum metadata and excluded from external LLM calls, even on deployments configured with a model provider.

## What still needs a separate integration

Deployment correlation needs an authorized change-event source (such as ECS or pipeline events); end-to-end traces require instrumentation, and raw or redacted logs require a separate privacy-reviewed customer gateway. Container restart/rollback, application/database changes and remediation are intentionally unsupported by this connector. Existing metrics do not prove the dependency graph or root cause. Enable separate verified integrations and only test actions against a dedicated staging environment approved by the customer.

## Rollback and verification

Stop the connector process, revoke its ARGUS credential and remove/detach the dedicated IAM role. No monitored workload restart is required. Confirm AWS access is revoked and delete tenant telemetry according to the customer's approved retention policy. Review AWS CloudTrail to independently verify the identity never wrote data. The included synthetic tests assert no customer identifiers or raw alarm text are exported; they do not prove a real AWS connection or grant access.

AWS references: [ALB metrics](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-cloudwatch-metrics.html), [GetMetricData](https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_GetMetricData.html), [ECS task roles](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html).

## Optional read-only release-event connector

After separate approval, configure `events-config.example.json` locally (not in GitHub). Match the same workspace, namespace and service aliases as the metrics connector. `python -m connectors.aws_events --config /path/to/private-events.json` validates without making live calls. With `--live`, a separate managed connector polls those explicit ECS services via `DescribeServices` and Bitbucket's documented `GET /2.0/repositories/{workspace}/{repo_slug}/deployments`, selecting only the configured environment UUID. Register a distinct ARGUS connector credential, use role-based AWS access scoped to `ecs:DescribeServices` on the approved service ARNs, and a repository-scoped Bitbucket OAuth token with only the `pipeline` (read) scope stored in the local secret file named by `ARGUS_BITBUCKET_TOKEN_FILE`. Do not grant pipeline write/admin scopes, code checkout, or logs. Poll only when expressly approved; one bounded scan is the default. A truncated Bitbucket page is reported degraded, never followed automatically.

The exported deployment-attempt observation includes a service alias, start timestamp, bounded state enum and opaque deduplication hash. A deployment attempt is not proof that a deployment completed or caused an incident. Missing provider timestamps are not replaced with fabricated event times. No resource IDs, user identity, repository names, branches, credentials, task definitions, or raw event text are sent to ARGUS. Release-event evidence also remains excluded from external LLM calls. An actual Bitbucket deployment and ECS environment have not been contacted by the synthetic test suite.

Provider references: [ECS DescribeServices](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DescribeServices.html), [Bitbucket deployments](https://developer.atlassian.com/cloud/bitbucket/rest/api-group-deployments/).
