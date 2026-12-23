# Customer-managed installation

The public hosted demonstration and a self-hosted installation are separate products
operationally. The public demonstration does not accept customer connectors, live
cluster telemetry, or actions. Do not point a production cluster at the demo.

For an owner-approved dedicated Linux host without Kubernetes, see the [private
single-host Compose kit](private-single-host.md). It does not provision infrastructure.

## Prerequisites

- Kubernetes, Helm 3, a private or approved artifact registry, and operator-managed
  TLS at the control plane (e.g. an ingress). Do not expose the customer Kubernetes
  API, Prometheus, Loki or Alertmanager to the Internet for ARGUS.
- Persistent PostgreSQL 16 with the `vector` extension; Redis for optional wake-up
  hints. PostgreSQL is the durable authoritative store; losing Redis does not discard
  queued work. Provide operator-managed database credentials and backups.
- Production OIDC: HTTPS issuer and JWKS endpoint, audience, explicit subject-to-workspace
  and role mapping. Follow the enterprise identity provisioning documented in the repo.
- One unique internal key and separate audit signing key of >=32 random characters.
  Set `ARGUS_AUDIT_KEY` before the first audit message; existing signed chains require
  retention of the corresponding key. Keep all keys in a secret manager.
- If using an actual model, configure the provider and a service credential in a
  secret, not the dashboard or connector. Confirm data handling and permitted endpoints.

Build images (or use equivalent internally published immutable image tags):

```sh
docker build -f infrastructure/docker/Dockerfile -t argus-backend:local .
# Dashboard's reverse-proxy destination is compiled into its standalone server.
docker build --build-arg ARGUS_API_URL=http://argus-api:8000 \
  -t argus-dashboard:local apps/dashboard
```

Use the same release name ("argus") to match the dashboard's baked upstream URL.
For another release, regenerate the dashboard image using that release's API Service.
For production, push both to the approved registry and use digest-pinned references,
configure private registry access, and deploy the dashboard with a trusted TLS ingress.

Supply the runtime secret independently **before** chart installation. For example,
store a restricted local env file in a secret manager or provision it out-of-band,
then create the namespace and Secret:

```sh
kubectl create namespace argus
kubectl -n argus create secret generic argus-runtime --from-env-file=/secure/path/argus.env
helm upgrade --install argus infrastructure/helm/argus --namespace argus \
  --set existingSecret=argus-runtime \
  --set backendImage=registry.example/argus-backend:approved-tag \
  --set dashboardImage=registry.example/argus-dashboard:approved-tag \
  --wait --timeout 10m
```

Runtime secret keys:

| Required | Description |
|---|---|
| ARGUS_DATABASE_URL | private PostgreSQL DSN; use TLS with CA verification where crossing a network boundary |
| ARGUS_REDIS_URL | private Redis DSN; TLS when deployed across a network boundary |
| ARGUS_INTERNAL_KEY | unique internal secret |
| ARGUS_AUDIT_KEY | separate audit signing secret |
| ARGUS_OIDC_ISSUER | trusted issuer HTTPS URI |
| ARGUS_OIDC_JWKS_URL | trusted JWKS HTTPS URI |
| ARGUS_OIDC_AUDIENCE | configured API audience |
| ARGUS_OIDC_SUBJECTS | JSON explicitly mapping approved subjects to provisioned tenant and role |
| ARGUS_PROVIDER, ARGUS_LLM_BASE_URL, ARGUS_LLM_API_KEY, ARGUS_LLM_MODEL | optional model provider credentials; store only for enabled provider |

The chart's migration Job runs Alembic `upgrade head` before install or upgrade.
It must succeed before workloads are rolled out. Take a verified backup before upgrades.
Production mode defaults to enabled; only disposable staging may set `production=false`
to use the local demo workspace token. Use `dashboard.enabled=false` for API-only
installation. ClusterIP Services are intentionally not publicly exposed.

API readiness requires database connectivity; liveness tests the API process.
Worker readiness checks its last successful cycle; Redis is optional for wakeup hints.
Worker state, lease expiry and incident checkpoints live in PostgreSQL. Redis itself
does not guarantee durable execution. Begin at one API and one worker replica, then
test concurrent leasing and provider limits under representative load before increasing
`apiReplicas` or `workerReplicas` and adding autoscaling. Do not promise high availability
without validating database failover, ingress, and provider quotas. Monitor API probes,
worker heartbeat age, DB availability, failed job and audit events, and connector
last-seen times. Restrict Kubernetes event/log access to operators.

## Register and deploy an observer

Using a provisioned operator credential, POST `/v1/infrastructure/connectors` with
`{"name":"customer-cluster","environment":"staging"}`. Copy the once-returned token
directly into the dedicated Kubernetes Secret; do not place it in shell history,
Helm values, source control or log output. Use a trusted HTTPS control URL. For
example, secure local files (not committed):

```sh
kubectl create namespace argus-connectors
kubectl -n argus-connectors create secret generic argus-connector \
  --from-file=token=/secure/path/connector-token \
  --from-file=control-url=/secure/path/control-url
helm upgrade --install observer infrastructure/helm/argus-connector \
  -n argus-connectors \
  --set monitorNamespace=staging \
  --set prometheusURL=http://prometheus.monitoring.svc.cluster.local:9090 \
  --set lokiURL=http://loki.monitoring.svc.cluster.local:3100 \
  --set alertmanagerURL=http://alertmanager.monitoring.svc.cluster.local:9093 \
  --set image=registry.example/argus-backend:approved-tag --wait
```

The observer reads pods in exactly the named namespace (200 pods per poll; no
secrets, pod specs, exec, patch or write privileges). Labels
`app.kubernetes.io/name` or `app` identify discovered services. Prometheus metric
names and namespace/service labels must match the collector configuration:
`http_requests_total{namespace,service,status}` by default. Optional
`services` is a comma-separated explicit selection. Loki logs are capped and
redacted; confirm permitted retention before enabling. Optional GitHub access
retrieves actual deployment records (not commits promoted to deployments) from
a single configured repository and single selected service. Give a
fine-grained token read-only deployment access in that repository via
the `github-token` key of the connector Secret. No token is sent to ARGUS.
Alertmanager polling only reports current alerts; configure its authenticated
webhook `/v1/monitor/alertmanager` from the customer network for explicit resolve
events. For OpenTelemetry use an HTTP **JSON** exporter with a separate scoped token
and `/v1/otlp/traces?namespace=staging`; protobuf is currently unsupported. The
polling observer does not certify the external OTLP exporter health.

Polls send bounded observations outbound; heartbeat reports source health and
observed service count, never credentials. GET `/v1/infrastructure/connectors`
lists connector metadata and GET `/v1/infrastructure/connectors/{id}/test` checks
the authenticated heartbeat age (not an unsafe server-side request into the
customer network). A source can fail independently; after 180 seconds without
heartbeat the connection is marked offline. Rotation
(`POST /v1/infrastructure/connectors/{id}/rotate`) revokes the previous token,
issues a new 30-day token once, and resets connection state. Update the mounted
Secret and allow Kubernetes' projected-volume update; the process re-reads the
token on each request. A short monitoring gap during rotation is expected.
Revoke (`POST /v1/infrastructure/connectors/{id}/revoke`) to invalidate the
credential immediately. Tokens are stored only as digests.

On the customer network, restrict egress (API endpoint, approved monitoring
services, DNS and cluster API) using the local CNI's network policies and optionally
an egress gateway. Require HTTPS across boundaries; no public service or ingress
is created for the collector. Internal HTTP monitoring endpoints are permitted
only inside the trusted network. `allowLocalHttp=true` is reserved for
disposable Kind staging with an in-cluster control plane.

## Staging-only action connector

This is disabled by default. For the separately authorized disposable staging
test, enable `stagingRemediation=true` on the control-plane chart,
`actions.enabled=true` and `actions.workspaceID` on the connector chart.
Provide a dedicated action connector token with `argus-actions` Secret keys
`token` and `control-url`. Set `actions.deployment` to the exact preapproved
deployment. `actions.allowedImages` is empty unless explicitly enrolled, exact
digest-pinned rollback images are authorized. Kubernetes RBAC permits get/patch
on that deployment only. The action executable applies its additional allowlist,
label, approval, and precondition checks; do not use it against production.
See the staging remediation runbook for the action lifecycle.

## Backup, restore, upgrades

Use your PostgreSQL provider's snapshot/export and tested point-in-time recovery.
For a logical backup use the standard PostgreSQL clients in an access-controlled
environment, with an authenticated private DSN:

```sh
pg_dump --format=custom --file=argus.dump "$PG_DSN"
# Test in a NEW isolated restore database, never overwrite a live workspace:
pg_restore --exit-on-error --no-owner --dbname="$RESTORE_DSN" argus.dump
```

Retain the signing secret separately from data, restore tenant identity mappings,
verify audit-chain integrity and database readiness, and run incident lifecycle
tests against the isolated restore. Redis data is not required to recover the
durable queue. Do not claim a successful backup or restore until this drill
completes against your deployment. Schedule retention and backups with your DB
operator and document recovery objectives. Before an upgrade ensure migrations
are forward-compatible with the running version; for incompatible upgrades use
a maintenance window.

### Docker-only observer

Outside Kubernetes, the same image can read explicitly configured Prometheus, Loki,
Alertmanager and GitHub deployment APIs. Kubernetes discovery only activates when
the process has an in-cluster API identity; a Docker observer does not obtain
cluster administrator access or read arbitrary kubeconfig files.

```sh
docker run --rm --read-only --tmpfs /tmp --cap-drop=ALL --security-opt=no-new-privileges \
  --env-file=/secure/path/observer.env \
  --mount type=bind,src=/secure/path/connector-token,dst=/run/argus-token,readonly \
  -e ARGUS_CONNECTOR_TOKEN_FILE=/run/argus-token \
  -e ARGUS_MANAGED_CONNECTOR=1 \
  argus-backend:local python -m connectors.collector
```

Configure `ARGUS_CONTROL_URL` (HTTPS), `ARGUS_MONITOR_NAMESPACE` and the relevant
`ARGUS_MONITOR_PROMETHEUS_URL`, `ARGUS_MONITOR_LOKI_URL`,
`ARGUS_MONITOR_ALERTMANAGER_URL`, `ARGUS_MONITOR_GITHUB_REPO` and
`ARGUS_MONITOR_SERVICES` in the env file. Allow the non-root container user
(UID 10001) to read the mounted token securely. Docker bind-mount updates may
require container recreation to pick up an atomically replaced host file.

## Actual staging verification

The [disposable Kind stage run](https://github.com/Swastikthakur/argus-ai-sre/actions/runs/51324089274) verified the actual control-plane and connector Helm deployments, PostgreSQL, Redis, Kubernetes discovery, Prometheus metrics, 70 HTTP failures, an approved Kubernetes Deployment restart, 12 successful fresh request-derived OTLP spans, and 19 HMAC audit records. No production infrastructure was modified. The [raw artifact](staging-actual-results.json) uses deterministic investigation and disposable identities. The [second staging run](https://github.com/Swastikthakur/argus-ai-sre/actions/runs/51325079251) passed using production-mode authentication with an actual ephemeral TLS JWKS fixture, RS256 signatures, subject-bound invitation and separate operator/approver roles; 21 signed audit records validated. See [raw production-mode result](staging-oidc-actual-results.json). This remains a test identity provider, not a customer IdP.

If using a private HTTPS identity provider, configure `oidcCASecret` in the control-plane chart with an existing Secret containing a trusted CA bundle named `ca.crt`. Include the required trust roots. Never store the identity provider's private signing key in ARGUS.

## Optional organization browser sign-in

The enterprise console supports interactive authorization-code sign-in with PKCE, in addition to an already-issued API access token. Register a **public** OIDC client (no client secret) with the company's trusted identity provider and enable authorization code + S256 PKCE, with an exact HTTPS redirect to `https://<private-console-domain>/console`. Disable wildcard redirects and offline access. The configured issuer and JWKS are still checked for RS256 signature, token issuer, audience, expiry and verified subject. The provider must issue an API access token for `ARGUS_OIDC_AUDIENCE`; an ID token is not accepted as a substitute. Configure the issuer-approved API scope accordingly.

| Runtime setting (in existing secret/config) | Description |
| --- | --- |
| `ARGUS_BROWSER_OIDC_CLIENT_ID` | Registered public browser client ID |
| `ARGUS_BROWSER_OIDC_AUTHORIZATION_URL` | Trusted HTTPS authorization endpoint on the issuer origin |
| `ARGUS_BROWSER_OIDC_TOKEN_URL` | Trusted HTTPS token endpoint on the same issuer origin |
| `ARGUS_BROWSER_OIDC_REDIRECT_URI` | Exact private console HTTPS callback `/console` |
| `ARGUS_BROWSER_OIDC_SCOPE` | `openid profile` plus the pre-authorized API scope if required; no offline access |

The browser stores only temporary PKCE state and verifier in tab-scoped session storage, removes them on callback, and exchanges the authorization code through the same-origin ARGUS backend. The access token stays in memory and is erased on sign-out or tab close. No provider refresh token is returned. Configure proxy logs to omit callback query parameters; the callback removes its code from browser history. No external sign-in is initiated unless these settings are present and the user chooses it. The public sandbox refuses this flow.

The organization's approved creator subject(s) must be provisioned using `ARGUS_OIDC_ORG_CREATORS` before the first login. Each owner creates its organization and named production workspace dynamically, and invites specific verified subjects to the appropriate role. No customer names, customer emails, default admin passwords or production credentials belong in this repository. When deploying for a real company, verify the redirect, token audience, MFA policy, session expiration and cross-tenant denial using its actual identity provider before opening the console to users.

For AWS-native workloads, use the [optional CloudWatch metrics-only connector](../infrastructure/aws/README.md) with a dedicated read-only AWS role and the customer's approved private deployment. This is a separate collector process; no application deployment is modified.

### Declared architecture and telemetry

An authorized operator may import a workspace-scoped architecture graph in the enterprise Topology tab. The JSON format is `{ "nodes": [{"namespace":"production","service":"api","kind":"application"}, {"namespace":"production","service":"db","kind":"database"}], "edges": [{"source":"production/api","target":"production/db","relation":"stores"}] }`. Use non-identifying aliases only; the graph accepts no credentials, arbitrary annotations, host addresses, source code or customer records. Operators can replace the graph, viewers can read only their workspace's map, and changes are audited. Dashed edges are declared relationships; they are never turned into observed spans or used as evidence of root cause. The Metrics and Releases tabs show only bounded provider observations, with missing data explicitly distinguished from zero; configure per-resource error policies only for complete request windows. Actual tracing remains dependent on authorized instrumentation.
