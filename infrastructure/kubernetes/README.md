# Optional local Kubernetes profile
Build the backend image `argus-backend:local` and dashboard image in the local container runtime. Use Kind/Minikube, install the images into the local cluster, and create a distinct namespace. Start PostgreSQL/Redis in this namespace (or use approved private services with pgvector), initialize the schema using the same initialization container as Compose, then apply the demo service manifests. The template has no external cluster credentials or production targets. Compose is the fully implemented lightweight profile.

## Customer-managed read-only connector
Use `read-only-connector.yaml` only in an authorized staging namespace. Replace
the image and the monitoring endpoints, and provision the `argus-connector`
Secret via your existing secret manager with keys `control-url` (HTTPS) and
`token` (issued by the ARGUS operator). The ServiceAccount can only get/list
pods in its own namespace and cannot read Secrets or mutate workloads.
Prometheus must expose a request counter with `namespace`, `service`, and
`status` labels. Set `ARGUS_HTTP_COUNTER` if its name differs. Loki must label
streams with namespace and service/app. Restrict egress in your network policy
to the Kubernetes API, approved monitoring endpoints, DNS and ARGUS HTTPS.
The manifest is a template; no live customer Kubernetes installation has been
performed or verified.
