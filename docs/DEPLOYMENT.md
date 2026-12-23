# Deployment
Local: clone the repository; run `docker compose up --build -d`. Open the dashboard at http://localhost:3000 and API at http://localhost:8000/docs. Prometheus at 9090, Grafana at 3001, Jaeger at 16686, Loki at 3100; all host ports bind only to localhost. Set your own secret values before non-local deployment. Launch a workspace, generate three healthy requests, inject a payments error, generate requests again, investigate and approve the synthetic restoration.

Standalone embedded backend: Python 3.12, install `pip install -e '.[dev]'`; run `uvicorn argus.api:app --port 8000`. From `apps/dashboard`, run `npm ci && npm run dev`. SQLite is the local default. For managed Postgres use a dedicated restricted role, private schema, pgvector and transaction pooling in serverless mode; set ARGUS_DATABASE_URL and ARGUS_SERVERLESS=1. Never publish a credential. Configure ARGUS_PROVIDER and the OpenAI-compatible endpoint and model through environment variables. Cloud deployments must remain embedded or separately host actual service processes, and must be labelled as such.

## Enterprise identity mode (self-managed setup)
Provision a workspace with `python -m argus.provision "Staging monitoring"`;
use the returned workspace identifier in the explicit OIDC subject mapping.
Set `ARGUS_PRODUCTION=1`, a unique `ARGUS_INTERNAL_KEY`, a separate
`ARGUS_AUDIT_KEY` (minimum 32 characters each), an HTTPS
`ARGUS_OIDC_ISSUER` and `ARGUS_OIDC_JWKS_URL`, the intended
`ARGUS_OIDC_AUDIENCE`, and `ARGUS_OIDC_SUBJECTS` (JSON mapping subject
to `{"workspace":"<id>","role":"operator"}`, or viewer/approver).
Use a machine-managed secret store. Only RS256 tokens with verified
issuer, audience, expiration, signature and mapped subject are accepted;
connector credentials are separately scoped and revocable. Anonymous
workspace creation and synthetic fault controls are disabled.
The dashboard accepts an access token from the organization's existing
identity flow; turnkey identity-provider redirect login is not included.
The real IdP, TLS, and enterprise access provisioning must be validated in
staging. Do not expose the Compose development defaults publicly.

The audit chain uses HMAC-SHA256 when a signing key is configured and
reports integrity through `GET /v1/audit/verify`. It detects modifications
and missing chain entries relative to the stored head. It is not WORM
storage: export signed heads to a separate trusted system to protect
against deletion of the entire chain/head and retain the key through backups.
Do not rotate the key without a documented chain migration. Prior unsigned
entries are reported separately. Upgrade existing databases with a verified
backup and `alembic -c infrastructure/alembic.ini upgrade head` before restarting services.

## Public recruiter sandbox
- Live dashboard: https://argus-ai-sre-kappa.vercel.app/
- API health: https://argus-ai-sre-api.vercel.app/health
- Vercel Hobby hosts the Next.js dashboard and FastAPI backend as separate
  projects. A dedicated Supabase Free project uses a restricted backend role,
  a private schema and a transaction pooler. Credentials are server-side
  only. The frontend proxies through its configured API URL.
- The actual hosted demo uses embedded HTTP handlers with persistent database
  telemetry and a bounded Groq daily quota, not a live distributed Kubernetes
  installation. When the model fails validation or the daily quota is reached,
  grounded deterministic investigation remains available.

For the enterprise Helm installation and outbound customer connector, use the
[new self-hosted installation guide](self-hosted.md). The public demonstration
is not a customer data plane and does not accept corporate tokens.
