# Private single-host deployment

This is a **separate, customer-controlled or owner-controlled installation**
of ARGUS, not the public sandbox. The supplied Compose kit runs one control
plane, one worker, one dashboard, private PostgreSQL with pgvector and private
Redis. All data stays on the operator-selected host. It is a single point of
failure, not an HA configuration, managed service, or previously deployed
production environment. Provisioning any host, storage, DNS, certificates or
AWS service can incur charges and requires the account owner's approval.

The kit intentionally forces deterministic investigation, disables synthetic
fault injection and staging remediation, and does not accept a Gemini/Groq
API key or any AWS credentials. Connecting customer systems is a separate,
authorized step. No customer information or actual account identifiers appear
in the kit.

## Requirements and prerequisites

For a local operator-managed identity provider on Apple Silicon, the [private
Keycloak/TLS bootstrap](local-oidc.md) prepares the host without exposing a public
endpoint. The actual MFA enrollment and verified owner subject are required
before enabling login.

The private stack also has a native Linux ARM64 CI target, relevant to an
Apple Silicon container VM. This does not certify macOS Docker Desktop,
networking or host reliability; verify those on the approved machine before
using it for customer workloads. Use an always-on dedicated host and an
operator-approved Docker license or compatible container runtime.

- An approved separate Linux host with Docker Engine and Compose v2, private
  encrypted storage, sufficient capacity for the app and images, and the
  owner's existing administrative access. Restrict its inbound firewall to
  the owner's authorized administrative network. A public IPv4 address is
  not required. Do not install Docker or alter any existing workload without
  review. Choose a dedicated host, not a host running monitored applications.
- Trusted OIDC provider with issuer and JWKS endpoints, an API audience and
  exact creator subject IDs. Configure audience as a dedicated **access token**
  audience, not an OIDC ID token audience. Configure MFA and short-lived RS256
  access tokens according to the owner's provider policy.
- TLS is required for any access beyond the dedicated host. An approved
  dashboard domain, controlled DNS, matching trusted certificate and private
  routing are prerequisites to configuring a TLS reverse proxy or interactive
  OIDC. This kit does **not** provision them. No proxy or DNS is created by
  default. Do not open the dashboard to the public Internet.
- The repository source must be reviewed at the intended revision. The provided
  images use existing development Dockerfiles and version tags; approve and
  digest-pin build inputs and scan the resulting images before deploying.
- An independently accessible encrypted backup destination and a tested restore
  procedure. The PostgreSQL and Redis named volumes persist through restart,
  but do not survive arbitrary host or volume destruction.

## Set up the private runtime configuration

From the checked-out repository, choose a new path outside the checkout on the
dedicated host; the following example assumes that path does not already exist:

```sh
umask 077
mkdir -p "$HOME/.config/argus"
chmod 700 "$HOME/.config/argus"
cp -n infrastructure/docker/private.env.example "$HOME/.config/argus/private.env"
chmod 600 "$HOME/.config/argus/private.env"
```

Fill only the intended private file with the approved configuration. Generate
**separate** cryptographically random 64-character hex secrets for PostgreSQL
administrator, PostgreSQL restricted application role, Redis, internal key and
audit signing key (each generated separately with `openssl rand -hex 32`).
Keep values in a private editor/secret manager, not in shell histories,
messages, screenshots, terminal captures, Git or Docker config logs. The
instance ID is a unique non-identifying deployment identifier. Enter creator
subjects as a single-quoted JSON array, e.g. a provider-verified subject, rather
than guessing from an email address. Never reuse public demo configuration.

Interactive browser sign-in is optional until a private HTTPS console domain
is approved. When it is, register a public OIDC client with code + S256 PKCE
and the **exact** HTTPS callback `https://<approved-private-domain>/console`;
no wildcard redirects, provider client secret, or offline access. Fill the
four browser OIDC settings together. The authorization and token endpoints
must use the issuer origin, and the approved scope must include `openid`
and the API scope if required. Without these settings, authorized operators
must supply an existing valid API token; no default account is created.

The audit key signs the chain inside the database. A truly independent
audit-head receiver requires a separately operated, approved HTTPS service
with an independent secret; optional settings are available, but none is
provisioned by this kit. Without that external receiver, do not claim
independent audit anchoring.

## Start and verify

First run an offline check. It rejects missing or reused credentials, unsafe
file permissions, non-HTTPS OIDC settings, unknown settings and a missing
creator allowlist. This does not call AWS, Docker, or the identity provider.

```sh
python3 scripts/private_compose.py --env-file "$HOME/.config/argus/private.env" check
```

Only on the approved dedicated host, with Docker running and separately
approved infrastructure costs:

```sh
python3 scripts/private_compose.py --env-file "$HOME/.config/argus/private.env" config
python3 scripts/private_compose.py --env-file "$HOME/.config/argus/private.env" up
python3 scripts/private_compose.py --env-file "$HOME/.config/argus/private.env" status
```

The wrapper suppresses resolved Compose output to avoid printing secrets;
it also removes inherited ARGUS/Compose overrides. The `up` command builds
images and starts them only when explicitly invoked. Avoid showing
`docker inspect`, raw Compose output, or application logs to anyone without
host administrative authorization: operator-managed runtime environment
contains secrets.

The PostgreSQL initializer runs only against a **new named volume**. It
installs pgvector as database administrator, then the application uses a
separate non-superuser role with no role-management, replication or database-
creation privileges. The database is application-owned for migrations.
The administrator password is not passed to the API or worker. Redis
requires authentication. Neither database nor Redis nor the API has a
published port; the dashboard uses a private same-origin reverse proxy.
The one-time migration must finish successfully before API and worker start.
A health check confirms API readiness, dashboard availability and freshness
of the worker heartbeat; it is not evidence that a real IdP or telemetry
connector works.

For initial host-local verification, only the dedicated host's loopback
address is published:

```sh
curl --fail --silent http://127.0.0.1:3000/backend/ready
curl --silent --write-out '%{http_code}\n' --output /dev/null \
  http://127.0.0.1:3000/backend/v1/enterprise/me
```

Expect the first to report readiness and the second to return 401. Verify
production mode and public demo denial independently. Confirm mapped
operators can authenticate with the actual approved IdP, unapproved
subjects cannot create organizations, a second organization cannot read
the first workspace's data, and a separate approver identity cannot act
as an operator. Create the organization's workspace only after approval.
Do not send customer telemetry during the verification.

### Private HTTPS access (requires a separately approved domain and network)

Do not change the dashboard bind address. Configure the organization's
authorized host reverse proxy to terminate TLS with a trusted certificate for
the approved console domain and to forward only that virtual host to
`http://127.0.0.1:3000`. Require VPN/private network or explicit authorized
source restrictions in the host firewall or proxy. Forward the approved
`Host`, scheme and client-address metadata according to the proxy's trusted
client configuration, and do not expose the Docker network, port 8000,
database or Redis. Preserve Authorization and X-Argus-Workspace request
headers for the same-origin application proxy. Enforce sane request limits,
log path without query strings (OIDC callback codes), do not log Authorization
headers or request/response bodies. Do not enable certificate issuance or
open ingress ports without approved DNS, certificates and network policy.

Confirm actual TLS trust and check that a connection from outside the approved
network is denied. For an approved connector, the trusted private HTTPS
dashboard origin includes the backend path, e.g. the control-plane base URL
ends in `/backend` if using the Next.js reverse proxy. The connector must have
network reachability to that private address and validate server certificates;
never disable TLS verification. Do not route a production connector to the
public sandbox.

## Dedicated AWS collector identity (optional; no cloud provisioning)

The control plane itself does not need AWS API permissions. Run the
read-only collector separately on its approved dedicated EC2 host or
other customer-authorized runtime. Do not assign cloud permissions to the
control plane containers or a shared application workload.

Have the AWS account owner arrange a purpose-built EC2 instance profile
using the normal temporary-credential SDK chain (IMDSv2 required; restrict
metadata network reachability, and consider hop limit 1 when the collector
runs directly on the host). Do not create or export long-lived access keys.
Do not attach administrator, wildcard service-management permissions or
customer application's existing role. Review the specific read-only
[CloudWatch policy templates](../infrastructure/aws/README.md) and approve
the region, explicit resource configuration and request budget before
installing the collector. Permissions with unavoidable wildcard resource
scope must remain read-only, region-constrained and paired with local
allowlisted metric dimensions.

For cross-account access, the owner approves two dedicated roles: the EC2
instance profile role in the collector-host account and a metrics-only role
in the monitored account. Grant the host role only `sts:AssumeRole` on
the exact approved target role. Configure the target role's trust policy
to permit only that host principal, with a unique external ID if required
by policy. Use explicit owner-provided identifiers in these private
policies; do not insert them into Git. The target role's permissions
remain the least-privilege metrics policy. No write or discovery permission
is added. Follow your account's approved identity boundaries, MFA and
CloudTrail requirements.

On the collector host, have the authorized owner configure an AWS SDK
profile in a private configuration file, following this template (replace
placeholders out-of-band):

```ini
[profile argus-metrics]
role_arn = <approved-target-role-ARN>
credential_source = Ec2InstanceMetadata
region = <approved-region>
external_id = <owner-provided-external-ID-if-required>
```

The `external_id` line is omitted if not part of the approved trust
policy. Set `AWS_PROFILE=argus-metrics` only for the separately installed
collector. SDK profile config contains no access key or secret key. A
live `aws sts get-caller-identity` contacts AWS and reveals account identity
to the host operator; perform it only with explicit authorization, and
do not paste results into public issues or messages.

References: [EC2 IAM roles](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/iam-roles-for-amazon-ec2.html),
[Require IMDSv2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html),
[AWS assume-role credential provider](https://docs.aws.amazon.com/sdkref/latest/guide/access-assume-role.html).

Register a **distinct** managed connector in the private organization
workspace. Store its one-time ingest token in a protected file outside Git,
and copy a private resource alias/metrics configuration. The offline
collector configuration validation does not contact AWS. A live collection
or continuous poll does contact AWS and can incur charges; require the
account owner's explicit approval of resources, frequency, data handling,
routing, budget and target workspace before starting it. Do not run against
another account or customer deployment without that owner's authorization.
References and instructions for offline config and controlled polling are in
the existing [AWS connector runbook](../infrastructure/aws/README.md).

## Stop, rotate and recover

The wrapper's `down` stops containers and preserves the named data volumes;
it deliberately does not remove volumes. No cloud resources are modified.
Take an encrypted, access-controlled PostgreSQL logical or provider backup
and restore it to an independent test database; verify the application and
audit chain. Keep the corresponding audit secret separate from backup data.
Changing the PostgreSQL password in the environment does **not** rotate an
existing initialized database. Coordinate privileged SQL password rotation,
runtime configuration and service restart in a maintenance window. Likewise
treat Redis/infrastructure credential rotation and OIDC issuer migration as
reviewed operations. Do not overwrite an existing volume or change a signing
key without a verified recovery plan.

Container health checks detect issues but Docker health status alone does not
restart an unhealthy worker. Set up owner-approved independent monitoring of
the host, service health, storage, worker heartbeat, database and backups;
respond to an unhealthy container rather than relying on silent recovery.
This single-host kit is not an HA/automatic failover plan.

## Verification boundary

Offline configuration and static deployment checks can be executed without
credentials or network. Actual Docker builds, migrations, persistence,
OIDC provider exchange, network ACLs, TLS, private customer connectivity,
and backups must be validated in the authorized deployment environment.
This guide does not certify that the kit was deployed or that a real
account has been contacted.
