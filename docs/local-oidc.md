# An optional private identity provider on the operator's Mac

Use this when the operator owns the host and no authorized corporate OIDC provider
is available. This recipe is for a **local-only pilot** on a MacBook M2 or dedicated
Linux host. It supplies Keycloak (open source), a separate PostgreSQL database,
and a private TLS proxy. It is not a corporate identity service, highly available
installation, public website, or route into a customer's network. No cloud account,
paid service, external DNS, customer account or customer credential is required for
local testing. Actual production use still requires the customer's security and
data-handling approval.

## 1. Check the dedicated host and prepare, without starting anything

Use an approved local Docker Desktop or Linux Docker engine with native ARM64
support on an M2. Docker Desktop's licensing eligibility depends on the operator's
organization; alternatively use an approved local open-source Docker/Compose
engine such as Colima. Do not install software, accept licenses or change
host security without the owner's approval. Use Python 3.12+, OpenSSL 3.x,
Compose v2.24.4+, at least 6 GiB of memory for the Docker VM and 15 GiB free disk
as initial minimums. Real builds and utilization must be measured.

Choose an existing parent directory outside Git, then run from the repository
on the authorized host:

```sh
python3 scripts/prepare_local_argus.py check "$HOME/argus-private-local"
python3 scripts/prepare_local_argus.py prepare "$HOME/argus-private-local"
```

Linux uses HTTPS port 443 by default. On a native Mac, prefer an unprivileged
loopback port when the VM's port-forwarder cannot guarantee a private 443
listener:

```sh
python3 scripts/prepare_local_argus.py prepare "$HOME/argus-private-local" --https-port 8443
```

The selected port is explicit in the private env file. In 8443 mode every
console and identity URL below must include `:8443` (for example
`https://app.argus.test:8443/console`); issuer/JWKS and valid redirects are
derived from the same validated origin. Existing realms are not rewritten by
startup import; use the owner's reviewed migration procedure rather than
overwriting identity data. Only 443 or 8443 is accepted for this local recipe.
Generic corporate IdP configuration retains its existing HTTPS policy.

On Colima/Lima verify the **actual Mac host listener**, not just the published
guest-container port. Lima v2 automatic forwarding may fall back to wildcard
binding for privileged ports or match guest loopback listeners. If necessary,
use a dedicated instance with automatic forwarding disabled, a documented
catch-all ignore rule (`guestIPMustBeZero: false`) and an explicit local SSH
forward bound to `127.0.0.1:8443`; verify no non-loopback listener and deny a
safe own-host LAN-address probe. Never change the firewall or bind wildcard
to make setup easier.

The check only probes the local Docker daemon and capacity; it does not download
images, start services or create credentials. The prepare action creates a new
owner-only directory with a private env file and generates separate database,
Redis, internal, audit and temporary Keycloak bootstrap secrets. It verifies local
TLS material for both required hostnames. Rerunning on a complete installation
merely validates the existing files; a partially initialized directory is not
overwritten. The private CA key stays outside containers, and is never copied to
Git. Keep it in secure offline storage after generating the leaf certificate.
The leaf certificate is valid for 30 days; the private CA for 180 days. Plan
renewal, expiration monitoring and protected backups; do not skip verification or
generate new trust roots automatically.

The prepared env file contains no actual user account or creator subject yet.
Review and approve image references before pulling; the template selects the
official Keycloak and Nginx images. Confirm the exact release versions are
supported, have ARM64 manifests and are scanned/digest-pinned before using with
real data. Docker downloads and resources are separate from this preparation.

## 2. Approve local name routing and certificate trust

Only after the host owner explicitly approves, have the owner configure local
name resolution for the following two reserved, non-public names:

```text
127.0.0.1 id.argus.test
127.0.0.1 app.argus.test
```

Use the owner's approved /etc/hosts or equivalent local name-resolution
configuration. Verify that both names resolve only to loopback. No public DNS
or public ingress is necessary. The operator must verify that TCP port 443 is
unused and available to the local Docker engine; do not stop any existing
service to reclaim it without owner approval.

Review the generated root CA fingerprint locally with OpenSSL. Trust **only**
this approved, owner-generated certificate (`tls/ca.crt`), using the browser's
dedicated trust profile or the owner's authorized OS trust mechanism. The
operator controls this decision; neither script changes the Keychain, host
trust, DNS or firewall. Never install the private CA key, trust an unknown
certificate, or bypass a certificate warning. Verify both hostnames against
the certificate. For a real organization, use a customer-approved private
DNS/TLS and security policy instead of this loopback-only recipe. Enabling
remote access is not authorized by this local setup.

## 3. Start the private IdP alone

Read the temporary admin username/password from the owner-only env file directly
in a private local editor. Do not print or send the environment file.

```sh
python3 scripts/private_compose.py --local-oidc --env-file "$HOME/argus-private-local/private.env" check
python3 scripts/private_compose.py --local-oidc --env-file "$HOME/argus-private-local/private.env" config
python3 scripts/private_compose.py --local-oidc --env-file "$HOME/argus-private-local/private.env" bootstrap
```

This explicit command starts the separate database, Keycloak in *production
start mode* and TLS proxy, **not** the ARGUS API, worker or dashboard.
On a new IdP database Keycloak imports the non-secret configuration in
`infrastructure/identity/argus-realm.json`: the ARGUS realm, dedicated
access-token audience and **disabled** public S256 PKCE client. No users,
passwords, recovery codes or signing keys are preconfigured. On a populated
database the startup import skips an existing realm; it never overwrites
individuals or existing configuration. Their
containers cannot be started through this helper until there is an explicitly
provisioned creator subject, and temporary bootstrap admin credentials have
been removed. The local project uses its own named volumes; it does not reuse
the generic private stack or the public demo database.

Verify the certificate and discovery metadata, without bypassing TLS:

```sh
curl --fail --cacert "$HOME/argus-private-local/tls/ca.crt" \
  https://id.argus.test/realms/master/.well-known/openid-configuration
```

Open `https://id.argus.test/admin/` locally. Create an individual permanent
administrator in the master realm with a distinct long password and required
OTP enrollment. Configure the master realm's administrative login flow to
require a second factor (not conditional on an already-enrolled credential);
enroll the permanent admin, enable brute-force protection and verified
account recovery, and test the new admin in a separate fresh browser session.
Maintain a separately secured backup administrator and encrypted offline
recovery codes. Disable self-registration and email-only/password-only
recovery. Do not disable MFA for convenience. After successful verification,
remove the temporary bootstrap administrator in Keycloak; do not use it
for day-to-day access. Later blank both bootstrap entries in the env file.

## 4. Configure the ARGUS realm and public PKCE client

The non-secret baseline is imported automatically on first startup, so
**review** steps 1–3 rather than recreating the realm/client. The imported
client is deliberately disabled until the operator configures and verifies
the actual step-up/MFA flow. Steps 4–6 remain owner-controlled security gates,
not automated claims of readiness. Existing realms are not modified; review
their settings manually. Exact screens can vary with release; use the linked
administrator documentation and do not proceed unless the required settings
are verifiable.

1. Open the imported realm **argus**. Verify self-registration, password-only
   recovery, direct grant flows and unused authentication paths are disabled. Enable brute
   force protection, minimum password length/quality, short session limits,
   and **SSL required: all requests**. Set realm default signing algorithm to
   RS256 (RSA); keep the provider's signing keys in its private database.
   Set access-token lifetime to no more than five minutes.
2. Open the imported, currently **disabled** OpenID Connect client **argus-console**. Client authentication
   **off** (public client), standard authorization-code flow **on**, implicit
   flow **off**, direct access grants **off**, service accounts **off**.
   Require PKCE code challenge method S256. Valid redirect URI must be exactly
   `https://app.argus.test/console`; no wildcard. Web origin must be exactly
   `https://app.argus.test`. Disable offline access and remove unused client
   scopes; do not enable token exchange or another flow granting login without
   MFA. Do not issue an ID token with the API audience.
3. Verify the imported Audience protocol mapper in the client:
   Included Custom Audience **argus-private-api**; Add to access token **on**;
   Add to ID token **off**. Keep the `acr` client scope/mapper in access
   tokens. No user-provided attribute mapper may set `acr`, access-token
   type, or `sub`. ARGUS verifies the dedicated audience and key signature.
4. Configure Keycloak **Step-up Authentication** according to its guide.
   Create/copy and bind a browser flow with actual LoA 1 username/password
   authentication and LoA 2 **OTP** (or approved equivalent strong second
   factor). Use conditional Level of Authentication subflows, with the LoA
   2 branch requiring a second factor and no password-only alternative.
   Configure new-user **Configure OTP** as a required action. Do not create
   an arbitrary mapper or static claim that asserts LoA 2. In the public
   client's Advanced settings, map ACR **2** to LoA **2**, configure
   Default ACR Values **2** and **Minimum ACR Value 2**. A default alone
   is insufficient, because clients can request a lower ACR. Verify the
   provider-signed access token actually contains string `acr: "2"` after
   successful two-factor authentication and `typ: "Bearer"`. The local
   ARGUS overlay rejects a missing or different ACR and non-Bearer token
   types independently, even if the IdP issues them. Do not weaken the API
   check to accommodate a misconfigured realm.
5. Configure recovery authentication codes (or an equivalent owner-approved
   strong recovery method), stored offline and individually assigned. If
   enabled as an alternative to OTP, they must be valid one-time second
   factors inside the LoA 2 flow, never bypass PIN/password + second factor.
   Test account recovery with a separate disposable account. If it cannot be
   demonstrated, keep access local and use a reviewed administrator-mediated
   recovery process requiring independent identity verification, session
   revocation and fresh MFA enrollment. Never share recovery codes, MFA
   seeds or administrator passwords in the project.
6. Only after binding and verifying the actual LoA flow, enable the
   previously disabled **argus-console** client. Create the intended individual's
   ARGUS realm account. Enroll MFA under
   their control and test a login. Obtain its stable provider-issued subject
   from the verified Keycloak realm identity (user ID, for a non-pairwise
   subject configuration); confirm it matches the actual RS256 access-token
   `sub` after login. Do not use the username, unverified email, or guessed
   ID. Avoid any pairwise subject mapper that would make this ID ambiguous.
   Copy that exact value, privately, into the single-quoted JSON allowlist
   `ARGUS_OIDC_ORG_CREATORS` in the env file. Example syntax only:
   `'["<verified-provider-subject>"]'`. Blank the temporary bootstrap
   username/password values after deleting that admin in Keycloak; no
   additional accounts or secrets are preconfigured.

Official references: [Keycloak containers](https://www.keycloak.org/server/containers),
[production configuration](https://www.keycloak.org/server/configuration-production),
[reverse proxy](https://www.keycloak.org/server/reverseproxy),
[server administration and step-up authentication](https://www.keycloak.org/docs/latest/server_admin/),
[audience mapper](https://www.keycloak.org/admin-api/protocol-mappers),
[recovery authentication codes](https://www.keycloak.org/2025/10/recovery-codes).
The flow, account creation, MFA and recovery steps are intentional user/admin
setup; no live identity provider was available to automate or verify them here.

## 5. Start the production-mode local ARGUS application

With the verified owner subject provisioned and the temporary admin credentials
removed, run:

```sh
python3 scripts/private_compose.py --local-oidc --env-file "$HOME/argus-private-local/private.env" up
python3 scripts/private_compose.py --local-oidc --env-file "$HOME/argus-private-local/private.env" status
```

Open **https://app.argus.test/console** in the browser. Use the Sign in with
OIDC button, perform the second factor and create your organization/workspace.
No demo workspace token, demo mode, or staging remediation is enabled. Never
put the API bearer token into a public JWT-decoder service. Verify locally
that the token issuer, signature, API audience, MFA claim and type meet the
requirements; the ARGUS API independently validates them. The certificate
bundle is explicitly mounted in the API and trusted by both JWT JWKS
retrieval and OAuth token exchange; certificate validation is not disabled.

Repeat the identity verification gates with disposable/test users before
attaching telemetry: password-only / missing-acr login is denied; an
unapproved subject cannot create an organization; a revoked membership loses
workspace access; a second organization's data cannot be queried; a viewer
cannot operate or approve; and only the separate approver role can approve.
Verify certificate trust, no plaintext external ports, no direct IdP/database
ports, and a real recovery exercise. The private dashboard's existing
HTTP loopback port is for host-local diagnostics only; interactive sign-in
and all normal use must go through the HTTPS console above. The proxy binds
port 443 to loopback only, and its logs omit query parameters.

The Mac remains a physical single point of failure: local sleep, restart
or network disconnection stops monitoring, and local services cannot receive
AWS/cloud connector traffic without a **separately approved** secure route.
This is not a publicly reachable AWS/remote customer monitor. Do not open a
public tunnel or port forward as a shortcut. Before ever using with customer
data, confirm approved routing, organizational responsibility for identity,
retention/security policies, device and disk encryption, backups, audit
anchoring, monitored host availability, and account recovery.

## Stop, recovery, and verification limitation

```sh
python3 scripts/private_compose.py --local-oidc --env-file "$HOME/argus-private-local/private.env" down
```

Stopping does not delete any named volume. Back up both the ARGUS database
and the Keycloak database independently and protect the audit signing key,
CA and identity recovery information. Recreating the Keycloak database creates
different signing keys and subject IDs; do not replace it as a password reset.
Changing env secrets does not rotate initialized database credentials. Revoke
accounts and sessions through the identity provider and rotate secrets through
an approved procedure.

The current source includes a first-start non-secret realm/client import,
a CI job on standard public-repository native x64/ARM64 Linux runners that
boots Keycloak and reads back the disabled client and absence of realm users,
and offline tests for idempotent preparation,
independently generated TLS material, invalid/missing bootstrap configurations,
and signed access-token MFA/type checks. Actual Keycloak boot, Mac Docker,
browser MFA, identity recovery, approved TLS trust, Internet/private routing
and real data access must still be verified on the authorized host.

### Optional native Ollama relay (operator-owned Mac only)

The default remains deterministic. The optional `--local-model` overlay requires
a private enrolled local identity installation and a distinct 64-character
hexadecimal relay bearer in the mode-0600 runtime environment file
(`ARGUS_LOCAL_MODEL_RELAY_TOKEN`). Only the API and worker receive it; never
commit this value. The operator must separately configure a local, TLS-authenticated,
loopback-only relay at `https://host.lima.internal:11435/v1/chat/completions`,
with a leaf signed by the dedicated local CA, fixed Qwen3.5 35B model, request/response
size and time limits, serial inference and no cloud forwarding. The ARGUS transport
uses only that exact endpoint and its dedicated CA. It rejects arbitrary model
URLs, generic cloud keys, wrong model, streaming, redirects and oversized responses.
The provided `scripts/local_model_relay.py --directory /private/relay` starts
that restricted relay; the operator supplies `token`, `server.crt`, and
`server.key` in that private directory. Generate the token locally with
`openssl rand -hex 32`; protect token/key with mode 0600. Issue the leaf for
`host.lima.internal` only from the approved local CA, without sharing the CA
private key. Run native Ollama solely at `127.0.0.1:11434`, with cloud disabled,
and download the reviewed exact model in advance. The relay unloads after each
request, which trades a cold-start delay for lower idle memory use.
Do not place the raw Ollama service on LAN or public interfaces. The dedicated
Colima VM is a trusted host boundary: if its processes can reach the native raw
Ollama endpoint, do not run untrusted workloads in that VM; this is not network
segmentation suitable for multi-tenant hostile workloads. Existing AWS/Bitbucket
observations remain deterministic; the local model does not override that privacy
gate. The model proposes hypotheses only; existing evidence validation, fail-closed
fallback and read-only controls remain authoritative.

After separately verifying the relay and its TLS/bearer policy, and after owner MFA
enrollment and bootstrap retirement, opt in with:

```sh
python3 scripts/private_compose.py --local-oidc --local-model --env-file /path/to/private.env check
python3 scripts/private_compose.py --local-oidc --local-model --env-file /path/to/private.env up
```

Use the same flag for subsequent operations while the relay bearer is configured.
To return to deterministic mode, remove the relay bearer from the private env file
and start without `--local-model`; do not delete database volumes.

### Restricted numeric-metrics pilot (separate private project)

Use only where an authorized customer expressly permits numeric CloudWatch
metrics and fixed alarm states. `--restricted-metrics` uses a different Compose
project (`argus-private-metrics`) and named volumes. Prepare a **new dedicated
private env and identity installation**; do not point existing generic data at
this profile. Do not run the two profiles on overlapping host ports. Confirm
FileVault/full-disk encryption, customer agreement, network boundaries, backup
policy and running-host schedule before any live telemetry. No model, cloud or
local, and no external audit destination can be enabled in this profile.

The endpoint accepts only the closed CloudWatch numeric/enum schema and fixed
namespace `metrics-pilot`, aliases `resource-01` through `resource-30`, alarm
aliases `alarm-01` through `alarm-30`, and hashed external IDs. The local collector enforces an owner-only exact-config hash and independent
approval contract before opening an AWS client in restricted mode. Only
`get_metric_statistics` is allowed; continuous `--watch` is disabled. Use a
separate owner-only JSON approval contract with keys `config_sha256`,
`region`, `resources`, `alarms`, `poll_interval_seconds`,
`max_calls_per_poll`, and `max_attempts_31_days`. Set them to the actual
agreed scope; a contract is not AWS billing control. Dry-validate first, and
pass `--approved-contract /private/approved-poll.json --live` only at the
customer-approved one-shot time. The collector consumes that local approval
file with an exclusive marker before constructing the AWS client; preserve
the marker and never repeat a live poll without fresh authorization.
Do not place real resource identifiers in aliases. Inventory is calculated from source rows on read; no
incident, investigation, service inventory copy, hypothesis, model, SLO policy,
postmortem, deployment, log, trace or remediation is persisted. Audit payloads
retain only bounded integer operational counts; the existing HMAC chain remains.
Startup rejects incompatible stored records rather than silently deleting them.

Retention is capped at 29 days for a one-day safety margin and may only decrease; stale records are
not returned even before worker housekeeping, which prunes bounded batches
every minute. This is logical record retention, not proof of physical erasure
from database pages, WAL, snapshots or SSD media. No unmanaged backups, exports,
screenshots or sync folders may contain customer data. If the host sleeps or
is off, housekeeping is not running. Schedule and verify the customer-approved
retention and disconnect deadline and manage encrypted-storage/WAL/backup
physical deletion separately before promising a physical-erasure SLA.

At disconnect, stop the authorized collector, revoke the customer-side role
trust and local credentials, confirm no further ingestion, and run the local
operator-only preview of logical erasure in the restricted API container:

```sh
python -m argus.restricted_metrics --workspace WORKSPACE_ID
```

Only after explicit authorized confirmation of the exact workspace, execute
`python -m argus.restricted_metrics --workspace WORKSPACE_ID --confirm WORKSPACE_ID`.
This immediately revokes connector tokens, permanently marks that workspace
disconnected, deletes all its numeric source rows, and records counts only. It
does not alter other workspaces and cannot be re-enabled through the retention
API. Separately erase the dedicated customer config, encryption key/volume, WAL
and any approved backups, and verify completion within the owner's agreed
seven-day deadline. Do not use volume deletion on shared or existing generic
storage. No claim of physical storage erasure is made from logical deletion alone.

Restricted workspace identity follows the same signed-MFA OIDC flow. After
separate customer access approval, the owner may invite an exact provider
subject as a read-only viewer or workspace operator (local connector and
retention management only). The short-lived, single-use invitation is bound
to that subject; no shared account or owner password is required. Neither
role grants customer cloud write rights, organization ownership, or permission
to invite other users. Revoking membership invalidates future workspace
access, and restricted disconnect removes non-owner memberships and pending
invitations from that dedicated organization.
