# Private backup and recovery

This is an opt-in operator tool for **the existing private single-host stack**;
it does not contact AWS, purchase storage, start containers, modify production
schemas, or run an LLM. No private backup, key or database is created in public
demo hosting. Run it only on the approved private machine against its approved
local Docker context. Restricted metrics use their existing separate project.

## Establish a recovery destination

Install trusted, reviewed `age` and PostgreSQL 16 client utilities on the
approved machine (`pg_restore` is needed locally for verification). Choose an
existing owner-only backup directory outside the source checkout, on encrypted
storage with enough free capacity. An independent encrypted copy on a different
approved device protects against loss of the primary disk, if the data owner
has approved that location. A directory on the primary disk alone does not
protect against disk or host loss. Do not sync customer backups to a personal
cloud service or use an unapproved storage destination.

Generate an independent age X25519 recovery identity with the approved private
secret-management procedure. Keep its private identity on separate protected
storage, not in the backup directory, repository, logs, or ChatGPT. Do not use a
client's inbound configuration-transfer key as the backup key. Use only its
public native `age1…` recipient for automated backup creation. Test a recovery
before relying on the identity.

## Create an encrypted backup

Examples below use the already approved owner-controlled directory and local
Docker context (`desktop-linux` is only an example; check the context on your
installation). No network or remote Docker endpoints are accepted.

```sh
umask 077
mkdir -m 700 -p "$HOME/.local/share/argus-backups"
python3 scripts/private_backup.py create \
  --env-file "$HOME/.config/argus/private.env" \
  --destination "$HOME/.local/share/argus-backups" \
  --recipient "$(cat /absolute/private/path/backup-recipient.txt)" \
  --docker-context desktop-linux --local-oidc --restricted-metrics
```

Supply the same flags as the installed stack. For a generic private deployment
with external OIDC, omit both flags; for local private OIDC outside restricted
metrics, retain `--local-oidc` and omit `--restricted-metrics`. The local
synthetic-model overlay additionally requires `--local-model` if installed.
The script requires valid, enrolled configuration and explicitly targets the
private Compose project; there is no fallback to another project, public
database, remote Docker endpoint, or ambient PostgreSQL settings.

It makes a PostgreSQL logical custom-format consistent database snapshot
through the existing running container. With local OIDC it also snapshots the
Keycloak database. The two database snapshots are not a distributed transaction:
coordinate a recovery drill, especially after identity or configuration changes.
Redis is only a wake-up hint for the durable PostgreSQL job queue; losing it
does not replace database recovery. The tool does not treat Redis as the
authoritative queue or copy Redis files.

All dump bytes stream through age without creating a plaintext host file.
Each backup directory and ciphertext are owner-only. Concurrent attempts in
the same destination fail without overlapping. The complete encrypted set is
published under a unique timestamped directory only after both pipeline stages
exit successfully and a manifest has been written and synced. Each pipeline is
bounded to ten minutes with a five-second database lock wait; the combined
ciphertext limit defaults to five GiB and may be lowered with `--max-bytes`.
A smaller limit protects constrained storage but can prevent backup creation.
Prior backups are never overwritten or deleted by this tool. A power loss can
leave a hidden incomplete directory; only published directories are candidates
for verification. An operator may review and clean incomplete files separately.

## Verify the encrypted backup offline

On an approved recovery machine, using its own protected backup identity and
the same PostgreSQL client major (or compatible newer client):

```sh
python3 scripts/private_backup.py verify \
  --backup-directory /approved/path/argus-YYYYMMDDTHHMMSSZ-unique \
  --identity /approved/private/recovery.agekey --expect-local-oidc
```

Omit `--expect-local-oidc` for a backup made with external OIDC. This
independently checks the expected database set, file permissions, sizes and
ciphertext SHA-256; it then drains each age-authenticated custom archive
through `pg_restore --file=/dev/null` so the archive must decrypt and decode
successfully. It never connects to a database and writes no plaintext dump.
The manifest detects accidental corruption, not a malicious same-user actor
substituting a fresh archive. Keep identity and verified backup custody
independent. Archive decode is **not** proof that the application, schemas,
audit chain, Keycloak users, or production access work after restore.

## Restore drill and operations

1. Preserve production untouched. Set up an independently approved disposable
   recovery host/database using reviewed matching PostgreSQL/pgvector,
   application and Keycloak versions. Never restore into the running production
   database or use this helper to delete/overwrite volumes.
2. Verify the backup first. Decrypt directly into `pg_restore --exit-on-error`
   on the independent, empty, approved database, without writing a plaintext
   file. Provision the necessary restricted database roles and pgvector before
   testing the app. Verify real application readiness, tenant isolation, audit
   chain using its independently escrowed audit key, local MFA/OIDC access,
   telemetry/incident counts and representative records. Restore and test the
   Keycloak database too if applicable. Disable outbound connectors on a
   recovery drill: do not replay monitoring or remediation actions.
3. Keep the private runtime environment, application audit signing key, TLS
   key/certificate, local identity configuration, approved encrypted connector
   configuration and credential-broker recovery procedure in a separate
   protected operator secret store. This tool deliberately does **not** capture
   them, AWS credentials, customer data outside the private DB, or the source
   checkout. Retain the reviewed source revision and deployment manifest.
4. After a successful drill, the authorized operator can schedule an explicit
   host-local daily backup command (for example a launchd job on macOS or a
   systemd timer on Linux), run with the same restricted user and a separate
   public recipient. Capture only exit status and age of last verified
   published backup, alert on failure/no successful snapshot, and keep the
   destination owner-only. This repository does not activate a scheduler.
   Re-run a recovery drill periodically and before migrations/secret changes.
5. Establish an approved encrypted backup retention period, disk quota, and
   stale-backup alert, with expiry coordinated with customer deletion
   commitments. This tool never automatically deletes earlier good copies.
   Document retention and destruction of all copies on disconnect. Verify
   deletion before claiming it happened, including independent copies.

A daily backup can lose up to a day's recent changes, or more if a backup
failed; restore time is not guaranteed. A sleeping, offline, or failed Mac
cannot run these schedules, and a backup is not HA or continuous failover.
No true 24/7 claim until the selected always-on host, power/network continuity,
independent availability monitoring, recovery drills, and customer approvals
are verified. Public CI uses disposable synthetic databases only.
