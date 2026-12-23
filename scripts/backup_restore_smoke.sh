#!/usr/bin/env bash
# Disposable CI Compose database only; no live server or user credentials.
set -euo pipefail
container() { docker compose exec -T postgres "$@"; }
query='SELECT (SELECT count(*) FROM workspaces), (SELECT count(*) FROM incidents), (SELECT count(*) FROM audit_log);'
before=$(container psql -U argus -d argus -At -c "$query")
temp=$(mktemp)
cleanup() {
  rm -f "$temp"
  container dropdb -U argus --if-exists argus_ci_restore >/dev/null 2>&1 || true
}
trap cleanup EXIT
container pg_dump -U argus -d argus -Fc > "$temp"
container createdb -U argus argus_ci_restore
container pg_restore -U argus -d argus_ci_restore --exit-on-error < "$temp"
after=$(container psql -U argus -d argus_ci_restore -At -c "$query")
test "$before" = "$after"
echo "Disposable backup and restoration: workspace, incident and audit row counts match ($after)."
