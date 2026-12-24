# Generic production monitoring hardening

This update covers the optional generic monitoring profile. It does not enable
AWS polling, change either customer/provider credentials or config, permit
additional telemetry, run remediation, or enable an AI provider. The restricted
numeric profile remains read-only with no derived incident/cursor records.

- Event timestamps and request counters must be finite numbers; booleans and
  string coercion are rejected. Validation responses do not echo raw input.
- The API buffers only bounded incoming ASGI chunks, independently of a supplied
  Content-Length: 1.2 MB globally, 1 MB for OTLP and 250 KB for Alertmanager, with a 15-second total body read deadline.
- Generic log/metadata redaction now recognizes additional obvious secret and
  PII forms. It is **best-effort**, not a DLP, anonymity or confidentiality
  guarantee. Collectors must apply a source-side field allowlist and review
  privacy before enabling generic text observations.
- The additive `external_alert_cursors` migration keeps a per-tenant event-time
  watermark independently of raw telemetry retention. Late or duplicate states
  remain available as raw evidence without reversing the latest alert status.
- Alertmanager's stable fingerprint (or canonical string labels if absent) is
  SHA-256 hashed into an opaque instance ID, consistently across webhook and
  polling collector. Same-name independent targets cannot clear each other.
  The polling collector does not infer a resolution from a missing or silenced
  alert; a genuine resolved event is required.
- Contradictory equal event timestamps fail closed: firing takes precedence
  over insufficient-data, which takes precedence over resolved. Only a strictly
  newer explicit resolution clears an alert. Insufficient data does not assert
  recovery; it blocks incident closure and can invalidate an unconfirmed
  monitor-recovered state. A newer firing alert reopens a still-unconfirmed
  recovered incident; after explicit closure it creates a new incident.
- A pre-upgrade collapsed name-only Alertmanager identity cannot safely be
  associated with a particular new target. The upgrade deliberately retains
  those old alert records, does not infer recovery from one resolved event,
  and excludes the legacy/unscoped identity from the closure path. New scoped
  alerts correlate normally and only their own state may change. Operators must
  reconcile such legacy alerts against authoritative evidence under a separate
  audited migration/reconciliation process. No silent deletion or rewriting
  of historical alerts is done. Retained raw history seeds watermarks where
  present; historical events already pruned cannot be reconstructed.
- An authenticated operator scoped to the external incident's workspace can
  explicitly confirm closure via `POST /v1/incidents/{id}/close` with
  `{"confirmed":true}`. It requires the monitor-recovered state, all linked
  alerts resolved, all connector-generated states scoped and currently resolved,
  and no active investigation. It logs an operator confirmation, not an
  independently verified application recovery or automatic remediation.
  This API is deliberately unavailable in the restricted numeric profile and
  public demo. UI exposure is a separate change.
