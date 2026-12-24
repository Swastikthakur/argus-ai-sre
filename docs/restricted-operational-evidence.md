# Restricted operational evidence

Read-only, on-demand local analytics over already accepted restricted
CloudWatch numeric inventory. This does not perform AWS queries, alter
collector cadence, call an AI model, persist derived data, establish
dependency edges, or infer business impact or service health.

## API

`GET /v1/monitor/evidence/{resource}?hours=24` accepts an anonymous
resource alias already permitted in restricted metrics, a 1–168 hour
lookback, and the existing authorized workspace bearer identity.
It is disabled in public/generic profiles and connector-role tokens do
not have read access. The query projects timestamp and approved payload,
scoped to the authenticated workspace, numeric inventory, namespace,
resource and effective retention window. It returns no internal IDs,
source account/resource names or arbitrary payload fields. If disconnected,
no observations are returned. It does not change retention or permissions.

The response contains:

- Effective window and timestamp/age of the latest **valid** observation.
  A recent observation is evidence of collection, not healthy service.
- Observed snapshot counts and occupied UTC-hour buckets versus the
  possible hour buckets in the effective window. This is time coverage,
  not a measurement of expected polls; expected cadence is not asserted
  by stored inventory alone. Partial boundary hours are included in
  descriptive coverage and explicitly marked in history.
- Per allowlisted metric, latest valid snapshot value (null if that
  snapshot lacked the metric), last available numeric value and its
  timestamp/age, missing snapshot count, hourly sample count/median/
  minimum/maximum. Null and zero are distinct.
- Descriptive comparison of median hourly values across earlier/later
  halves of the window, only with at least four complete hourly buckets
  in each half, each with at least two numeric samples. No extrapolation,
  invented values, regression or significance claim.
- Robust deviation *candidate* for the most recent eligible completed
  hour, if its end is no more than two hours old: compare its median with
  up to the preceding 48 hours of eligible hourly medians. Require
  at least 12 baseline hours spanning at least 18 hours with at least
  50% occupied eligible-hour coverage from first baseline hour to
  reference. Score = 0.6745 × (reference − median) / MAD; absolute
  score ≥3.5 is outside the observed band. Zero dispersion, sparse or
  old data, malformed/conflicting/truncated input yield **unknown**,
  not a healthy classification. This nonseasonal descriptive comparison
  cannot detect all failures or account for time-of-day/load changes.
  Existing restricted mode disables persistent SLO policies; no new
  owner-set KPI thresholds have been invented.

Duplicate identical payloads at the same observation time count once.
Conflicting payloads at the same time are excluded and comparison status
is unknown; mixed resource types on one alias refuse all metric analysis.
Malformed nonfinite/negative/out-of-schema values never enter summaries.
No eligible resource evidence is returned for missing aliases, rather
than fabricating resources.

## Compute and cost bounds

One request scans **at most 2,049 selected rows** (including truncation
sentinel), computes from at most 2,048 snapshots, and returns at most 169
hourly buckets per allowed metric (up to six metrics for one resource).
A truncated scan exposes the cap and comparisons become unknown. At most
three read SELECTs in the synthetic fixture, with no write/audit activity
from this analytics function. The endpoint's existing authentication and
rate-limit mechanisms may separately write their normal security records.
No scheduled refresh, AWS bill, remote inference, new database table or
index migration is required by this path. Existing DB indexes and retention
apply; row limit bounds selected rows and application work, not the
database planner's total scanned rows. Production query latency and
optional composite index need review under actual approved local volume
before a high-frequency dashboard rollout. Fetch only when user selects
an alias or refreshes the evidence view, not a fanout to all resources
on every dashboard tick.

Synthetic regressions exercise exact tenant/source/alias/time isolation,
retention/disconnect, unknown versus zero, invalid/nonfinite rows,
conflicting observations/types, sparse and flat baseline, outlier candidate,
truncation/query cap and real local JWT-authenticated API access.
