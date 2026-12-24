"""Read-only descriptive evidence from restricted numeric inventory snapshots.

No persistence, AWS queries, model calls, thresholds, or health/causal claims.
"""

from __future__ import annotations

from collections import defaultdict
from math import ceil, floor, isfinite
import os
from statistics import median
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import select

from argus import db, restricted_metrics as rm
from argus.aws_metrics import METRICS, validate_cloudwatch
from argus.safety import actor

router = APIRouter(prefix="/v1/monitor", tags=["monitor"])
HOUR = 3600
MAX_HOURS = 168
MAX_ROWS = 2048
MIN_BASELINE_HOURS = 12
BASELINE_WINDOW_HOURS = 48
MIN_BASELINE_SPAN = 18
ROBUST_OUTLIER_SCORE = 3.5

NOTE = (
    "Stored numeric observations only. Coverage is occupied time buckets, not expected poll accuracy. "
    "Historical comparisons are descriptive, not service health, causal diagnosis or SLA evidence."
)


def _occupied_bucket_count(start, end):
    # A requested half-open interval includes its partial UTC-hour buckets.
    return max(0, ceil(end / HOUR) - floor(start / HOUR))


def _coverage(points, start, end):
    return {
        "observed_snapshots": len(points),
        "occupied_hours": len({floor(t / HOUR) for t in points}),
        "possible_hour_buckets": _occupied_bucket_count(start, end),
    }


def _hourly(points, start, end):
    grouped = defaultdict(list)
    for t, value in points.items():
        grouped[floor(t / HOUR) * HOUR].append(value)
    return [
        {
            "hour_start": hour,
            "samples": len(values),
            "median": median(values),
            "minimum": min(values),
            "maximum": max(values),
            "complete_hour": hour >= start and hour + HOUR <= end,
        }
        for hour, values in sorted(grouped.items())
    ]


def _eligible_hours(history):
    return [row for row in history if row["complete_hour"] and row["samples"] >= 2]


def _trend(history, start, end, complete):
    if not complete:
        return {"status": "unknown", "reason": "incomplete_scan"}
    midpoint = (start + end) / 2
    rows = _eligible_hours(history)
    early = [row["median"] for row in rows if row["hour_start"] + HOUR <= midpoint]
    late = [row["median"] for row in rows if row["hour_start"] >= midpoint]
    if len(early) < 4 or len(late) < 4:
        return {"status": "unknown", "reason": "insufficient_hourly_observations"}
    first, last = median(early), median(late)
    return {
        "status": "descriptive",
        "earlier_hour_median": first,
        "later_hour_median": last,
        "difference": last - first,
        "earlier_hours": len(early),
        "later_hours": len(late),
    }


def _baseline(history, end, complete):
    if not complete:
        return {"status": "unknown", "reason": "incomplete_scan"}
    rows = _eligible_hours(history)
    if not rows or end - (rows[-1]["hour_start"] + HOUR) > 2 * HOUR:
        return {"status": "unknown", "reason": "no_recent_completed_hour"}
    reference = rows[-1]
    boundary = reference["hour_start"]
    cutoff = boundary - BASELINE_WINDOW_HOURS * HOUR
    baseline = [row for row in rows[:-1] if row["hour_start"] >= cutoff]
    # Require an adequately distributed, recent comparison set. Missing
    # hours are never backfilled, and a low/flat MAD is not an alert.
    if (
        len(baseline) < MIN_BASELINE_HOURS
        or boundary - baseline[0]["hour_start"] < MIN_BASELINE_SPAN * HOUR
        or len(baseline) * 2 < (boundary - baseline[0]["hour_start"]) / HOUR
    ):
        return {"status": "unknown", "reason": "insufficient_recent_baseline"}
    values = [row["median"] for row in baseline]
    center = median(values)
    mad = median(abs(v - center) for v in values)
    if mad <= 0:
        return {"status": "unknown", "reason": "zero_baseline_dispersion", "baseline_hours": len(values)}
    score = 0.6745 * (reference["median"] - center) / mad
    if not isfinite(score):
        return {"status": "unknown", "reason": "unstable_baseline_dispersion"}
    return {
        "status": "outside_observed_band" if abs(score) >= ROBUST_OUTLIER_SCORE else "within_observed_band",
        "reference_hour": reference["hour_start"],
        "reference_median": reference["median"],
        "baseline_hours": len(values),
        "baseline_median": center,
        "baseline_mad": mad,
        "robust_score": score,
        "comparison": "hourly_median_vs_recent_baseline_nonseasonal",
    }


def summarize(rows, *, resource: str, start: float, end: float, truncated: bool = False) -> dict[str, Any]:
    """Rows are projected timestamp/payload pairs, not raw identifiers.

    Reject malformed/ambiguous observations even if a legacy row predates
    validation. Timestamp collisions with conflicting payloads are unknown.
    """
    snapshots: dict[float, dict[str, Any]] = {}
    conflicts = set()
    invalid = 0
    for observed, payload in rows:
        if (
            type(observed) not in (int, float)
            or not isfinite(observed)
            or not start <= observed < end
            or not isinstance(payload, dict)
            or not validate_cloudwatch("inventory", payload, rm.ALARM)
        ):
            invalid += 1
            continue
        if observed in snapshots and snapshots[observed] != payload:
            conflicts.add(observed)
        else:
            snapshots[observed] = payload
    for observed in conflicts:
        snapshots.pop(observed, None)

    kinds = {p["resource_type"] for p in snapshots.values()}
    latest = max(snapshots, default=None)
    report: dict[str, Any] = {
        "resource": resource,
        "window_start": start,
        "window_end": end,
        "latest_valid_snapshot_at": latest,
        "latest_valid_snapshot_age_seconds": None if latest is None else max(0, end - latest),
        "coverage": _coverage(snapshots, start, end),
        "scan_truncated": truncated,
        "invalid_rows": invalid,
        "conflicting_timestamps": len(conflicts),
        "resource_type": next(iter(kinds)) if len(kinds) == 1 else None,
        "status": "observed" if len(kinds) == 1 else "unknown",
        "reason": ("conflicting_resource_types" if len(kinds) > 1 else "no_valid_observations" if not kinds else None),
        "note": NOTE,
        "metrics": {},
    }
    if len(kinds) != 1 or latest is None:
        return report
    kind = next(iter(kinds))
    complete = not truncated and not invalid and not conflicts
    for name in METRICS[kind]:
        points = {t: p["metrics"][name] for t, p in snapshots.items() if name in p["metrics"]}
        last = max(points, default=None)
        history = _hourly(points, start, end)
        report["metrics"][name] = {
            "latest_valid_snapshot_value": snapshots[latest]["metrics"].get(name),
            "last_numeric_at": last,
            "last_numeric_value": points[last] if last is not None else None,
            "last_numeric_age_seconds": None if last is None else max(0, end - last),
            "coverage": _coverage(points, start, end),
            "missing_snapshots": len(snapshots) - len(points),
            "hourly_history": history,
            "trend": _trend(history, start, end, complete),
            "baseline": _baseline(history, end, complete),
        }
    return report


def evidence(tenant: str, resource: str, hours: int, *, now=None):
    if not rm.enabled() or os.getenv("ARGUS_PRODUCTION") != "1" or os.getenv("ARGUS_PUBLIC_DEMO") == "1":
        raise HTTPException(403, "Operational evidence requires restricted metrics mode")
    if not rm.RESOURCE.fullmatch(resource) or type(hours) is not int or not 1 <= hours <= MAX_HOURS:
        raise HTTPException(422, "Invalid resource or lookback")
    end = db.now() if now is None else now
    if type(end) not in (int, float) or not isfinite(end):
        raise ValueError("Invalid evidence time")
    with db.Session() as s:
        start = max(end - hours * HOUR, rm.cutoff(s, tenant, end))
        if rm.disconnected(s, tenant):
            return summarize([], resource=resource, start=end, end=end)
        signal = db.ExternalSignal
        rows = s.execute(
            select(signal.observed, signal.payload)
            .where(
                signal.tenant == tenant,
                signal.source == "cloudwatch",
                signal.kind == "inventory",
                signal.namespace == rm.NAMESPACE,
                signal.service == resource,
                signal.observed >= start,
                signal.observed < end,
            )
            .order_by(signal.observed.desc(), signal.id.desc())
            .limit(MAX_ROWS + 1)
        ).all()
    # Bound Python work and output even if a malformed source was too chatty.
    return summarize(rows[:MAX_ROWS], resource=resource, start=start, end=end, truncated=len(rows) > MAX_ROWS)


@router.get("/evidence/{resource}")
def resource_evidence(
    response: Response, resource: str, hours: int = Query(24, ge=1, le=MAX_HOURS), tenant=Depends(actor)
):
    response.headers["Cache-Control"] = "no-store"
    return evidence(tenant, resource, hours)
