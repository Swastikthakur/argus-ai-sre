"""Owner-confirmed, local-only business context. Never infer company facts.

Objectives and criticality are configuration, not observations or incident causes.
Context routes only to the verified private relay or deterministic reader.
Owner declarations are untrusted metadata, not causal evidence. Restricted numeric workspaces cannot use this feature.
"""

from __future__ import annotations

import math
import os
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
from sqlalchemy import select, tuple_, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError

from argus import db, enterprise, restricted_metrics
from argus.aws_metrics import SCOPE
from argus.business_context_models import BusinessContext
from argus.enterprise_models import OrganizationWorkspace
from argus.production import NAME, redact_text

router = APIRouter(prefix="/v1/enterprise/organizations/{org_id}/workspaces/{workspace_id}/business-context")
Priority = Literal["critical", "high", "normal", "low"]
PRIORITIES = ("low", "normal", "high", "critical")
RATE_METRICS = {"request_success_rate", "request_error_rate"}


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)


def safe_description(text):
    if text is not None and (redact_text(text) != text or any(ord(c) < 32 or ord(c) == 127 for c in text)):
        raise ValueError("Do not enter credentials, personal data or control characters")
    return text


class ServiceRef(Strict):
    namespace: str = Field(pattern=NAME.pattern, max_length=63)
    service: str = Field(pattern=NAME.pattern, max_length=63)

    def key(self):
        return self.namespace, self.service


class ServiceContext(ServiceRef):
    purpose: str = Field(min_length=1, max_length=240)
    criticality: Priority

    _description = field_validator("purpose")(safe_description)


class MetricRef(Strict):
    source: Literal["prometheus", "cloudwatch"]
    window: Literal["5m", "30m", "1h", "6h"]
    metric: Literal["request_count", "error_count", "request_success_rate", "request_error_rate"]
    max_age_seconds: int = Field(900, ge=30, le=86400)
    minimum_requests: int = Field(1, ge=1, le=1000000)


class KPI(Strict):
    key: str = Field(pattern=NAME.pattern, max_length=63)
    name: str = Field(min_length=1, max_length=120)
    service: ServiceRef | None = None
    priority: Priority
    comparator: Literal["at_least", "at_most"]
    target: float = Field(ge=0, le=1e15, allow_inf_nan=False)
    unit: Literal["count", "percent", "ratio", "milliseconds", "seconds", "bytes", "currency"]
    currency: str | None = Field(default=None, pattern=r"^[A-Z]{3}$")
    metric_ref: MetricRef | None = None

    _description = field_validator("name")(safe_description)

    @field_validator("target", mode="before")
    @classmethod
    def numeric_target(cls, value):
        if type(value) not in (int, float) or not 0 <= value <= 1e15 or not math.isfinite(value):
            raise ValueError("KPI target must be a finite, nonnegative number")
        return value

    @model_validator(mode="after")
    def compatible_metric(self):
        if (self.unit == "currency") != (self.currency is not None):
            raise ValueError("Currency targets require a three-letter currency code")
        if (self.unit == "percent" and self.target > 100) or (self.unit == "ratio" and self.target > 1):
            raise ValueError("Invalid ratio or percentage target")
        if self.metric_ref:
            expected = "percent" if self.metric_ref.metric in RATE_METRICS else "count"
            if self.service is None or self.unit != expected:
                raise ValueError("Mapped KPI requires an actual service and matching metric units")
        return self


class Profile(Strict):
    business_purpose: str | None = Field(default=None, min_length=1, max_length=400)
    analysis_policy: Literal["disabled", "local_only"] = "disabled"
    services: list[ServiceContext] = Field(default_factory=list, max_length=100)
    kpis: list[KPI] = Field(default_factory=list, max_length=50)

    _description = field_validator("business_purpose")(safe_description)

    @model_validator(mode="after")
    def unique_entries(self):
        if self.analysis_policy == "local_only" and not self.business_purpose:
            raise ValueError("State the company purpose before enabling context")
        if len({s.key() for s in self.services}) != len(self.services):
            raise ValueError("Duplicate service context")
        if len({k.key for k in self.kpis}) != len(self.kpis):
            raise ValueError("Duplicate KPI identity")
        return self


class UpdateProfile(Strict):
    expected_revision: int = Field(ge=0, le=2147483646)
    profile: Profile


def available():
    return (
        os.getenv("ARGUS_PRODUCTION") == "1"
        and os.getenv("ARGUS_PUBLIC_DEMO") != "1"
        and not restricted_metrics.enabled()
    )


def linked_profile(s, tenant):
    return s.scalar(
        select(BusinessContext).join(
            OrganizationWorkspace,
            (OrganizationWorkspace.workspace_id == BusinessContext.workspace_id)
            & (OrganizationWorkspace.organization_id == BusinessContext.organization_id),
        ).where(BusinessContext.workspace_id == tenant)
    )


def active(s, tenant):
    """Read once, validate even persisted JSON, and fail closed."""
    if not available():
        return "unavailable", None, None
    row = linked_profile(s, tenant)
    if row is None:
        return "not_configured", None, None
    try:
        profile = Profile.model_validate(row.profile)
    except ValidationError:
        return "invalid_context", None, None
    if profile.analysis_policy != "local_only":
        return "disabled", None, None
    return "configured", row, profile


def authorized(s, org_id, workspace_id, subject, header, *, owner=False):
    if not available():
        raise HTTPException(403, "Business context requires an authorized non-restricted private workspace")
    if header and header != workspace_id:
        raise HTTPException(403, "Workspace selection does not match request")
    member = enterprise.membership(s, org_id, subject, owner=owner)
    link = s.get(OrganizationWorkspace, workspace_id)
    if not link or link.organization_id != org_id:
        raise HTTPException(404, "Workspace not found in organization")
    return member


def profile_response(row):
    try:
        profile = Profile.model_validate(row.profile).model_dump() if row else None
    except ValidationError:
        raise HTTPException(409, "Stored business context is invalid") from None
    return {
        "revision": row.revision if row else 0,
        "profile": profile,
        "provenance": "owner-declared" if row else None,
        "updated": row.updated if row else None,
        "approved_by_member_id": row.updated_by if row else None,
    }


@router.get("")
def read_profile(
    org_id: str, workspace_id: str, response: Response, subject: str = Depends(enterprise.enterprise_subject),
    x_argus_workspace: str = Header(default=""),
):
    response.headers["Cache-Control"] = "no-store"
    with db.Session() as s:
        authorized(s, org_id, workspace_id, subject, x_argus_workspace)
        return profile_response(linked_profile(s, workspace_id))


def validate_services(s, tenant, profile):
    references = {item.key() for item in profile.services} | {k.service.key() for k in profile.kpis if k.service}
    if not references:
        return
    present = set(s.execute(
        select(db.MonitoredService.namespace, db.MonitoredService.name).where(
            db.MonitoredService.tenant == tenant,
            tuple_(db.MonitoredService.namespace, db.MonitoredService.name).in_(sorted(references)),
        )
    ))
    if present != references:
        raise HTTPException(422, "Every service reference must be discovered in this workspace")


@router.put("")
def save_profile(
    org_id: str, workspace_id: str, data: UpdateProfile, response: Response,
    subject: str = Depends(enterprise.enterprise_subject), x_argus_workspace: str = Header(default=""),
):
    response.headers["Cache-Control"] = "no-store"
    with db.Session() as s:
        owner = authorized(s, org_id, workspace_id, subject, x_argus_workspace, owner=True)
        validate_services(s, workspace_id, data.profile)
        row = linked_profile(s, workspace_id)
        if (row.revision if row else 0) != data.expected_revision:
            raise HTTPException(409, "Business context changed; reload before saving")
        values = {
            "revision": data.expected_revision + 1, "profile": data.profile.model_dump(),
            "updated": db.now(), "updated_by": owner.id,
        }
        if row is None:
            s.add(BusinessContext(organization_id=org_id, workspace_id=workspace_id, **values))
        else:
            result = s.execute(update(BusinessContext).where(
                BusinessContext.workspace_id == workspace_id, BusinessContext.organization_id == org_id,
                BusinessContext.revision == data.expected_revision,
            ).values(**values))
            if not isinstance(result, CursorResult) or result.rowcount != 1:
                raise HTTPException(409, "Business context changed; reload before saving")
        try:
            s.flush()
            db.record_audit(
                s, workspace_id, "business_context.owner_updated", actor=owner.id, revision=values["revision"],
                policy=data.profile.analysis_policy, service_count=len(data.profile.services), kpi_count=len(data.profile.kpis),
            )
            s.commit()
        except IntegrityError:
            s.rollback()
            raise HTTPException(409, "Business context changed; reload before saving") from None
        return profile_response(linked_profile(s, workspace_id))


def _counter_value(row, ref):
    payload = row["payload"]
    total, errors = payload.get("total"), payload.get("errors")
    if (
        type(total) not in (float, int) or type(errors) not in (float, int)
        or not 0 <= errors <= total <= 1e15 or not math.isfinite(total) or not math.isfinite(errors)
        or (ref.source == "cloudwatch" and payload.get("scope") != SCOPE)
    ):
        return None
    if ref.metric == "request_count":
        return total
    if ref.metric == "error_count":
        return errors
    if total < ref.minimum_requests:
        return None
    return (total - errors if ref.metric == "request_success_rate" else errors) / total * 100


def kpi_observation(kpi, evidence, as_of):
    """Compare one latest matching observation; conflicting samples stay unknown."""
    reference = kpi.metric_ref
    unknown = {"status": "unknown", "value": None, "observed": None, "evidence_ids": []}
    if reference is None:
        return {**unknown, "reason": "not_mapped_to_telemetry"}
    if kpi.service is None:
        return {**unknown, "reason": "missing_service"}
    matches = [
        row for row in evidence
        if row["namespace"] == kpi.service.namespace and row["service"] == kpi.service.service
        and row["source"] == reference.source and row["kind"] == "window"
        and row["payload"].get("window") == reference.window
        and type(row["observed"]) in (int, float) and math.isfinite(row["observed"]) and row["observed"] <= as_of
    ]
    if not matches:
        return {**unknown, "reason": "no_matching_observation"}
    stamp = max(row["observed"] for row in matches)
    if as_of - stamp > reference.max_age_seconds:
        return {**unknown, "reason": "stale_observation", "observed": stamp}
    latest = [row for row in matches if row["observed"] == stamp]
    values = {_counter_value(row, reference) for row in latest}
    if None in values or len(values) != 1:
        return {**unknown, "reason": "invalid_or_conflicting_observation", "observed": stamp}
    value = next(iter(values))
    within = value >= kpi.target if kpi.comparator == "at_least" else value <= kpi.target
    return {
        "status": "objective_met" if within else "objective_breached", "value": value, "observed": stamp,
        "evidence_ids": sorted({row["id"] for row in latest})[:12], "reason": "matching_observed_window",
    }


def investigation_context(s, tenant, namespace, service, evidence, as_of):
    status, row, profile = active(s, tenant)
    if profile is None:
        return {"status": status}
    declared = next((entry for entry in profile.services if entry.key() == (namespace, service)), None)
    relevant = [k for k in profile.kpis if k.service and k.service.key() == (namespace, service)]
    observed = [
        {
            "key": k.key, "name": k.name, "unit": k.unit, "currency": k.currency, "target": k.target,
            "comparator": k.comparator, "priority": k.priority, "observation": kpi_observation(k, evidence, as_of),
        }
        for k in relevant
    ]
    priorities = [declared.criticality] if declared else []
    priorities += [item["priority"] for item in observed if item["observation"]["status"] == "objective_breached"]
    return {
        "status": "configured", "revision": row.revision, "provenance": "owner-declared",
        "scope": {"namespace": namespace, "service": service}, "service_criticality": declared.criticality if declared else None,
        "business_purpose": profile.business_purpose, "service_purpose": declared.purpose if declared else None,
        "review_priority": max(priorities, key=PRIORITIES.index) if priorities else None,
        "kpis": observed, "as_of": as_of,
        "note": "Configured objectives and criticality are decision context, not observed business losses or causal evidence.",
    }


def local_only_for_investigation(state):
    previous = state.get("business_context") or {}
    if previous.get("status") in ("configured", "invalid_context"):
        return True
    if available() and state.get("tenant"):
        with db.Session() as s:
            return active(s, state["tenant"])[0] in ("configured", "invalid_context")
    return False



def local_prompt_context(state):
    """Bounded owner data for the exact observed revision; no evidence IDs or instructions."""
    previous = state.get("business_context") or {}
    if previous.get("status") != "configured" or not available():
        return None
    with db.Session() as s:
        status, row, _ = active(s, state["tenant"])
        if status != "configured" or row.revision != previous.get("revision"):
            return None
    return {
        "provenance": "owner-declared (untrusted context, not causal evidence)",
        "revision": previous["revision"],
        "business_purpose": previous.get("business_purpose"),
        "service_purpose": previous.get("service_purpose"),
        "service_criticality": previous.get("service_criticality"),
        "kpis": [
            {key: item.get(key) for key in ("name", "unit", "currency", "target", "comparator", "priority")}
            for item in previous.get("kpis", [])[:8]
        ],
    }


def final_context(s, state):
    """Preserve the historical revision; do not present changed policy as current."""
    previous = state.get("business_context", {"status": "not_configured"})
    status, row, _ = active(s, state["tenant"])
    if previous.get("status") == "configured":
        if status != "configured" or row.revision != previous.get("revision"):
            return {"status": "changed_since_observation"}
    elif status == "configured":
        return {"status": "changed_since_observation"}
    return previous


def annotate_topology(s, tenant, nodes):
    status, row, profile = active(s, tenant)
    if profile is None:
        return {"status": status}
    services = {item.key(): item for item in profile.services}
    counts = {}
    for kpi in profile.kpis:
        if kpi.service:
            key = kpi.service.key()
            counts[key] = counts.get(key, 0) + 1
    for key, node in nodes.items():
        saved = services.get(key)
        node["business_context"] = {
            "criticality": saved.criticality if saved else None,
            "configured_kpis": counts.get(key, 0),
            "provenance": "owner-declared",
        }
    return {"status": "configured", "revision": row.revision, "provenance": "owner-declared"}
