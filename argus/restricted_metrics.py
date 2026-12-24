"""Fresh-install restricted numeric telemetry profile; no derived persistence."""

from __future__ import annotations

import argparse
import os
import re

from fastapi import HTTPException
from sqlalchemy import delete, func, select, update

from argus import db
from argus.security_models import RetentionPolicy

# One-day safety margin. Physical erasure while an offline device sleeps requires operator action.
RETENTION_DAYS = 29
NAMESPACE = "metrics-pilot"
RESOURCE_ALIASES = tuple(f"resource-{i:02d}" for i in range(1, 31))
RESOURCE = re.compile(r"(?:" + "|".join(RESOURCE_ALIASES) + r")$")
ALARM = re.compile(r"alarm-(?:0[1-9]|[12][0-9]|30)$")
DIGEST = re.compile(r"[0-9a-f]{64}$")
CONNECTOR_NAME = "metrics-collector"
CONNECTOR_PATH = re.compile(r"/v1/infrastructure/connectors/[0-9a-f-]{36}/(?:rotate|revoke)$")
INVITE_PATH = re.compile(r"/v1/enterprise/organizations/[0-9a-f-]{36}/invitations$")
REVOKE_MEMBER_PATH = re.compile(r"/v1/enterprise/organizations/[0-9a-f-]{36}/(?:members|invitations)/[0-9a-f-]{36}$")
MEMBER_ROLES = {"viewer", "operator"}
HEALTH = {"healthy", "degraded", "disabled"}
MAX_SERVICES = 20


def enabled():
    return os.getenv("ARGUS_RESTRICTED_METRICS_ONLY") == "1"


def days_for(session, tenant):
    row = session.get(RetentionPolicy, tenant)
    return min(row.raw_signal_days if row else RETENTION_DAYS, RETENTION_DAYS)


def cutoff(session, tenant, now=None):
    return (db.now() if now is None else now) - days_for(session, tenant) * 86400


def validate_batch(batch):
    from argus.aws_metrics import validate_cloudwatch

    for row in batch.signals:
        if (
            row.source != "cloudwatch"
            or row.kind not in {"inventory", "window", "alert"}
            or row.namespace != NAMESPACE
            or not RESOURCE.fullmatch(row.service)
            or not DIGEST.fullmatch(row.external_id)
            or not validate_cloudwatch(row.kind, row.payload, ALARM)
        ):
            raise HTTPException(
                422, "Restricted profile accepts only approved numeric CloudWatch fields and anonymous aliases"
            )


def safe_audit_payload(payload):
    allowed = {"accepted", "duplicates", "count", "raw_signal_days", "revoked"}
    return {k: v for k, v in payload.items() if k in allowed and type(v) is int and 0 <= v <= 1_000_000_000}


def allow_route(method, path):
    if method in {"GET", "HEAD", "OPTIONS"}:
        return True
    if method == "DELETE":
        return bool(REVOKE_MEMBER_PATH.fullmatch(path))
    if method != "POST":
        return False
    return path in {
        "/v1/auth/browser/exchange",
        "/v1/enterprise/organizations",
        "/v1/enterprise/invitations/accept",
        "/v1/infrastructure/connectors",
        "/v1/infrastructure/heartbeat",
        "/v1/monitor/ingest",
        "/v1/security/retention",
    } or bool(CONNECTOR_PATH.fullmatch(path) or INVITE_PATH.fullmatch(path))


def validate_heartbeat(integrations, discovered_services):
    if (
        set(integrations) != {"cloudwatch", "ingest"}
        or not all(value in HEALTH for value in integrations.values())
        or type(discovered_services) is not int
        or not 0 <= discovered_services <= MAX_SERVICES
    ):
        raise HTTPException(422, "Restricted heartbeat accepts CloudWatch and ingest health only")


def lock_active_workspace(session, tenant):
    workspace = session.get(db.Workspace, tenant, with_for_update=True)
    if workspace is None or workspace.emergency or disconnected(session, tenant):
        raise HTTPException(403, "Restricted workspace disconnected or paused")
    return workspace


def active_connector(session, tenant, authorization):
    from argus.connector_models import ManagedConnector
    from argus.safety import digest

    if not isinstance(authorization, str) or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Managed connector bearer required")
    key = digest(authorization[7:])
    row = session.scalar(
        select(ManagedConnector)
        .where(ManagedConnector.tenant == tenant, ManagedConnector.token_digest == key)
        .with_for_update()
    )
    token = session.get(db.AccessToken, key, with_for_update=True)
    if (
        row is None
        or token is None
        or token.role != "connector"
        or token.tenant != tenant
        or token.revoked
        or token.expires <= db.now()
    ):
        raise HTTPException(401, "Active managed connector required")
    return row


def assert_clean():
    """Reject switching a populated generic deployment to this profile."""
    if not enabled():
        return
    if os.getenv("ARGUS_PRODUCTION") != "1" or os.getenv("ARGUS_PUBLIC_DEMO") != "0":
        raise RuntimeError("Restricted metrics require a dedicated private production deployment")
    if os.getenv("ARGUS_PROVIDER", "deterministic") != "deterministic" or any(
        os.getenv(k)
        for k in (
            "ARGUS_LLM_API_KEY",
            "ARGUS_LLM_BASE_URL",
            "ARGUS_LOCAL_MODEL_RELAY_TOKEN",
            "ARGUS_AUDIT_HEAD_ENDPOINT",
            "ARGUS_AUDIT_HEAD_TOKEN",
        )
    ):
        raise RuntimeError("Restricted metrics prohibit model providers and outbound audit destinations")
    from argus.connector_models import ManagedConnector
    from argus.declared_topology_models import DeclaredTopology
    from argus.enterprise_models import Organization, OrganizationWorkspace, OrganizationMember, OrganizationInvitation
    from argus.remediation_models import StagingAction, StagingTarget
    from argus.recovery_models import RecoveryReviewPolicy, RecoveryTrial
    from argus.business_context_models import BusinessContext

    disallowed = (
        db.Fault,
        db.Span,
        db.Incident,
        db.Alert,
        db.Investigation,
        db.Approval,
        db.Remediation,
        db.Deployment,
        db.Runbook,
        db.Order,
        db.Job,
        db.EvidenceRecord,
        db.HypothesisRecord,
        db.Postmortem,
        db.IncidentMemory,
        db.MonitoredService,
        db.SLOPolicy,
        db.ExternalAlert,
        db.ExternalAlertCursor,
        DeclaredTopology,
        StagingAction,
        StagingTarget,
        RecoveryTrial,
        RecoveryReviewPolicy,
        BusinessContext,
    )
    with db.Session() as s:
        orgs = list(s.scalars(select(Organization).limit(2)))
        links = list(s.scalars(select(OrganizationWorkspace).limit(2)))
        if (
            len(orgs) > 1
            or len(links) > 1
            or any(o.name != "Restricted monitoring" for o in orgs)
            or any(link.environment != "production" for link in links)
        ):
            raise RuntimeError("Restricted profile requires a single generic production organization")
        if s.scalar(
            select(OrganizationMember.id).where(~OrganizationMember.role.in_(MEMBER_ROLES | {"owner"})).limit(1)
        ) or s.scalar(select(OrganizationInvitation.id).where(~OrganizationInvitation.role.in_(MEMBER_ROLES)).limit(1)):
            raise RuntimeError("Restricted profile contains incompatible membership roles")
        if any(s.scalar(select(model).limit(1)) is not None for model in disallowed):
            raise RuntimeError(
                "Restricted profile requires fresh dedicated storage; existing derived data is not deleted"
            )
        for row in s.scalars(select(ManagedConnector)):
            if row.name != CONNECTOR_NAME or row.environment != NAMESPACE:
                raise RuntimeError("Restricted profile found incompatible connector metadata")
            if row.last_seen is not None:
                try:
                    validate_heartbeat(row.integrations, row.discovered_services)
                except HTTPException:
                    raise RuntimeError("Restricted profile found incompatible heartbeat metadata") from None
        from argus.production import Signal, Batch

        for row in s.scalars(select(db.ExternalSignal).execution_options(yield_per=200)):
            fixture = Signal.model_construct(
                source=row.source,
                kind=row.kind,
                namespace=row.namespace,
                service=row.service,
                external_id=row.external_id,
                observed=row.observed,
                payload=row.payload,
            )
            try:
                validate_batch(Batch.model_construct(signals=[fixture]))
            except HTTPException:
                raise RuntimeError(
                    "Restricted profile found incompatible existing telemetry; no data deleted"
                ) from None
        if any(
            x.payload != safe_audit_payload(x.payload)
            for x in s.scalars(select(db.Audit).execution_options(yield_per=200))
        ):
            raise RuntimeError("Restricted profile requires fresh audit chain without customer-bearing fields")


def disconnected(session, tenant):
    policy = session.get(RetentionPolicy, tenant)
    return policy is not None and policy.raw_signal_days == 0


def disconnect(tenant, *, confirm=False):
    """Local operator-only immediate logical erasure; default preview read-only."""
    if not enabled():
        raise RuntimeError("Disconnect is available only in restricted metrics mode")
    assert_clean()
    with db.Session() as s:
        from argus.enterprise_models import (
            Organization,
            OrganizationWorkspace,
            OrganizationMember,
            OrganizationInvitation,
        )

        link = s.get(OrganizationWorkspace, tenant)
        if link:
            # Match invitation/acceptance lock order: organization before workspace.
            s.scalar(select(Organization.id).where(Organization.id == link.organization_id).with_for_update())
        workspace = s.scalar(select(db.Workspace).where(db.Workspace.id == tenant).with_for_update())
        if workspace is None:
            raise ValueError("Workspace not found")
        count = s.scalar(select(func.count()).select_from(db.ExternalSignal).where(db.ExternalSignal.tenant == tenant))
        if not confirm:
            return {"signals": count, "disconnected": disconnected(s, tenant), "changed": False}
        policy = s.get(RetentionPolicy, tenant)
        if policy is None:
            s.add(RetentionPolicy(tenant=tenant, raw_signal_days=0))
        else:
            policy.raw_signal_days = 0
            policy.updated = db.now()
        workspace.emergency = True
        from argus.connector_models import ManagedConnector

        if link:
            # Revocation is scoped to the single restricted organization. Owners retain access to the count-only audit.
            s.execute(
                delete(OrganizationInvitation).where(OrganizationInvitation.organization_id == link.organization_id)
            )
            s.execute(
                delete(OrganizationMember).where(
                    OrganizationMember.organization_id == link.organization_id, OrganizationMember.role != "owner"
                )
            )
        s.execute(delete(ManagedConnector).where(ManagedConnector.tenant == tenant))
        revoked = s.execute(
            update(db.AccessToken)
            .where(
                db.AccessToken.tenant == tenant, db.AccessToken.role == "connector", db.AccessToken.revoked.is_(False)
            )
            .values(revoked=True)
        ).rowcount
        s.execute(delete(db.ExternalSignal).where(db.ExternalSignal.tenant == tenant))
        db.record_audit(s, tenant, "security.restricted_metrics_disconnected", count=count, revoked=revoked)
        s.commit()
        return {"signals_removed": count, "revoked_connectors": revoked, "disconnected": True, "changed": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--confirm", help="Exact workspace ID to approve immediate irreversible logical erasure")
    args = parser.parse_args()
    if args.confirm is not None and args.confirm != args.workspace:
        parser.error("Confirmation must exactly match workspace ID")
    print(disconnect(args.workspace, confirm=args.confirm is not None))


if __name__ == "__main__":
    main()
