"""Self-hosted organization provisioning, workspace management and invitations."""

from __future__ import annotations

import os
import secrets
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, update, text
from sqlalchemy.exc import IntegrityError

from argus import db, identity, restricted_metrics
from argus.enterprise_models import (
    Organization,
    OrganizationInvitation,
    OrganizationMember,
    OrganizationWorkspace,
)
from argus.safety import digest

router = APIRouter(prefix="/v1/enterprise", tags=["enterprise"])
Environment = Literal["development", "staging", "production"]
MemberRole = Literal["operator", "approver", "viewer"]


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class OrganizationInput(Input):
    name: str = Field(min_length=1, max_length=120)
    workspace_name: str = Field(min_length=1, max_length=120)
    environment: Environment


class WorkspaceInput(Input):
    name: str = Field(min_length=1, max_length=120)
    environment: Environment


class WorkspaceUpdate(Input):
    # Classifying a production deployment as staging is a security-sensitive
    # operation. Create a separately scoped workspace instead.
    name: str = Field(min_length=1, max_length=120)


class InviteInput(Input):
    subject: str = Field(min_length=1, max_length=255)
    role: MemberRole


class AcceptInput(Input):
    token: str = Field(min_length=32, max_length=128)


def enterprise_subject(authorization: str = Header(default="")) -> str:
    if os.getenv("ARGUS_PRODUCTION") != "1" or os.getenv("ARGUS_PUBLIC_DEMO") == "1":
        raise HTTPException(403, "Enterprise onboarding requires a self-hosted production instance")
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "OIDC bearer token required")
    return identity.verified_subject(authorization[7:])


def membership(s, org_id, subject, owner=False):
    member = s.scalar(
        select(OrganizationMember).where(
            OrganizationMember.organization_id == org_id,
            OrganizationMember.subject == subject,
        )
    )
    if not member or (owner and member.role != "owner"):
        raise HTTPException(403, "Organization owner required" if owner else "Organization member required")
    return member


def lock_organization(s, org_id):
    """Serialize identity mutations within the same organization."""
    if not s.scalar(select(Organization.id).where(Organization.id == org_id).with_for_update()):
        raise HTTPException(404, "Organization not found")


def workspaces(s, org_id, role):
    return [
        {
            "id": workspace.id,
            "name": workspace.name,
            "environment": link.environment,
            "role": identity.effective_role(role),
        }
        for link, workspace in s.execute(
            select(OrganizationWorkspace, db.Workspace)
            .join(db.Workspace, db.Workspace.id == OrganizationWorkspace.workspace_id)
            .where(OrganizationWorkspace.organization_id == org_id)
            .order_by(db.Workspace.created, db.Workspace.id)
        )
    ]


def organization(s, org_id, role):
    org = s.get(Organization, org_id)
    if org is None:
        raise HTTPException(404, "Organization not found")
    return {"id": org.id, "name": org.name, "role": role, "workspaces": workspaces(s, org_id, role)}


def audit_organization(s, org_id, name, actor_id, **details):
    # Organization-level changes are visible from every affected workspace.
    for workspace_id in s.scalars(
        select(OrganizationWorkspace.workspace_id)
        .where(OrganizationWorkspace.organization_id == org_id)
        .order_by(OrganizationWorkspace.workspace_id)
    ):
        db.record_audit(s, workspace_id, name, actor=actor_id, organization_id=org_id, **details)


def add_workspace(s, org_id, name, environment, actor_id):
    # Production workspaces never expose a demo login token.
    ws = db.Workspace(name=name, token_hash=digest(secrets.token_urlsafe(48)))
    s.add(ws)
    s.flush()
    s.add(OrganizationWorkspace(workspace_id=ws.id, organization_id=org_id, environment=environment))
    s.flush()
    db.record_audit(s, ws.id, "workspace.created", actor=actor_id, organization_id=org_id, environment=environment)
    return {"id": ws.id, "name": ws.name, "environment": environment, "role": "operator"}


@router.get("/me")
def me(subject: str = Depends(enterprise_subject)):
    with db.Session() as s:
        memberships = s.scalars(
            select(OrganizationMember).where(OrganizationMember.subject == subject).order_by(OrganizationMember.created)
        )
        return {
            "subject": subject,
            "can_create_organization": subject in identity.organization_creators(),
            "organizations": [organization(s, m.organization_id, m.role) for m in memberships],
        }


@router.post("/organizations", status_code=201)
def create_organization(data: OrganizationInput, subject: str = Depends(enterprise_subject)):
    if subject not in identity.organization_creators():
        raise HTTPException(403, "Organization creation requires explicitly provisioned OIDC subject")
    if restricted_metrics.enabled() and (
        data.name != "Restricted monitoring"
        or data.workspace_name != "Numeric metrics"
        or data.environment != "production"
    ):
        raise HTTPException(422, "Use generic organization and production workspace labels in restricted metrics mode")
    with db.Session() as s:
        if restricted_metrics.enabled():
            # Dedicated PostgreSQL deployment: serialize initial provisioning even with no existing rows.
            if s.get_bind().dialect.name == "postgresql":
                s.execute(text("SELECT pg_advisory_xact_lock(774421093)"))
            elif s.get_bind().dialect.name == "sqlite":
                s.execute(text("BEGIN IMMEDIATE"))
            else:
                raise HTTPException(503, "Unsupported restricted provisioning database")
            if s.scalar(select(Organization.id).limit(1)):
                raise HTTPException(409, "Restricted deployment permits one organization")
        org = Organization(name=data.name)
        s.add(org)
        s.flush()
        owner = OrganizationMember(organization_id=org.id, subject=subject, role="owner")
        s.add(owner)
        s.flush()
        add_workspace(s, org.id, data.workspace_name, data.environment, owner.id)
        audit_organization(s, org.id, "organization.created", owner.id)
        result = organization(s, org.id, owner.role)
        s.commit()
        return result


@router.get("/organizations/{org_id}/workspaces")
def list_workspaces(org_id: str, subject: str = Depends(enterprise_subject)):
    with db.Session() as s:
        member = membership(s, org_id, subject)
        return workspaces(s, org_id, member.role)


@router.post("/organizations/{org_id}/workspaces", status_code=201)
def create_workspace(org_id: str, data: WorkspaceInput, subject: str = Depends(enterprise_subject)):
    with db.Session() as s:
        owner = membership(s, org_id, subject, owner=True)
        result = add_workspace(s, org_id, data.name, data.environment, owner.id)
        s.commit()
        return result


@router.patch("/organizations/{org_id}/workspaces/{workspace_id}")
def update_workspace(org_id: str, workspace_id: str, data: WorkspaceUpdate, subject: str = Depends(enterprise_subject)):
    with db.Session() as s:
        owner = membership(s, org_id, subject, owner=True)
        link = s.get(OrganizationWorkspace, workspace_id)
        if not link or link.organization_id != org_id:
            raise HTTPException(404, "Workspace not found in organization")
        ws = s.get(db.Workspace, workspace_id)
        if ws is None:
            raise HTTPException(404, "Workspace not found in organization")
        ws.name = data.name
        db.record_audit(s, ws.id, "workspace.renamed", actor=owner.id, name=data.name)
        result = {"id": ws.id, "name": ws.name, "environment": link.environment, "role": "operator"}
        s.commit()
        return result


@router.get("/organizations/{org_id}/members")
def list_members(org_id: str, subject: str = Depends(enterprise_subject)):
    with db.Session() as s:
        membership(s, org_id, subject, owner=True)
        members = s.scalars(
            select(OrganizationMember)
            .where(OrganizationMember.organization_id == org_id)
            .order_by(OrganizationMember.created)
        )
        return [{"id": member.id, "subject": member.subject, "role": member.role} for member in members]


@router.post("/organizations/{org_id}/invitations", status_code=201)
def create_invitation(org_id: str, data: InviteInput, response: Response, subject: str = Depends(enterprise_subject)):
    response.headers["Cache-Control"] = "no-store"
    if restricted_metrics.enabled() and data.role not in restricted_metrics.MEMBER_ROLES:
        raise HTTPException(422, "Restricted member role must be viewer or workspace operator")
    with db.Session() as s:
        owner = membership(s, org_id, subject, owner=True)
        lock_organization(s, org_id)
        if restricted_metrics.enabled():
            link = s.scalar(select(OrganizationWorkspace).where(OrganizationWorkspace.organization_id == org_id))
            if link is None:
                raise HTTPException(403, "Restricted workspace unavailable")
            restricted_metrics.lock_active_workspace(s, link.workspace_id)
        if s.scalar(
            select(OrganizationMember).where(
                OrganizationMember.organization_id == org_id, OrganizationMember.subject == data.subject
            )
        ):
            raise HTTPException(409, "Subject is already a member")
        # Renewing an invitation invalidates older codes for this subject.
        s.execute(
            update(OrganizationInvitation)
            .where(
                OrganizationInvitation.organization_id == org_id,
                OrganizationInvitation.subject == data.subject,
                OrganizationInvitation.consumed_at.is_(None),
            )
            .values(consumed_at=db.now())
        )
        token = secrets.token_urlsafe(48)
        invite = OrganizationInvitation(
            organization_id=org_id,
            subject=data.subject,
            role=data.role,
            token_hash=digest(token),
            expires_at=db.now() + 86400,
        )
        s.add(invite)
        s.flush()
        audit_organization(
            s, org_id, "organization.invitation_created", owner.id, invitation_id=invite.id, role=data.role
        )
        result = {"id": invite.id, "token": token, "expires_at": invite.expires_at}
        s.commit()
        return result


@router.post("/invitations/accept")
def accept_invitation(data: AcceptInput, subject: str = Depends(enterprise_subject)):
    with db.Session() as s:
        token_hash = digest(data.token)
        org_id = s.scalar(
            select(OrganizationInvitation.organization_id).where(OrganizationInvitation.token_hash == token_hash)
        )
        if not org_id:
            raise HTTPException(403, "Invalid or expired invitation")
        lock_organization(s, org_id)
        invitation = s.scalar(
            select(OrganizationInvitation).where(OrganizationInvitation.token_hash == token_hash).with_for_update()
        )
        if (
            not invitation
            or invitation.consumed_at is not None
            or invitation.expires_at <= db.now()
            or invitation.subject != subject
        ):
            raise HTTPException(403, "Invalid or expired invitation")
        if restricted_metrics.enabled():
            link = s.scalar(select(OrganizationWorkspace).where(OrganizationWorkspace.organization_id == org_id))
            if invitation.role not in restricted_metrics.MEMBER_ROLES or link is None:
                raise HTTPException(403, "Invalid or expired invitation")
            restricted_metrics.lock_active_workspace(s, link.workspace_id)
        # No self-promotion and no overwriting an existing role.
        if s.scalar(
            select(OrganizationMember).where(
                OrganizationMember.organization_id == invitation.organization_id,
                OrganizationMember.subject == subject,
            )
        ):
            raise HTTPException(409, "Subject is already a member")
        member = OrganizationMember(organization_id=invitation.organization_id, subject=subject, role=invitation.role)
        s.add(member)
        invitation.consumed_at = db.now()
        try:
            s.flush()
            audit_organization(
                s, invitation.organization_id, "organization.invitation_accepted", member.id, role=member.role
            )
            result = organization(s, invitation.organization_id, member.role)
            s.commit()
        except IntegrityError as exc:
            s.rollback()
            raise HTTPException(409, "Subject is already a member") from exc
        return result


@router.delete("/organizations/{org_id}/invitations/{invitation_id}", status_code=204)
def revoke_invitation(org_id: str, invitation_id: str, subject: str = Depends(enterprise_subject)):
    with db.Session() as s:
        owner = membership(s, org_id, subject, owner=True)
        lock_organization(s, org_id)
        invitation = s.scalar(
            select(OrganizationInvitation)
            .where(OrganizationInvitation.id == invitation_id, OrganizationInvitation.organization_id == org_id)
            .with_for_update()
        )
        if not invitation or invitation.consumed_at is not None:
            raise HTTPException(404, "Pending invitation not found")
        invitation.consumed_at = db.now()
        audit_organization(s, org_id, "organization.invitation_revoked", owner.id, invitation_id=invitation.id)
        s.commit()


@router.delete("/organizations/{org_id}/members/{member_id}", status_code=204)
def revoke_member(org_id: str, member_id: str, subject: str = Depends(enterprise_subject)):
    with db.Session() as s:
        owner = membership(s, org_id, subject, owner=True)
        lock_organization(s, org_id)
        member = s.scalar(
            select(OrganizationMember)
            .where(OrganizationMember.id == member_id, OrganizationMember.organization_id == org_id)
            .with_for_update()
        )
        if not member or member.role == "owner":
            raise HTTPException(404, "Revocable member not found")
        audit_organization(s, org_id, "organization.member_revoked", owner.id, member_id=member.id, role=member.role)
        s.execute(
            update(OrganizationInvitation)
            .where(
                OrganizationInvitation.organization_id == org_id,
                OrganizationInvitation.subject == member.subject,
                OrganizationInvitation.consumed_at.is_(None),
            )
            .values(consumed_at=db.now())
        )
        s.delete(member)
        s.commit()
