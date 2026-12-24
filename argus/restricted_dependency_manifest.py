"""Optional local owner-approved architecture metadata, never inferred from numeric telemetry.

The feature is disabled by default. The API reads only an independently pinned,
redacted manifest. Original cloud configuration and dimensions stay outside ARGUS.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from argus import restricted_metrics as rm

MAX_AGE = 7 * 86400
Kind = Literal["alb", "ecs", "rds", "sqs", "ec2"]
Relation = Literal["calls", "stores", "routes", "publishes", "consumes", "depends-on"]
Provenance = Literal["owner-verified-configuration", "owner-declared"]


class Resource(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    alias: str
    resource_type: Kind


class Relationship(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    source: str
    target: str
    relation: Relation
    provenance: Provenance


class Manifest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    version: Literal[1]
    workspace_id: str
    approved_config_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    approved_at: int = Field(gt=0)
    expires_at: int = Field(gt=0)
    resources: list[Resource] = Field(min_length=1, max_length=rm.MAX_SERVICES)
    edges: list[Relationship] = Field(max_length=100)

    @model_validator(mode="after")
    def check_scope(self):
        if str(UUID(self.workspace_id)) != self.workspace_id:
            raise ValueError("Expected exact workspace UUID")
        aliases = {r.alias for r in self.resources}
        if len(aliases) != len(self.resources) or not all(rm.RESOURCE.fullmatch(a) for a in aliases):
            raise ValueError("Invalid resource allowlist")
        if not 0 < self.expires_at - self.approved_at <= MAX_AGE:
            raise ValueError("Invalid approval lifetime")
        pairs = set()
        for e in self.edges:
            pair = (e.source, e.target, e.relation)
            if e.source == e.target or e.source not in aliases or e.target not in aliases or pair in pairs:
                raise ValueError("Invalid or duplicate relationship")
            pairs.add(pair)
        return self


def verify_against_approved_config(manifest, config, approval):
    """Owner-side offline prerequisite: sanitized alias/type set equals exact approved OAM scope."""
    from connectors.aws_oam import canonical_digest, validated

    manifest = Manifest.model_validate(manifest.model_dump())
    config = validated(config, approval)
    allowed = {(r.alias, r.kind) for r in config.metrics.resources}
    if (
        manifest.approved_config_sha256 != canonical_digest(config)
        or allowed != {(r.alias, r.resource_type) for r in manifest.resources}
    ):
        raise ValueError("Manifest differs from independent approved metric scope")
    return manifest


def load_manifest(tenant, now, retention_cutoff):
    """Fail closed without leaking a path, hash, raw input or validation errors."""
    if os.getenv("ARGUS_RESTRICTED_TOPOLOGY_MANIFEST_ENABLED") != "1":
        return None, "not-configured"
    if not rm.enabled() or os.getenv("ARGUS_PRODUCTION") != "1" or os.getenv("ARGUS_PUBLIC_DEMO") != "0":
        return None, "unavailable"
    try:
        from connectors.aws_oam import private_json

        path = os.environ["ARGUS_RESTRICTED_TOPOLOGY_MANIFEST_PATH"]
        expected = os.environ["ARGUS_RESTRICTED_TOPOLOGY_MANIFEST_SHA256"]
        config_digest = os.environ["ARGUS_RESTRICTED_TOPOLOGY_APPROVED_CONFIG_SHA256"]
        if not rm.DIGEST.fullmatch(expected) or not rm.DIGEST.fullmatch(config_digest):
            raise ValueError("Independent digests required")
        model = Manifest.model_validate(private_json(Path(path), expected))
        if (
            model.workspace_id != tenant
            or model.approved_config_sha256 != config_digest
            or not retention_cutoff <= model.approved_at <= now < model.expires_at
        ):
            raise ValueError("Approval is not valid for this workspace or time")
        return model, "approved"
    except (OSError, ValueError, KeyError, TypeError):
        return None, "unavailable"
