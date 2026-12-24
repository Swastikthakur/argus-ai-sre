"""Offline adapter/ingestion contracts. No real session, client or CLI is created."""

from __future__ import annotations

from datetime import datetime, timezone
import math
import os
import re
import time
from typing import Literal

from botocore.config import Config as SDKConfig
from pydantic import BaseModel, ConfigDict, Field

from argus import restricted_metrics as rm
from argus.aws_metrics import METRICS, SCOPE, number
from argus.production import Batch
from connectors.aws_cloudwatch import PERIOD, WINDOWS, make_signal, metric_queries
from connectors.aws_oam import ApprovalManifest, OAMConfig, private_json, validated
from connectors.aws_oam_guard import Blocked, ExecutionLease, GuardedPollResult, active

# An operator independently confirms the exact approved price and profile.
# Integer nano-minor currency units avoid floating-point rounding down.
PRICE_SCALE = 1_000_000_000


class RuntimeApproval(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    approval_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    lease_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    profile_name: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    credential_method: Literal["sso", "assume-role"]
    region: str = Field(pattern=r"^[a-z]{2}(?:-[a-z]+)+-[0-9]$")
    currency: str = Field(pattern=r"^[A-Z]{3}$")
    # Conservative ceiling per requested metric and attempted identity call,
    # including ordinary monitoring-account charges; not inferred free tier.
    metric_unit_nano_minor: int = Field(gt=0)
    identity_unit_nano_minor: int = Field(gt=0)
    price_evidence_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    price_verified_at: int
    price_verified_until: int


def estimate_minor(approval: ApprovalManifest, runtime: RuntimeApproval) -> int:
    polls = approval.max_metric_queries_31_days // approval.metric_queries_per_poll
    amount = (
        approval.max_metric_queries_31_days * runtime.metric_unit_nano_minor + polls * runtime.identity_unit_nano_minor
    )
    return (amount + PRICE_SCALE - 1) // PRICE_SCALE


def validate_runtime(
    *,
    config_path,
    approval_path,
    lease_path,
    stop_path,
    price_evidence_path,
    runtime_path,
    runtime_sha256,
    approval_sha256,
    lease_sha256,
    now,
    environment=None,
    price_sha256=None,
):
    """Offline runtime input validation, before any credential access."""
    try:
        if any(
            not isinstance(d, str) or not re.fullmatch(r"[0-9a-f]{64}", d)
            for d in (runtime_sha256, approval_sha256, lease_sha256)
        ):
            raise Blocked("Independent runtime approval digest required")
        approval = ApprovalManifest.model_validate(private_json(approval_path, approval_sha256))
        config = validated(OAMConfig.model_validate(private_json(config_path, approval.config_file_sha256)), approval)
        lease = ExecutionLease.model_validate(private_json(lease_path, lease_sha256))
        active(lease, stop_path, now)
        runtime = RuntimeApproval.model_validate(private_json(runtime_path, runtime_sha256))
        if price_sha256 is not None and price_sha256 != runtime.price_evidence_sha256:
            raise Blocked("Independent price evidence digest mismatch")
        evidence = private_json(price_evidence_path, runtime.price_evidence_sha256)
        if (
            not isinstance(evidence, dict)
            or set(evidence)
            != {"region", "currency", "metric_unit_nano_minor", "identity_unit_nano_minor", "verified_at", "source"}
            or evidence["region"] != runtime.region
            or evidence["currency"] != runtime.currency
            or type(evidence["metric_unit_nano_minor"]) is not int
            or evidence["metric_unit_nano_minor"] != runtime.metric_unit_nano_minor
            or type(evidence["identity_unit_nano_minor"]) is not int
            or evidence["identity_unit_nano_minor"] != runtime.identity_unit_nano_minor
            or type(evidence["verified_at"]) is not int
            or evidence["verified_at"] != runtime.price_verified_at
            or not isinstance(evidence["source"], str)
            or not evidence["source"].startswith("https://")
        ):
            raise Blocked("Price evidence mismatch")
        if (
            runtime.approval_sha256 != approval_sha256
            or runtime.lease_sha256 != lease_sha256
            or lease.approval_sha256 != approval_sha256
            or not lease.role_arn.startswith(f"arn:aws:iam::{config.monitoring_account_id}:role/")
            or runtime.region != approval.region
            or runtime.region != lease.region
            or runtime.currency != lease.currency
            or not runtime.price_verified_at <= now < lease.expires_at <= runtime.price_verified_until
            or runtime.price_verified_until - runtime.price_verified_at > 31 * 86400
            or estimate_minor(approval, runtime) > lease.monitoring_cost_ceiling_minor
            or runtime.region.startswith(("cn-", "us-gov-", "us-iso", "eu-isoe-", "eusc-"))
            or runtime.profile_name == "default"
        ):
            raise Blocked("Runtime price, profile or scope not approved")
        env = os.environ if environment is None else environment
        # Avoid static credential, override and proxy chains. The injected
        # factory still must be independently verified to use isolated files.
        if any(
            value
            and (
                key.startswith(
                    (
                        "AWS_ENDPOINT_URL",
                        "AWS_ACCESS_KEY",
                        "AWS_SECRET_ACCESS",
                        "AWS_SESSION_TOKEN",
                        "AWS_SECURITY_TOKEN",
                        "AWS_CONTAINER_CREDENTIALS",
                        "AWS_WEB_IDENTITY",
                    )
                )
                or key
                in {
                    "AWS_ROLE_ARN",
                    "AWS_PROFILE",
                    "AWS_DEFAULT_PROFILE",
                    "AWS_CONFIG_FILE",
                    "AWS_SHARED_CREDENTIALS_FILE",
                    "AWS_CA_BUNDLE",
                    "HTTP_PROXY",
                    "HTTPS_PROXY",
                    "ALL_PROXY",
                    "http_proxy",
                    "https_proxy",
                    "all_proxy",
                }
            )
            for key, value in env.items()
        ):
            raise Blocked("Unsafe ambient credential or endpoint configuration")
        return approval, config, lease, runtime
    except Blocked:
        raise
    except Exception:
        raise Blocked("Runtime adapter preparation refused") from None


def build_injected_clients(
    *,
    session_factory,
    **arguments,
):
    """Contract adapter; production must supply an independently controlled factory."""
    try:
        approval, config, lease, runtime = validate_runtime(**arguments)
        session = session_factory(profile_name=runtime.profile_name, region_name=runtime.region)
        if session.profile_name != runtime.profile_name or session.region_name != runtime.region:
            raise Blocked("Unexpected credential session")
        credentials = session.get_credentials()
        if credentials is None or credentials.method != runtime.credential_method:
            raise Blocked("Temporary credential provider required")
        frozen = credentials.get_frozen_credentials()
        expiry = getattr(credentials, "_expiry_time", None)
        if (
            not isinstance(expiry, datetime)
            or expiry.tzinfo is None
            or expiry <= datetime.fromtimestamp(lease.expires_at, timezone.utc)
            or not all(isinstance(v, str) and v for v in (frozen.access_key, frozen.secret_key, frozen.token))
        ):
            raise Blocked("Credential expiry or session token invalid")
        clients = []
        for service, endpoint_service in (("sts", "sts"), ("cloudwatch", "monitoring")):
            endpoint = f"https://{endpoint_service}.{runtime.region}.amazonaws.com"
            sdk_config = SDKConfig(
                region_name=runtime.region,
                signature_version="v4",
                connect_timeout=3,
                read_timeout=8,
                retries={"mode": "standard", "total_max_attempts": 1},
                proxies={},
                ignore_configured_endpoint_urls=True,
            )
            client = session.client(
                service,
                region_name=runtime.region,
                endpoint_url=endpoint,
                verify=True,
                config=sdk_config,
                aws_access_key_id=frozen.access_key,
                aws_secret_access_key=frozen.secret_key,
                aws_session_token=frozen.token,
            )
            if client.meta.endpoint_url != endpoint or client.meta.region_name != runtime.region:
                raise Blocked("SDK endpoint or region mismatch")
            clients.append(client)
        return tuple(clients)
    except Blocked:
        raise
    except Exception:
        raise Blocked("Runtime adapter preparation refused") from None


def restricted_batch(config: OAMConfig, approval: ApprovalManifest, result, end: int) -> tuple[Batch, bool]:
    """Convert guard results to existing restricted numeric schema, never infer data."""
    config = validated(config, approval)
    _, mapping = metric_queries(config.metrics)
    expected = set(mapping.values())
    if type(end) is not int or end % PERIOD or not isinstance(result, list) or len(result) != len(expected):
        raise Blocked("Unexpected guarded result")
    series = {}
    for item in result:
        if not isinstance(item, dict) or set(item) != {"resource", "metric", "samples", "status"}:
            raise Blocked("Unexpected guarded metric shape")
        alias, metric = item["resource"], item["metric"]
        if not isinstance(alias, str) or not isinstance(metric, str) or (alias, metric) not in expected:
            raise Blocked("Unapproved metric")
        key = alias, metric
        samples = item["samples"]
        if (
            key in series
            or not isinstance(samples, list)
            or len(samples) > 360
            or item["status"] != ("observed" if samples else "unknown")
        ):
            raise Blocked("Duplicate or invalid guarded series")
        points = {}
        for sample in samples:
            if not isinstance(sample, dict) or set(sample) != {"observed", "value"}:
                raise Blocked("Unexpected guarded sample")
            t, v = sample["observed"], sample["value"]
            if (
                type(t) not in (int, float)
                or not math.isfinite(t)
                or t % PERIOD
                or not end - 360 * PERIOD <= t < end
                or t in points
                or not number(v)
            ):
                raise Blocked("Invalid guarded numeric sample")
            points[t] = v
        series[key] = points

    observations = []
    degraded = False
    for resource in config.metrics.resources:
        alias = resource.alias
        payload = {"resource_type": resource.kind, "metrics": {}, "missing": []}
        for metric in METRICS[resource.kind]:
            points = series[(alias, metric)]
            if end - PERIOD in points:
                payload["metrics"][metric] = points[end - PERIOD]
            else:
                payload["missing"].append(metric)
        degraded |= bool(payload["missing"])
        # Explicit empty inventory is valid and conveys unknown, never zero.
        observations.append(make_signal(config.metrics.namespace, alias, "inventory", end, payload, end))
        if resource.kind == "alb":
            counts = series[(alias, "RequestCount")]
            errors = series[(alias, "HTTPCode_Target_5XX_Count")]
            for window, minutes in WINDOWS.items():
                interval = range(end - minutes * PERIOD, end, PERIOD)
                if not all(t in counts and t in errors for t in interval):
                    degraded = True
                    continue
                total, failed = sum(counts[t] for t in interval), sum(errors[t] for t in interval)
                if not number(total) or not number(failed) or failed > total:
                    degraded = True
                    continue
                observations.append(
                    make_signal(
                        config.metrics.namespace,
                        alias,
                        "window",
                        end,
                        {"window": window, "total": total, "errors": failed, "scope": SCOPE},
                        end,
                        window,
                    )
                )
    batch = Batch(signals=observations)
    rm.validate_batch(batch)
    return batch, degraded


def deliver_to_injected_sink(
    envelope,
    *,
    config_path,
    approval_path,
    approval_sha256,
    lease_path,
    lease_sha256,
    stop_path,
    sink,
    clock=time.time,
):
    """Trusted in-process mock ingestion; no caller-supplied window boundary."""
    try:
        if (
            not isinstance(envelope, GuardedPollResult)
            or any(
                not isinstance(d, str) or not re.fullmatch(r"[0-9a-f]{64}", d) for d in (approval_sha256, lease_sha256)
            )
            or envelope.approval_sha256 != approval_sha256
            or envelope.lease_sha256 != lease_sha256
        ):
            raise Blocked("Approved guard result required")
        approval = ApprovalManifest.model_validate(private_json(approval_path, approval_sha256))
        config = validated(OAMConfig.model_validate(private_json(config_path, approval.config_file_sha256)), approval)
        lease = ExecutionLease.model_validate(private_json(lease_path, lease_sha256))
        if (
            lease.approval_sha256 != approval_sha256
            or lease.region != approval.region
            or not lease.role_arn.startswith(f"arn:aws:iam::{config.monitoring_account_id}:role/")
        ):
            raise Blocked("Lease scope mismatch")
        # Check before sink access, and again immediately before acceptance.
        active(lease, stop_path, clock())
        batch, degraded = restricted_batch(config, approval, envelope.rows(), envelope.end)
        info = sink.config()
        if (
            info.get("public") is not False
            or info.get("production") is not True
            or info.get("restricted_metrics_only") is not True
            or info.get("provider") != "deterministic"
        ):
            raise Blocked("Restricted private control profile required")
        if any(row.kind not in {"inventory", "window"} for row in batch.signals):
            raise Blocked("Nonmetric signals prohibited")
        active(lease, stop_path, clock())
        sink.send(batch.signals)
        return {"observations": len(batch.signals), "status": "degraded" if degraded else "healthy"}
    except Blocked:
        raise
    except Exception:
        raise Blocked("Restricted ingestion refused or failed") from None
