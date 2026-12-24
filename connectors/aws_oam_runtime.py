"""Explicit, one-shot OAM reader. No scheduler, discovery or credential acquisition."""

from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import hmac
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import select
import ssl
import stat
import time
from types import SimpleNamespace
from typing import Literal
from urllib.parse import urlsplit

import botocore.session
import httpx
from pydantic import BaseModel, ConfigDict, Field, StrictBool

from connectors.aws_oam import DIGEST, private_json, unique_object, reject_constant
from connectors.aws_oam_adapter import build_injected_clients, deliver_to_injected_sink, validate_runtime
from connectors.aws_oam_guard import Blocked, active, guarded_once, open_journal, read_journal

MAX_PRIVATE_BYTES = 65536
PROTECTED_PROFILE = {"public": False, "production": True, "restricted_metrics_only": True, "provider": "deterministic"}


class Activation(BaseModel):
    """Out-of-band operator authorization for the exact single pilot."""

    model_config = ConfigDict(extra="forbid", strict=True)
    approval_sha256: str = Field(pattern=DIGEST.pattern)
    lease_sha256: str = Field(pattern=DIGEST.pattern)
    runtime_sha256: str = Field(pattern=DIGEST.pattern)
    price_sha256: str = Field(pattern=DIGEST.pattern)
    source_account_id: str = Field(pattern=r"^[0-9]{12}$")
    monitoring_account_id: str = Field(pattern=r"^[0-9]{12}$")
    role_arn: str
    region: str
    source_link_arn: str
    monitoring_sink_arn: str
    source_owner_link_confirmed: StrictBool
    source_owner_zero_incremental_cost_attested: StrictBool
    monitoring_owner_pilot_confirmed: StrictBool
    independent_cost_watch_confirmed: StrictBool
    source_cost_checked_at: int
    journal_path: str
    journal_device: int
    journal_inode: int
    stop_path: str
    credential_delivery: Literal["already-acquired-assumed-role-pipe"]
    control_url: str
    workspace_id: str = Field(pattern=r"^[0-9a-f-]{36}$")
    control_ca_sha256: str = Field(pattern=DIGEST.pattern)
    connector_token_sha256: str = Field(pattern=DIGEST.pattern)


def private_bytes(path, expected_sha):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_nlink != 1:
            raise Blocked("Owner-only private file required")
        raw = handle.read(MAX_PRIVATE_BYTES + 1)
    if not 0 < len(raw) <= MAX_PRIVATE_BYTES or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected_sha):
        raise Blocked("Private file digest or size mismatch")
    return raw


def clean_environment():
    # Explicit frozen credentials, isolated SDK config and in-memory local CA.
    for key, value in os.environ.items():
        if value and (
            key.upper().startswith("AWS_")
            or key.upper()
            in {
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "SSL_CERT_FILE",
                "SSL_CERT_DIR",
                "REQUESTS_CA_BUNDLE",
                "CURL_CA_BUNDLE",
                "BOTO_CONFIG",
            }
        ):
            raise Blocked("Ambient SDK, TLS or proxy configuration prohibited")


def credential_pipe(fd, runtime, lease, clock):
    """Consume an externally acquired STS triplet once, never a file/argv/env."""
    if fd < 3:
        raise Blocked("Private anonymous pipe descriptor required")
    try:
        info = os.fstat(fd)
        anonymous = info.st_nlink == 0
        # Linux anonymous pipes report nlink=1; procfs differentiates them from named FIFOs.
        if Path("/proc/self/fd").is_dir():
            anonymous = bool(re.fullmatch(r"pipe:\[[0-9]+\]", os.readlink(f"/proc/self/fd/{fd}")))
        if not stat.S_ISFIFO(info.st_mode) or info.st_uid != os.getuid() or not anonymous:
            raise Blocked("Anonymous credential pipe required")
        deadline = time.monotonic() + 4
        raw = bytearray()
        while len(raw) <= MAX_PRIVATE_BYTES:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                raise Blocked("Credential pipe deadline exceeded")
            piece = os.read(fd, MAX_PRIVATE_BYTES + 1 - len(raw))
            if not piece:
                break
            raw.extend(piece)
        if not raw or len(raw) > MAX_PRIVATE_BYTES:
            raise Blocked("Credential pipe size invalid")
        row = json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)
        if (
            not isinstance(row, dict)
            or set(row) != {"AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration"}
            or not all(isinstance(row[k], str) for k in row)
            or not re.fullmatch(r"ASIA[A-Z0-9]{16}", row["AccessKeyId"])
            or not re.fullmatch(r"[A-Za-z0-9/+=]{40}", row["SecretAccessKey"])
            or not re.fullmatch(r"[A-Za-z0-9/+=._-]{20,8192}", row["SessionToken"])
        ):
            raise Blocked("Previously acquired temporary STS credentials required")
        expiration = datetime.fromisoformat(row["Expiration"].replace("Z", "+00:00"))
        if expiration.tzinfo is None or not lease.expires_at < expiration.timestamp() <= clock() + 43200:
            raise Blocked("Temporary role expiry invalid")
        frozen = SimpleNamespace(
            access_key=row["AccessKeyId"], secret_key=row["SecretAccessKey"], token=row["SessionToken"]
        )
        return SimpleNamespace(
            method=runtime.credential_method, _expiry_time=expiration, get_frozen_credentials=lambda: frozen
        )
    finally:
        os.close(fd)


class ExplicitSession:
    """Only explicit frozen credentials; never provider-chain lookup or refresh."""

    def __init__(self, profile_name, region_name, credentials):
        self.profile_name, self.region_name = profile_name, region_name
        self.credentials = credentials
        self.sdk = botocore.session.Session()
        self.sdk.set_config_variable("config_file", os.devnull)
        self.sdk.set_config_variable("credentials_file", os.devnull)
        self.sdk.set_config_variable("metadata_service_num_attempts", 0)

    def get_credentials(self):
        return self.credentials

    def client(self, service, **kwargs):
        return self.sdk.create_client(service, **kwargs)


def control_context(url, ca):
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.username
        or parsed.password
        or parsed.path
        or parsed.query
        or parsed.fragment
        or parsed.hostname is None
        or parsed.port is None
        or not ipaddress.ip_address(parsed.hostname).is_loopback
    ):
        raise Blocked("Control URL must be literal loopback HTTPS with explicit port")
    # Trust only the independently reviewed private CA; never ambient/system CA.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cadata=ca.decode("ascii"))
    return context


class PrivateSink:
    def __init__(self, activation, token, context):
        self.activation = activation
        self.client = httpx.Client(
            verify=context,
            trust_env=False,
            follow_redirects=False,
            timeout=5,
            transport=httpx.HTTPTransport(verify=context, trust_env=False, retries=0),
            headers={
                "Authorization": "Bearer " + token,
                "X-Argus-Workspace": activation.workspace_id,
                "Accept-Encoding": "identity",
            },
        )

    def query(self, method, path, **kwargs):
        with self.client.stream(method, self.activation.control_url + path, **kwargs) as response:
            if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                raise Blocked("Private control request refused")
            raw = bytearray()
            for chunk in response.iter_raw():
                if len(raw) + len(chunk) > 16384:
                    raise Blocked("Private control response limit")
                raw.extend(chunk)
            return json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)

    def config(self):
        info = self.query("GET", "/v1/infrastructure/reader-ready")
        if info != {**PROTECTED_PROFILE, "managed_connector_active": True}:
            raise Blocked("Restricted private control profile not ready")
        return info

    def send(self, rows):
        response = self.query("POST", "/v1/monitor/ingest", json={"signals": [r.model_dump(mode="json") for r in rows]})
        if (
            not isinstance(response, dict)
            or set(response) != {"accepted", "duplicates", "incidents"}
            or response["incidents"] != []
            or any(type(response[k]) is not int or response[k] < 0 for k in ("accepted", "duplicates"))
            or response["accepted"] + response["duplicates"] != len(rows)
        ):
            raise Blocked("Restricted ingestion acknowledgement invalid")

    def close(self):
        self.client.close()


def validate_activation(args, approval, config, lease, runtime, clock):
    activation = Activation.model_validate(private_json(args.activation, args.activation_sha256))
    if (
        (activation.approval_sha256, activation.lease_sha256, activation.runtime_sha256, activation.price_sha256)
        != (args.approval_sha256, args.lease_sha256, args.runtime_sha256, args.price_sha256)
        or (activation.source_account_id, activation.monitoring_account_id, activation.role_arn, activation.region)
        != (config.source_account_id, config.monitoring_account_id, lease.role_arn, runtime.region)
        or runtime.credential_method != "assume-role"
        or not all(
            (
                activation.source_owner_link_confirmed,
                activation.source_owner_zero_incremental_cost_attested,
                activation.monitoring_owner_pilot_confirmed,
                activation.independent_cost_watch_confirmed,
            )
        )
        or not lease.not_before <= activation.source_cost_checked_at <= clock()
    ):
        raise Blocked("Independent bounded pilot activation not approved")
    for kind, arn, account in (
        ("link", activation.source_link_arn, config.source_account_id),
        ("sink", activation.monitoring_sink_arn, config.monitoring_account_id),
    ):
        prefix = f"arn:aws:oam:{runtime.region}:{account}:{kind}/"
        if not arn.startswith(prefix) or not re.fullmatch(r"[0-9a-f-]{36}", arn[len(prefix) :]):
            raise Blocked("Exact approved OAM link and sink required")
    for supplied, approved in ((args.journal, activation.journal_path), (args.stop, activation.stop_path)):
        if not supplied.is_absolute() or str(supplied.resolve(strict=True)) != approved or str(supplied) != approved:
            raise Blocked("Pinned canonical local state path required")
    fd = open_journal(args.journal)
    try:
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) != (activation.journal_device, activation.journal_inode):
            raise Blocked("Canonical journal identity mismatch")
        read_journal(fd)
    finally:
        os.close(fd)
    ca = private_bytes(args.control_ca, activation.control_ca_sha256)
    token = private_bytes(args.connector_token, activation.connector_token_sha256).decode("ascii").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{30,128}", token):
        raise Blocked("Managed connector token invalid")
    return activation, token, control_context(activation.control_url, ca)


def execute(args, clock=time.time):
    clean_environment()
    common = dict(
        config_path=args.config,
        approval_path=args.approval,
        approval_sha256=args.approval_sha256,
        lease_path=args.lease,
        lease_sha256=args.lease_sha256,
        stop_path=args.stop,
    )
    runtime_args = dict(
        **common,
        runtime_path=args.runtime,
        runtime_sha256=args.runtime_sha256,
        price_evidence_path=args.price,
        price_sha256=args.price_sha256,
        now=clock(),
    )
    for digest in (args.price_sha256, args.activation_sha256):
        if not DIGEST.fullmatch(digest):
            raise Blocked("Independent evidence digest required")
    approval, config, lease, runtime = validate_runtime(**runtime_args)
    activation, token, context = validate_activation(args, approval, config, lease, runtime, clock)
    active(lease, args.stop, clock())
    if args.mode == "status":
        return {
            "status": "local_inputs_valid",
            "aws_calls": 0,
            "scheduler_enabled": False,
            "source_cost_verified": False,
        }
    if args.credentials_fd is None:
        raise Blocked("Inherited temporary credential descriptor required")
    sink = PrivateSink(activation, token, context)
    try:
        sink.config()
        active(lease, args.stop, clock())
        credentials = credential_pipe(args.credentials_fd, runtime, lease, clock)
        sts, cw = build_injected_clients(
            **runtime_args, session_factory=lambda **kwargs: ExplicitSession(**kwargs, credentials=credentials)
        )
        try:
            envelope = guarded_once(
                **common,
                journal_path=args.journal,
                sts=sts,
                cloudwatch=cw,
                clock=clock,
                result_envelope=True,
                journal_identity=(activation.journal_device, activation.journal_inode),
            )
            report = deliver_to_injected_sink(envelope, **common, sink=sink, clock=clock)
            return {**report, "scheduler_enabled": False, "source_cost_verified": False}
        finally:
            sts.close()
            cw.close()
    finally:
        sink.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("status", "once"))
    for name in (
        "config",
        "approval",
        "lease",
        "runtime",
        "price",
        "activation",
        "stop",
        "journal",
        "control-ca",
        "connector-token",
    ):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("approval", "lease", "runtime", "price", "activation"):
        parser.add_argument("--" + name + "-sha256", required=True)
    parser.add_argument("--credentials-fd", type=int)
    args = parser.parse_args(argv)
    # Prevent library debug configuration from printing wire credentials/data.
    logging.disable(logging.CRITICAL)
    try:
        print(json.dumps(execute(args)), flush=True)
        return 0
    except Exception:
        # Do not expose paths, secrets, identifiers, raw metrics or SDK errors.
        print(json.dumps({"status": "blocked", "scheduler_enabled": False}), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
