"""The actual CLI entrypoint, with only synthetic credentials and mocked wire clients."""

from datetime import datetime, timedelta, timezone
import json
import os
import ssl
from types import SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import httpx
import pytest

from connectors import aws_oam_runtime as reader
from connectors.aws_oam_guard import JOURNAL_HEADER, Blocked
from test_aws_oam_guard import Fake, write_private
from test_aws_oam_adapter import runtime  # noqa: F401


@pytest.fixture
def fixture(runtime, monkeypatch):  # noqa: F811
    args, data = runtime
    for key in list(os.environ):
        if (
            key.upper().startswith("AWS_")
            or "PROXY" in key.upper()
            or "CA_BUNDLE" in key.upper()
            or key.upper() in {"SSL_CERT_FILE", "SSL_CERT_DIR", "BOTO_CONFIG"}
        ):
            monkeypatch.delenv(key, raising=False)
    root = args["config_path"].parent
    root.chmod(0o700)
    data["credential_method"] = "assume-role"
    args["runtime_sha256"] = write_private(args["runtime_path"], json.dumps(data).encode())
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic local CA")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )
    paths = {
        "config": args["config_path"],
        "approval": args["approval_path"],
        "lease": args["lease_path"],
        "runtime": args["runtime_path"],
        "price": args["price_evidence_path"],
        "stop": args["stop_path"],
        "journal": root / "journal",
        "control-ca": root / "ca",
        "connector-token": root / "token",
        "activation": root / "activation",
        "source-link-receipt": root / "link-receipt",
    }
    write_private(paths["journal"], JOURNAL_HEADER)
    ca_sha = write_private(paths["control-ca"], cert)
    token_sha = write_private(paths["connector-token"], b"fixture-token-" + b"a" * 35)
    info = paths["journal"].stat()
    act = {
        "approval_sha256": args["approval_sha256"],
        "lease_sha256": args["lease_sha256"],
        "runtime_sha256": args["runtime_sha256"],
        "price_sha256": data["price_evidence_sha256"],
        "source_account_id": "111111111111",
        "monitoring_account_id": "222222222222",
        "role_arn": "arn:aws:iam::222222222222:role/fixture-role",
        "region": "ap-south-2",
        "source_link_arn": "arn:aws:oam:ap-south-2:111111111111:link/" + "a" * 36,
        "monitoring_sink_arn": "arn:aws:oam:ap-south-2:222222222222:sink/" + "b" * 36,
        "source_owner_link_confirmed": True,
        "source_owner_zero_incremental_cost_attested": True,
        "monitoring_owner_pilot_confirmed": True,
        "independent_cost_watch_confirmed": True,
        "source_cost_checked_at": args["now"],
        "journal_path": str(paths["journal"]),
        "journal_device": info.st_dev,
        "journal_inode": info.st_ino,
        "stop_path": str(paths["stop"]),
        "credential_delivery": "already-acquired-assumed-role-pipe",
        "control_url": "https://127.0.0.1:8443",
        "workspace_id": "a" * 36,
        "control_ca_sha256": ca_sha,
        "connector_token_sha256": token_sha,
    }
    receipt = {
        **{
            k: act[k]
            for k in (
                "approval_sha256",
                "region",
                "source_account_id",
                "monitoring_account_id",
                "source_link_arn",
                "monitoring_sink_arn",
            )
        },
        "resource_types": ["AWS::CloudWatch::Metric"],
        "linked_namespaces": json.loads(paths["approval"].read_text())["namespaces"],
        "exact_namespace_filter_verified": True,
        "source_owner_verified": True,
        "verified_at": args["now"],
    }
    act["source_link_receipt_sha256"] = write_private(paths["source-link-receipt"], json.dumps(receipt).encode())
    return paths, act, args["now"]


def arguments(fixture, mode):
    paths, act, _ = fixture
    digest = write_private(paths["activation"], json.dumps(act).encode())
    output = [mode]
    for name, path in paths.items():
        output += ["--" + name, str(path)]
    for name in ("approval", "lease", "runtime", "price"):
        output += ["--" + name + "-sha256", act[name + "_sha256"]]
    return output + ["--activation-sha256", digest, "--source-link-receipt-sha256", act["source_link_receipt_sha256"]]


def temporary_pipe(now):
    fd, writer = os.pipe()
    os.write(
        writer,
        json.dumps(
            {
                "AccessKeyId": "ASIA" + "A" * 16,
                "SecretAccessKey": "a" * 40,
                "SessionToken": "b" * 50,
                "Expiration": datetime.fromtimestamp(now + 1200, timezone.utc).isoformat(),
            }
        ).encode(),
    )
    os.close(writer)
    return fd


class FakeSession:
    instances = []

    def __init__(self, profile_name, region_name, credentials):
        self.profile_name, self.region_name, self.credentials = profile_name, region_name, credentials
        self.clients = []
        self.instances.append(self)

    def get_credentials(self):
        return self.credentials

    def client(self, service, **kwargs):
        assert kwargs["verify"] is True
        assert kwargs["config"].retries["total_max_attempts"] == 1
        assert kwargs["aws_session_token"] == "b" * 50
        fake = Fake()
        fake.meta = SimpleNamespace(
            endpoint_url=kwargs["endpoint_url"], region_name=kwargs["region_name"], config=kwargs["config"]
        )
        fake.close = lambda: None
        self.clients.append(fake)
        return fake


@pytest.fixture
def wire(monkeypatch):
    FakeSession.instances.clear()
    monkeypatch.setattr(reader, "ExplicitSession", FakeSession)
    requests = []
    options = {}
    original_client = httpx.Client

    def handler(req):
        requests.append(req)
        assert req.url.host == "127.0.0.1" and req.url.scheme == "https"
        assert req.headers["X-Argus-Workspace"] == "a" * 36
        assert req.headers["Authorization"] == "Bearer fixture-token-" + "a" * 35
        if req.method == "GET":
            return httpx.Response(
                200,
                stream=httpx.ByteStream(
                    json.dumps({**reader.PROTECTED_PROFILE, "managed_connector_active": True}).encode()
                ),
            )
        body = json.loads(req.content)
        assert all(row["kind"] in ("inventory", "window") for row in body["signals"])
        assert "private-ignored" not in req.content.decode()
        assert "111111111111" not in req.content.decode()
        return httpx.Response(
            200,
            stream=httpx.ByteStream(
                json.dumps({"accepted": len(body["signals"]), "duplicates": 0, "incidents": []}).encode()
            ),
        )

    def factory(**kwargs):
        options.update(kwargs)
        assert isinstance(kwargs["verify"], ssl.SSLContext)
        assert kwargs["verify"].check_hostname and kwargs["verify"].verify_mode == ssl.CERT_REQUIRED
        assert kwargs["trust_env"] is False and kwargs["follow_redirects"] is False
        kwargs["transport"] = httpx.MockTransport(handler)
        return original_client(**kwargs)

    monkeypatch.setattr(reader.httpx, "Client", factory)
    return requests, options


def test_entrypoint_once_and_consumed(fixture, wire, capsys):
    requests, _ = wire
    argv = arguments(fixture, "once")
    fd = temporary_pipe(fixture[2])
    assert reader.main(argv + ["--credentials-fd", str(fd)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result == {
        "observations": 19,
        "status": "degraded",
        "scheduler_enabled": False,
        "source_cost_verified": False,
    }
    assert [r.method for r in requests] == ["GET", "GET", "POST"]
    sts, cw = FakeSession.instances[0].clients
    assert sts.identity_calls == cw.metric_calls == 1
    assert len(fixture[0]["journal"].read_bytes().splitlines()) == 3
    fd = temporary_pipe(fixture[2])
    assert reader.main(argv + ["--credentials-fd", str(fd)]) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "blocked"
    assert len([r for r in requests if r.method == "POST"]) == 1
    assert sum(x.identity_calls for session in FakeSession.instances for x in session.clients) == 1


@pytest.mark.parametrize("bad", ["owner", "cost", "link", "journal", "stop", "tls", "token", "price", "profile"])
def test_entrypoint_blocked_before_wire(fixture, wire, capsys, bad):
    paths, act, _ = fixture
    if bad == "owner":
        act["source_owner_link_confirmed"] = False
    if bad == "cost":
        act["independent_cost_watch_confirmed"] = False
    if bad == "link":
        act["source_link_arn"] = act["monitoring_sink_arn"]
    if bad == "journal":
        act["journal_inode"] += 1
    if bad == "stop":
        write_private(paths["stop"], b'{"state":"stop"}')
    if bad == "tls":
        act["control_url"] = "https://public.example.test:443"
    if bad == "token":
        write_private(paths["connector-token"], b"wrong")
    if bad == "price":
        act["price_sha256"] = "a" * 64
    if bad == "profile":
        runtime_data = json.loads(paths["runtime"].read_text())
        runtime_data["credential_method"] = "sso"
        act["runtime_sha256"] = write_private(paths["runtime"], json.dumps(runtime_data).encode())
    assert reader.main(arguments(fixture, "once")) == 1
    assert json.loads(capsys.readouterr().out) == {"status": "blocked", "scheduler_enabled": False}
    assert wire[0] == []
    assert FakeSession.instances == []


def test_status_no_transport(fixture, wire, capsys):
    assert reader.main(arguments(fixture, "status")) == 0
    assert json.loads(capsys.readouterr().out)["aws_calls"] == 0
    assert wire[0] == []
    assert not FakeSession.instances


def test_regular_file_credentials_refused(fixture):
    path = fixture[0]["activation"]
    path.write_bytes(b"fixture")
    fd = os.open(path, os.O_RDONLY)
    with pytest.raises(Blocked, match="Anonymous"):
        reader.credential_pipe(fd, None, None, lambda: fixture[2])
    with pytest.raises(OSError):
        os.fstat(fd)


def test_real_sdk_construction_without_any_calls(monkeypatch):
    # Explicit provider credentials only; forbid any HTTP request globally.
    def no_send(*args, **kwargs):
        pytest.fail("No request permitted")

    monkeypatch.setattr("botocore.httpsession.URLLib3Session.send", no_send)
    session = reader.ExplicitSession("fixture", "ap-south-2", None)
    from botocore.config import Config

    client = session.client(
        "sts",
        region_name="ap-south-2",
        endpoint_url="https://sts.ap-south-2.amazonaws.com",
        verify=True,
        config=Config(retries={"total_max_attempts": 1}, proxies={}),
        aws_access_key_id="ASIA" + "A" * 16,
        aws_secret_access_key="a" * 40,
        aws_session_token="b" * 50,
    )
    assert client.meta.endpoint_url == "https://sts.ap-south-2.amazonaws.com"
    assert client.meta.config.retries["total_max_attempts"] == 1
    client.close()


@pytest.mark.parametrize(
    "field",
    [
        "source_link_arn",
        "monitoring_sink_arn",
        "linked_namespaces",
        "resource_types",
        "source_owner_verified",
        "exact_namespace_filter_verified",
        "verified_at",
    ],
)
def test_source_receipt_scope_fail_closed(fixture, wire, capsys, field):
    paths, act, _ = fixture
    receipt = json.loads(paths["source-link-receipt"].read_text())
    receipt[field] = {
        "source_link_arn": act["monitoring_sink_arn"],
        "monitoring_sink_arn": act["source_link_arn"],
        "linked_namespaces": ["AWS/SecretsManager"],
        "resource_types": ["AWS::Logs::LogGroup"],
        "source_owner_verified": False,
        "exact_namespace_filter_verified": False,
        "verified_at": 0,
    }[field]
    act["source_link_receipt_sha256"] = write_private(paths["source-link-receipt"], json.dumps(receipt).encode())
    assert reader.main(arguments(fixture, "once")) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "blocked"
    assert not wire[0] and not FakeSession.instances


@pytest.mark.parametrize("prefix", ["", "/backend"])
def test_named_endpoint_offline_status(fixture, wire, capsys, prefix):
    fixture[1]["control_url"] = "https://app.argus.test:8443" + prefix
    assert reader.main(arguments(fixture, "status")) == 0
    assert json.loads(capsys.readouterr().out)["aws_calls"] == 0
    assert not wire[0] and not FakeSession.instances


@pytest.mark.parametrize("hostname", ["app.argus.test", "other.invalid"])
@pytest.mark.parametrize("prefix", ["", "/backend"])
def test_named_tls_real_loopback_no_dns(monkeypatch, tmp_path, hostname, prefix):
    """Only an ephemeral local synthetic TLS server. Never contact AWS or real ARGUS."""
    import http.server
    import socket
    import threading
    import httpcore

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )
    cert_path = tmp_path / "synthetic.pem"
    key_path = tmp_path / "synthetic-key.pem"
    write_private(cert_path, cert)
    write_private(
        key_path,
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
        ),
    )
    received = []
    tls_names = []
    redirect_ready = [False]

    class Handler(http.server.BaseHTTPRequestHandler):
        def reply(self, data, status=200):
            payload = json.dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(payload)))
            if status == 302:
                self.send_header("Location", "/wrong")
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self):
            received.append((self.headers["Host"], self.path, self.client_address[0]))
            if self.path == prefix + "/v1/infrastructure/reader-ready":
                if redirect_ready[0]:
                    self.reply({}, status=302)
                else:
                    self.reply({**reader.PROTECTED_PROFILE, "managed_connector_active": True})
            elif self.path == prefix + "/reader-ready":
                self.reply({})
            else:
                self.reply({}, status=302)

        def do_POST(self):
            received.append((self.headers["Host"], self.path, self.client_address[0]))
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            assert self.path == prefix + "/v1/monitor/ingest"
            self.reply({"accepted": len(body["signals"]), "duplicates": 0, "incidents": []})

        def log_message(self, *_):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    ssl_server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_server.load_cert_chain(cert_path, key_path)
    ssl_server.set_servername_callback(lambda _, name, __: tls_names.append(name))
    server.socket = ssl_server.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    resolver = socket.getaddrinfo
    resolved = []

    def guard_resolver(host, *args, **kwargs):
        resolved.append(host)
        assert host == "127.0.0.1", "Unexpected DNS or non-loopback network target"
        return resolver(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", guard_resolver)
    url = f"https://app.argus.test:{port}" + prefix
    context = reader.control_context(url, cert)
    transport = reader.control_transport(url, context)
    try:
        with httpx.Client(transport=transport, follow_redirects=False, trust_env=False, timeout=3) as client:
            if hostname == "app.argus.test":
                response = client.get(url + "/reader-ready")
                assert response.status_code == 200
                assert received == [(f"app.argus.test:{port}", prefix + "/reader-ready", "127.0.0.1")]
                with pytest.raises(Blocked):
                    client.get(f"https://other.invalid:{port}/reader-ready")
                with pytest.raises(Blocked):
                    client.get(url + "/reader-ready", headers={"Host": "wrong.invalid"})
                with pytest.raises(Blocked):
                    client.get(url + "/reader-ready", extensions={"sni_hostname": "wrong.invalid"})
            else:
                with pytest.raises(httpcore.ConnectError):
                    client.get(url + "/reader-ready")
                assert not received
            assert tls_names == ["app.argus.test"]
            assert resolved == ["127.0.0.1"]
        if hostname == "app.argus.test":
            sink = reader.PrivateSink(SimpleNamespace(control_url=url, workspace_id="a" * 36), "fixture-token", context)
            try:
                assert sink.config()["managed_connector_active"] is True
                sink.send([SimpleNamespace(model_dump=lambda mode: {"synthetic": 1})])
                assert [row[1] for row in received] == [
                    prefix + "/reader-ready",
                    prefix + "/v1/infrastructure/reader-ready",
                    prefix + "/v1/monitor/ingest",
                ]
                with pytest.raises(Blocked):
                    sink.query("GET", "/wrong")
                assert resolved == ["127.0.0.1"] * 3
                assert tls_names == ["app.argus.test"] * 3
                redirect_ready[0] = True
                with pytest.raises(Blocked):
                    sink.config()
                assert received[-1][1] == prefix + "/v1/infrastructure/reader-ready"
                assert len(received) == 4  # Redirect forbidden; no second HTTP request.
            finally:
                sink.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


@pytest.mark.parametrize(
    "url",
    [
        "https://app.argus.test:8443/backend/",
        "https://app.argus.test:8443/backend/v1",
        "https://app.argus.test:8443/other",
        "https://app.argus.test:8443/%62ackend",
        "https://app.argus.test:8443/backend/../other",
        "https://app.argus.test:8443/backend?redirect=1",
        "https://app.argus.test:8443/backend?",
        "https://app.argus.test:8443/backend#",
        "https://app.argus.test:8443/back\nend",
        "https://127.0.0.1:8443/backend",
        "https://@app.argus.test:8443/backend",
        "https://[::1]:8443/backend",
    ],
)
def test_unapproved_backend_route_blocked(fixture, wire, capsys, url):
    fixture[1]["control_url"] = url
    assert reader.main(arguments(fixture, "status")) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "blocked"
    assert not wire[0] and not FakeSession.instances
