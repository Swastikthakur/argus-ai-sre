"""Outbound-only collector for customer-managed Kubernetes/Prometheus/Loki.

Install in a dedicated namespace using a read-only ServiceAccount. The
operator configures trusted endpoints and credentials locally; the control
plane receives only bounded, redacted observations and never cluster tokens.
"""

from __future__ import annotations
import hashlib
import os
import re
from datetime import datetime
import time
from pathlib import Path
from urllib.parse import urlsplit
import httpx
from argus.production import alertmanager_instance_key, Signal, redact, NAME

WINDOWS = ("5m", "30m", "1h", "6h")
METRIC = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_:]{0,100}$")


def identity(*parts):
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()


class Collector:
    def __init__(self, client=None):
        self.namespace = os.environ.get("ARGUS_MONITOR_NAMESPACE", "default")
        if not NAME.fullmatch(self.namespace):
            raise ValueError("Invalid namespace")
        self.services = [s for s in os.environ.get("ARGUS_MONITOR_SERVICES", "").split(",") if NAME.fullmatch(s)]
        self.metric = os.getenv("ARGUS_HTTP_COUNTER", "http_requests_total")
        if not METRIC.fullmatch(self.metric):
            raise ValueError("Invalid metric name")
        self.control = os.environ.get("ARGUS_CONTROL_URL", "").rstrip("/")
        self.token = os.environ.get("ARGUS_CONNECTOR_TOKEN", "")
        self.token_file = os.getenv("ARGUS_CONNECTOR_TOKEN_FILE", "")
        self.managed = os.getenv("ARGUS_MANAGED_CONNECTOR") == "1"
        if self.control:
            parsed = urlsplit(self.control)
            # Plain HTTP is only for isolated labs explicitly opting in.
            local = os.getenv("ARGUS_ALLOW_LOCAL_HTTP") == "1" and (
                parsed.hostname in {"localhost", "127.0.0.1", "argus-api"}
                or (parsed.hostname or "").endswith(".svc.cluster.local")
            )
            if (
                not parsed.hostname
                or parsed.username
                or parsed.password
                or parsed.query
                or parsed.fragment
                or (parsed.scheme != "https" and not (local and parsed.scheme == "http"))
            ):
                raise ValueError("Control plane requires HTTPS or explicit local lab deployment")
        self.prom = os.environ.get("ARGUS_MONITOR_PROMETHEUS_URL", "").rstrip("/")
        self.loki = os.environ.get("ARGUS_MONITOR_LOKI_URL", "").rstrip("/")
        self.github = os.environ.get("ARGUS_MONITOR_GITHUB_REPO", "")
        self.alertmanager = os.environ.get("ARGUS_MONITOR_ALERTMANAGER_URL", "").rstrip("/")
        self.status = {}
        self.discovered_services = 0
        self.client = client or httpx.Client(timeout=8, follow_redirects=False, trust_env=False)

    def observation(self, source, kind, service, payload, observed=None, external_id=None):
        observed = observed or time.time()
        return Signal(
            source=source,
            kind=kind,
            namespace=self.namespace,
            service=service,
            observed=observed,
            external_id=external_id
            or identity(source, kind, self.namespace, service, int(observed // 30), str(payload)),
            payload=redact(payload),
        )

    def query(self, expression):
        if not self.prom:
            return []
        r = self.client.get(self.prom + "/api/v1/query", params={"query": expression})
        r.raise_for_status()
        return r.json()["data"]["result"]

    def prometheus(self):
        observations = []
        selector = '{namespace="' + self.namespace + '"}'
        error_selector = '{namespace="' + self.namespace + '",status=~"5.."}'
        for window in WINDOWS:
            total = {
                v["metric"].get("service"): float(v["value"][1])
                for v in self.query(f"sum by(service) (increase({self.metric}{selector}[{window}]))")
            }
            errors = {
                v["metric"].get("service"): float(v["value"][1])
                for v in self.query(f"sum by(service) (increase({self.metric}{error_selector}[{window}]))")
            }
            for service, count in total.items():
                if service and NAME.fullmatch(service) and (not self.services or service in self.services):
                    observations.append(
                        self.observation(
                            "prometheus",
                            "window",
                            service,
                            {
                                "window": window,
                                "total": max(0, count),
                                "errors": min(max(0, errors.get(service, 0)), max(0, count)),
                            },
                        )
                    )
        return observations

    def kubernetes(self):
        host = os.getenv("KUBERNETES_SERVICE_HOST")
        if not host:
            return []
        port = os.getenv("KUBERNETES_SERVICE_PORT_HTTPS", "443")
        # Use the mounted service-account identity, never sent outside the cluster.
        key = Path("/var/run/secrets/kubernetes.io/serviceaccount/token").read_text().strip()
        ca = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
        base = f"https://{host}:{port}"
        observations = []
        with httpx.Client(
            verify=ca, timeout=8, follow_redirects=False, trust_env=False, headers={"Authorization": "Bearer " + key}
        ) as client:
            response = client.get(base + f"/api/v1/namespaces/{self.namespace}/pods", params={"limit": 200})
            response.raise_for_status()
            for pod in response.json().get("items", [])[:200]:
                meta = pod.get("metadata", {})
                status = pod.get("status", {})
                labels = meta.get("labels", {})
                service = labels.get("app.kubernetes.io/name") or labels.get("app")
                if not service or not NAME.fullmatch(service) or (self.services and service not in self.services):
                    continue
                states = status.get("containerStatuses", [])
                # Never collect environment variables, secret objects, or pod specifications.
                observations.append(
                    self.observation(
                        "kubernetes",
                        "inventory",
                        service,
                        {
                            "phase": status.get("phase"),
                            "ready": bool(states) and all(x.get("ready") for x in states),
                            "restart_count": sum(x.get("restartCount", 0) for x in states),
                            "pod": meta.get("name", ""),
                        },
                    )
                )
        return observations

    def logs(self):
        if not self.loki:
            return []
        query = '{namespace="' + self.namespace + '"}'
        r = self.client.get(
            self.loki + "/loki/api/v1/query_range",
            params={"query": query, "limit": 100, "start": str(int((time.time() - 60) * 1e9))},
        )
        r.raise_for_status()
        observations = []
        for stream in r.json().get("data", {}).get("result", []):
            labels = stream.get("stream", {})
            service = labels.get("service") or labels.get("app")
            if not service or not NAME.fullmatch(service) or (self.services and service not in self.services):
                continue
            for ts, line in stream.get("values", [])[:30]:
                observations.append(
                    self.observation(
                        "loki",
                        "log",
                        service,
                        {"message": line, "severity": labels.get("level", "unknown").lower()},
                        float(ts) / 1e9,
                        identity("loki", service, ts, line),
                    )
                )
        return observations[:100]

    def deployments(self):
        if not self.github:
            return []
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", self.github):
            raise ValueError("Invalid configured repository")
        service = self.services[0] if len(self.services) == 1 else None
        if not service:
            return []
        headers = {"Accept": "application/vnd.github+json"}
        key = os.getenv("ARGUS_GITHUB_READ_TOKEN")
        if key:
            headers["Authorization"] = "Bearer " + key
        r = self.client.get(
            "https://api.github.com/repos/" + self.github + "/deployments", params={"per_page": 5}, headers=headers
        )
        r.raise_for_status()
        return [
            self.observation(
                "github",
                "deployment",
                service,
                {"sha": x["sha"], "environment": x.get("environment", ""), "deployment_id": x["id"]},
                external_id=identity("github", x["id"]),
            )
            for x in r.json()[:5]
        ]

    def alerts(self):
        if not self.alertmanager:
            return []
        r = self.client.get(self.alertmanager + "/api/v2/alerts", params={"active": "true", "silenced": "false"})
        r.raise_for_status()
        output = []
        for item in r.json()[:100]:
            labels = item.get("labels", {})
            service = labels.get("service")
            if labels.get("namespace") != self.namespace or not service or not NAME.fullmatch(service):
                continue
            if self.services and service not in self.services:
                continue
            try:
                instance_key = alertmanager_instance_key(item.get("fingerprint"), labels)
                starts = item.get("startsAt")
                observed = datetime.fromisoformat(starts.replace("Z", "+00:00")).timestamp() if starts else time.time()
            except (ValueError, TypeError, AttributeError):
                continue
            output.append(
                self.observation(
                    "alertmanager",
                    "alert",
                    service,
                    {
                        "status": "firing",
                        "alertname": labels.get("alertname", "Alert"),
                        "alert_instance": instance_key,
                        "summary": item.get("annotations", {}).get("summary", ""),
                        "severity": labels.get("severity", ""),
                    },
                    observed=observed,
                    external_id=identity("alertmanager", instance_key, item.get("startsAt")),
                )
            )
        return output

    def collect(self):
        output = []
        failures = []
        self.status = {}
        for name, enabled, fn in [
            ("prometheus", bool(self.prom), self.prometheus),
            ("kubernetes", bool(os.getenv("KUBERNETES_SERVICE_HOST")), self.kubernetes),
            ("loki", bool(self.loki), self.logs),
            ("github", bool(self.github) and len(self.services) == 1, self.deployments),
            ("alertmanager", bool(self.alertmanager), self.alerts),
        ]:
            if not enabled:
                self.status[name] = "disabled"
                continue
            try:
                output.extend(fn())
                self.status[name] = "healthy"
            except Exception as exc:
                self.status[name] = "degraded"
                failures.append({"source": name, "error": type(exc).__name__})
        self.discovered_services = len({r.service for r in output})
        # OpenTelemetry exporters use the separate authenticated OTLP endpoint.
        self.status["opentelemetry"] = "disabled"
        return output[:1600], failures

    def authorization(self):
        token = Path(self.token_file).read_text().strip() if self.token_file else self.token
        if not self.control or not token:
            raise ValueError("Connector control URL/token not configured")
        return {"Authorization": "Bearer " + token}

    def heartbeat(self):
        if not self.managed:
            return
        r = self.client.post(
            self.control + "/v1/infrastructure/heartbeat",
            headers=self.authorization(),
            json={
                "integrations": self.status,
                "discovered_services": self.discovered_services,
            },
        )
        r.raise_for_status()
        return r.json()

    def send(self, observations):
        headers = self.authorization()
        result = []
        for start in range(0, len(observations), 100):
            r = self.client.post(
                self.control + "/v1/monitor/ingest",
                headers=headers,
                json={"signals": [o.model_dump() for o in observations[start : start + 100]]},
            )
            r.raise_for_status()
            result.append(r.json())
        return result


def main():
    collector = Collector()
    while True:
        observations, failures = collector.collect()
        try:
            if observations:
                collector.send(observations)
            collector.status["ingest"] = "healthy"
        except (httpx.HTTPError, ValueError, OSError) as exc:
            collector.status["ingest"] = "degraded"
            failures.append({"source": "control", "error": type(exc).__name__})
        try:
            collector.heartbeat()
            Path("/tmp/argus-connector-heartbeat").touch()
        except (httpx.HTTPError, ValueError, OSError) as exc:
            failures.append({"source": "heartbeat", "error": type(exc).__name__})
        # Only aggregate error names are printed. No logs, tokens or credentials.
        print({"observations": len(observations), "source_failures": failures}, flush=True)
        time.sleep(30)


if __name__ == "__main__":
    main()
