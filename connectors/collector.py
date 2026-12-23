"""Outbound-only collector for customer-managed Kubernetes/Prometheus/Loki.

Install in a dedicated namespace using a read-only ServiceAccount. The
operator configures trusted endpoints and credentials locally; the control
plane receives only bounded, redacted observations and never cluster tokens.
"""

from __future__ import annotations
import hashlib
import os
import re
import time
from pathlib import Path
import httpx
from argus.production import Signal, redact, NAME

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
        if self.control and not self.control.startswith(("https://", "http://127.0.0.1:", "http://argus-api:")):
            raise ValueError("Control plane requires HTTPS or explicit local deployment")
        self.prom = os.environ.get("ARGUS_MONITOR_PROMETHEUS_URL", "").rstrip("/")
        self.loki = os.environ.get("ARGUS_MONITOR_LOKI_URL", "").rstrip("/")
        self.github = os.environ.get("ARGUS_MONITOR_GITHUB_REPO", "")
        self.client = client or httpx.Client(timeout=8, follow_redirects=False)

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
            verify=ca, timeout=8, follow_redirects=False, headers={"Authorization": "Bearer " + key}
        ) as client:
            response = client.get(base + f"/api/v1/namespaces/{self.namespace}/pods")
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
                            "ready": all(x.get("ready") for x in states),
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
            "https://api.github.com/repos/" + self.github + "/commits", params={"per_page": 5}, headers=headers
        )
        r.raise_for_status()
        return [
            self.observation(
                "github",
                "deployment",
                service,
                {"sha": x["sha"], "message": x.get("commit", {}).get("message", "")},
                external_id=identity("github", x["sha"]),
            )
            for x in r.json()[:5]
        ]

    def collect(self):
        output = []
        failures = []
        for name, fn in [
            ("prometheus", self.prometheus),
            ("kubernetes", self.kubernetes),
            ("loki", self.logs),
            ("github", self.deployments),
        ]:
            try:
                output.extend(fn())
            except Exception as exc:
                failures.append({"source": name, "error": type(exc).__name__})
        return output, failures

    def send(self, observations):
        if not self.control or not self.token:
            raise ValueError("Connector control URL/token not configured")
        result = []
        for start in range(0, len(observations), 100):
            r = self.client.post(
                self.control + "/v1/monitor/ingest",
                headers={"Authorization": "Bearer " + self.token},
                json={"signals": [o.model_dump() for o in observations[start : start + 100]]},
            )
            r.raise_for_status()
            result.append(r.json())
        return result


def main():
    collector = Collector()
    while True:
        observations, failures = collector.collect()
        if observations:
            try:
                collector.send(observations)
            except (httpx.HTTPError, ValueError) as exc:
                failures.append({"source": "control", "error": type(exc).__name__})
        # Only aggregate error names are printed. No logs, tokens or credentials.
        print({"observations": len(observations), "source_failures": failures}, flush=True)
        time.sleep(30)


if __name__ == "__main__":
    main()
