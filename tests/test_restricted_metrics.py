"""Synthetic restricted metrics profile: never connect to a real AWS or customer DB."""

import os
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException, Response
from sqlalchemy import select
from argus import db, production, restricted_metrics as rm, security_controls as retention
from argus.security_models import RetentionPolicy
from argus import infrastructure
from argus.restricted_topology import numeric_snapshot
from argus.connector_models import ManagedConnector


class RestrictedMetricsTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.env = patch.dict(
            os.environ,
            {
                "ARGUS_PRODUCTION": "1",
                "ARGUS_PUBLIC_DEMO": "0",
                "ARGUS_PROVIDER": "deterministic",
                "ARGUS_RESTRICTED_METRICS_ONLY": "1",
            },
            clear=True,
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        db.configure("sqlite:///" + str(Path(self.dir.name) / "fixture.db"))
        db.init_db()
        self.addCleanup(db.engine.dispose)
        with db.Session() as s:
            w = db.Workspace(token_hash="a" * 64)
            other = db.Workspace(token_hash="b" * 64)
            s.add_all([w, other])
            s.flush()
            self.tenant = w.id
            self.other = other.id
            s.commit()
        body = infrastructure.ConnectorInput(name=rm.CONNECTOR_NAME, environment=rm.NAMESPACE)
        self.connector = infrastructure.register(body, Response(), self.tenant)
        self.other_connector = infrastructure.register(body, Response(), self.other)
        self.auth = "Bearer " + self.connector["token"]
        self.other_auth = "Bearer " + self.other_connector["token"]

    def ingest(self, tenant, batch):
        return production.ingest(tenant, batch, authorization=self.auth if tenant == self.tenant else self.other_auth)

    def signal(self, key="a", **overrides):
        fields = {
            "source": "cloudwatch",
            "kind": "inventory",
            "namespace": "metrics-pilot",
            "service": "resource-01",
            "external_id": key * 64,
            "observed": db.now(),
            "payload": {
                "resource_type": "ecs",
                "metrics": {"CPUUtilization": 12.0, "MemoryUtilization": 25.0},
                "missing": [],
            },
        }
        return production.Signal.model_validate(fields | overrides)

    def test_numeric_only_no_derived_and_on_demand_inventory(self):
        rm.assert_clean()
        good = production.Batch(signals=[self.signal()])
        self.assertEqual(self.ingest(self.tenant, good)["accepted"], 1)
        alarm = self.signal("b", kind="alert", payload={"alertname": "alarm-01", "status": "firing"})
        self.assertEqual(self.ingest(self.tenant, production.Batch(signals=[alarm]))["incidents"], [])
        self.assertEqual(len(production.inventory(self.tenant)), 1)
        self.assertEqual(len(production.signal_list(self.tenant)), 2)
        self.assertEqual(production.sweep(self.tenant), [])
        with db.Session() as s:
            self.assertIsNone(s.scalar(select(db.Incident).limit(1)))
            self.assertIsNone(s.scalar(select(db.MonitoredService).limit(1)))
            db.record_audit(s, self.tenant, "fixture", service="forbidden", reason="do not retain", count=1)
            s.commit()
            row = s.scalar(select(db.Audit).where(db.Audit.event == "fixture"))
            self.assertEqual(row.payload, {"count": 1})
        rm.assert_clean()
        for bad in (
            self.signal("c", service="named-system"),
            self.signal("d", source="loki", kind="log", payload={"message": "unapproved"}),
            self.signal("e", kind="alert", payload={"alertname": "identifying-alarm", "status": "firing"}),
        ):
            with self.assertRaises(HTTPException):
                self.ingest(self.tenant, production.Batch(signals=[bad]))
        self.assertEqual(len(production.signal_list(self.tenant)), 2)
        self.assertFalse(rm.allow_route("POST", "/v1/otlp/traces"))
        self.assertFalse(rm.allow_route("POST", "/v1/incidents/fixture/investigate"))
        self.assertFalse(rm.allow_route("POST", "/v1/auth/connector"))
        self.assertTrue(rm.allow_route("POST", "/v1/auth/browser/exchange"))
        self.assertTrue(rm.allow_route("POST", "/v1/infrastructure/heartbeat"))
        self.assertTrue(rm.allow_route("POST", "/v1/infrastructure/connectors"))
        with self.assertRaises(HTTPException):
            production.ingest(self.tenant, good, authorization=self.other_auth)
        with self.assertRaises(HTTPException):
            infrastructure.register(
                infrastructure.ConnectorInput(name=rm.CONNECTOR_NAME, environment=rm.NAMESPACE), Response(), self.tenant
            )
        good_heartbeat = infrastructure.Heartbeat(
            integrations={"cloudwatch": "healthy", "ingest": "healthy"}, discovered_services=19
        )
        self.assertEqual(infrastructure.heartbeat(good_heartbeat, self.auth, self.tenant)["status"], "online")
        for bad in (
            infrastructure.Heartbeat(integrations={"loki": "healthy"}, discovered_services=1),
            infrastructure.Heartbeat(
                integrations={"cloudwatch": "healthy", "ingest": "healthy"}, discovered_services=21
            ),
        ):
            with self.assertRaises((HTTPException, ValueError)):
                infrastructure.heartbeat(bad, self.auth, self.tenant)
        rm.assert_clean()
        rotated = infrastructure.rotate(self.connector["id"], Response(), self.tenant)
        with self.assertRaises(HTTPException):
            production.ingest(self.tenant, good, authorization=self.auth)
        self.assertEqual(
            production.ingest(self.tenant, good, authorization="Bearer " + rotated["token"])["duplicates"], 1
        )

    def test_reader_ready_active_managed_token_and_workspace(self):
        response = Response()
        self.assertEqual(
            infrastructure.reader_ready(response, self.auth, self.tenant),
            {
                "public": False,
                "production": True,
                "restricted_metrics_only": True,
                "provider": "deterministic",
                "managed_connector_active": True,
            },
        )
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        with self.assertRaises(HTTPException):
            infrastructure.reader_ready(Response(), self.other_auth, self.tenant)
        with patch.dict(os.environ, {"ARGUS_PROVIDER": "cloud"}):
            with self.assertRaises(HTTPException):
                infrastructure.reader_ready(Response(), self.auth, self.tenant)
        infrastructure.rotate(self.connector["id"], Response(), self.tenant)
        with self.assertRaises(HTTPException):
            infrastructure.reader_ready(Response(), self.auth, self.tenant)

    def test_numeric_topology_bounds_and_isolation(self):
        now = db.now()
        self.assertEqual(numeric_snapshot(self.tenant)["nodes"], [])
        self.ingest(self.tenant, production.Batch(signals=[
            self.signal("a", observed=now-30),
            self.signal("b", observed=now-20),
            self.signal("c", kind="window", observed=now-10,
                        payload={"window": "5m", "total": 10, "errors": 1, "scope": "alb_target_selected_requests"}),
            self.signal("d", kind="window", service="resource-03",
                        payload={"window": "5m", "total": 20, "errors": 0, "scope": "alb_target_selected_requests"}),
            self.signal("e", service="resource-04", observed=now-86401),
            self.signal("f", service="resource-05", observed=now+200),
            self.signal("1", kind="alert", service="resource-06", payload={"alertname": "alarm-01", "status": "firing"}),
        ]))
        self.ingest(self.other, production.Batch(signals=[self.signal("a", service="resource-02")]))
        graph = numeric_snapshot(self.tenant)
        self.assertEqual([n["service"] for n in graph["nodes"]], ["resource-01", "resource-03"])
        self.assertEqual(graph["nodes"][0]["evidence"][0]["last_seen"], now-20)
        self.assertIsNone(graph["nodes"][1]["resource_type"])
        self.assertEqual(graph["edges"], [])
        self.assertEqual(graph["dependencies"], "unknown")
        self.assertEqual([n["service"] for n in numeric_snapshot(self.other)["nodes"]], ["resource-02"])
        rm.assert_clean()
        # Simulate corrupt storage. Neither aliases nor invalid payloads can leak.
        with db.Session() as session:
            for service, digest, payload in [
                ("raw-name", "7"*64, self.signal().payload),
                ("resource-07", "8"*64, {"resource_type": "raw-name", "metrics": {}, "missing": []}),
                ("resource-08", "raw-id", self.signal().payload),
            ]:
                session.add(db.ExternalSignal(tenant=self.tenant, namespace=rm.NAMESPACE,
                    service=service, external_id=digest, source="cloudwatch", kind="inventory",
                    observed=now, payload=payload))
            session.commit()
        self.assertEqual(numeric_snapshot(self.tenant)["nodes"], graph["nodes"])
        with db.Session() as session:
            session.query(db.ExternalSignal).filter(db.ExternalSignal.external_id.in_(["7"*64, "8"*64, "raw-id"])).delete()
            session.commit()
        rm.disconnect(self.tenant, confirm=True)
        self.assertEqual(numeric_snapshot(self.tenant)["nodes"], [])
        self.assertEqual(len(numeric_snapshot(self.other)["nodes"]), 1)

    def test_owner_manifest_is_opt_in_and_fail_closed(self):
        now = int(db.now())
        config_digest = "a" * 64
        path = Path(self.dir.name) / "architecture.json"
        manifest = {
            "version": 1, "workspace_id": self.tenant, "approved_config_sha256": config_digest,
            "approved_at": now - 30, "expires_at": now + 7200,
            "resources": [
                {"alias": "resource-01", "resource_type": "ecs"},
                {"alias": "resource-02", "resource_type": "rds"},
            ],
            "edges": [{"source": "resource-01", "target": "resource-02",
                       "relation": "stores", "provenance": "owner-verified-configuration"}],
        }

        def install(data):
            content = json.dumps(data).encode()
            path.write_bytes(content)
            path.chmod(0o600)
            os.environ["ARGUS_RESTRICTED_TOPOLOGY_MANIFEST_SHA256"] = hashlib.sha256(content).hexdigest()

        install(manifest)
        os.environ["ARGUS_RESTRICTED_TOPOLOGY_MANIFEST_PATH"] = str(path)
        os.environ["ARGUS_RESTRICTED_TOPOLOGY_APPROVED_CONFIG_SHA256"] = config_digest
        self.assertEqual(numeric_snapshot(self.tenant)["nodes"], [])
        os.environ["ARGUS_RESTRICTED_TOPOLOGY_MANIFEST_ENABLED"] = "1"
        result = numeric_snapshot(self.tenant)
        self.assertEqual(result["manifest_status"], "approved")
        self.assertEqual(result["dependencies"], "owner-supplied")
        self.assertIsNone(result["nodes"][0]["last_seen"])
        self.assertEqual(result["nodes"][0]["evidence"], [])
        self.assertEqual(result["edges"][0]["provenance"], "owner-verified-configuration")
        self.assertNotIn(config_digest, json.dumps(result))
        self.assertEqual(numeric_snapshot(self.other)["nodes"], [])
        self.assertEqual(numeric_snapshot(self.other)["edges"], [])
        self.ingest(self.tenant, production.Batch(signals=[self.signal()]))
        result = numeric_snapshot(self.tenant)
        self.assertIsNotNone(result["nodes"][0]["last_seen"])
        self.assertEqual(result["nodes"][0]["resource_type"], "ecs")
        self.assertIsNone(result["nodes"][1]["last_seen"])
        for invalid in (
            manifest | {"workspace_id": self.other},
            manifest | {"approved_config_sha256": "b"*64},
            manifest | {"approved_at": now-100, "expires_at": now-1},
            manifest | {"edges": [manifest["edges"][0] | {"target": "resource-03"}]},
            manifest | {"resources": [manifest["resources"][0] | {"alias": "raw-name"}]},
            manifest | {"resources": [manifest["resources"][0] | {"resource_type": "rds"}, manifest["resources"][1]]},
            manifest | {"unexpected": "raw-private-value"},
        ):
            install(invalid)
            invalid_result = numeric_snapshot(self.tenant)
            self.assertEqual(invalid_result["manifest_status"], "unavailable")
            self.assertEqual(invalid_result["dependencies"], "unknown")
            self.assertEqual(invalid_result["edges"], [])
            self.assertEqual(len(invalid_result["nodes"]), 1)
        install(manifest)
        os.environ["ARGUS_RESTRICTED_TOPOLOGY_MANIFEST_SHA256"] = "f"*64
        self.assertEqual(numeric_snapshot(self.tenant)["edges"], [])
        # Window evidence is specific to ALB target requests, so a configured
        # non-ALB resource cannot be accepted even without observed inventory.
        self.ingest(self.tenant, production.Batch(signals=[
            self.signal("b", service="resource-02", kind="window",
                        payload={"window": "5m", "total": 10, "errors": 1, "scope": "alb_target_selected_requests"}),
        ]))
        install(manifest)
        contradicted = numeric_snapshot(self.tenant)
        self.assertEqual(contradicted["manifest_status"], "unavailable")
        self.assertEqual(contradicted["edges"], [])
        self.assertIsNone(contradicted["manifest_valid_until"])
        # Effective validity is also provided when there are no approved edges.
        manifest = manifest | {
            "resources": [manifest["resources"][0], {"alias": "resource-02", "resource_type": "alb"}],
            "edges": [],
        }
        install(manifest)
        no_edges = numeric_snapshot(self.tenant)
        self.assertEqual(no_edges["manifest_status"], "approved")
        self.assertEqual(no_edges["manifest_valid_until"], manifest["expires_at"])
        self.assertEqual(no_edges["edges"], [])
        install(manifest)
        path.chmod(0o644)
        self.assertEqual(numeric_snapshot(self.tenant)["edges"], [])
        install(manifest)
        rm.disconnect(self.tenant, confirm=True)
        self.assertEqual(numeric_snapshot(self.tenant)["nodes"], [])
        self.assertEqual(numeric_snapshot(self.tenant)["edges"], [])

    def test_expired_hidden_and_pruned_disconnect_is_scoped(self):
        batch = production.Batch(signals=[self.signal()])
        self.ingest(self.tenant, batch)
        self.ingest(self.other, batch)
        with db.Session() as s:
            row = s.scalar(select(db.ExternalSignal).where(db.ExternalSignal.tenant == self.tenant))
            row.observed = db.now() - 30 * 86400
            s.commit()
        self.assertEqual(production.signal_list(self.tenant), [])
        self.assertEqual(production.inventory(self.tenant), [])
        self.assertEqual(retention.enforce_retention(), 1)
        self.assertEqual(len(production.signal_list(self.other)), 1)
        self.ingest(self.tenant, production.Batch(signals=[self.signal("b")]))
        with self.assertRaises(HTTPException):
            retention.set_retention(retention.RetentionInput(raw_signal_days=30), self.tenant)
        self.assertFalse(rm.disconnect(self.tenant)["changed"])
        self.assertEqual(rm.disconnect(self.tenant, confirm=True)["signals_removed"], 1)
        self.assertEqual(production.signal_list(self.tenant), [])
        self.assertEqual(len(production.signal_list(self.other)), 1)
        with self.assertRaises(HTTPException):
            self.ingest(self.tenant, production.Batch(signals=[self.signal("c")]))
        with self.assertRaises(HTTPException):
            retention.set_retention(retention.RetentionInput(raw_signal_days=29), self.tenant)
        with db.Session() as s:
            self.assertEqual(s.get(RetentionPolicy, self.tenant).raw_signal_days, 0)
            self.assertIsNone(s.scalar(select(ManagedConnector).where(ManagedConnector.tenant == self.tenant)))
            self.assertIsNotNone(s.scalar(select(ManagedConnector).where(ManagedConnector.tenant == self.other)))
        with self.assertRaises(HTTPException):
            infrastructure.register(
                infrastructure.ConnectorInput(name=rm.CONNECTOR_NAME, environment=rm.NAMESPACE), Response(), self.tenant
            )

    def test_shortened_retention_is_immediate_and_irreversible(self):
        self.ingest(self.tenant, production.Batch(signals=[self.signal()]))
        with db.Session() as s:
            row = s.scalar(select(db.ExternalSignal).where(db.ExternalSignal.tenant == self.tenant))
            row.observed = db.now() - 2 * 86400
            s.commit()
        retention.set_retention(retention.RetentionInput(raw_signal_days=1), self.tenant)
        self.assertEqual(production.signal_list(self.tenant), [])
        self.assertEqual(production.inventory(self.tenant), [])
        with self.assertRaises(HTTPException):
            retention.set_retention(retention.RetentionInput(raw_signal_days=2), self.tenant)
        with self.assertRaises(HTTPException):
            self.ingest(self.tenant, production.Batch(signals=[self.signal("b", observed=db.now() - 2 * 86400)]))
        self.assertEqual(retention.enforce_retention(), 1)

    def test_refuses_existing_generic_data_without_deleting(self):
        with db.Session() as s:
            incident = db.Incident(
                tenant=self.tenant, service="fixture", source="external", title="fixture", severity="P1"
            )
            s.add(incident)
            s.commit()
        with self.assertRaisesRegex(RuntimeError, "fresh dedicated"):
            rm.assert_clean()
        with db.Session() as s:
            self.assertIsNotNone(s.scalar(select(db.Incident).limit(1)))
