"""Read-only provider calls and temporal deployment evidence, using synthetic responses."""

from datetime import datetime, timedelta, timezone
import json
import time

import httpx
import pytest
from argus.production import Signal
from connectors.aws_events import EventConfig, bitbucket_events, ecs_events
from argus.external_investigation import correlate, rank


@pytest.fixture
def config():
    return EventConfig.model_validate(
        {
            "namespace": "pilot",
            "region": "ap-south-1",
            "ecs": [{"service": "api", "cluster": "private-cluster", "service_name": "private-api"}],
            "bitbucket": [
                {
                    "service": "api",
                    "workspace": "private-workspace",
                    "repository": "private-repo",
                    "environment_uuid": "{00000000-0000-0000-0000-000000000001}",
                }
            ],
        }
    )


def test_ecs_observation_omits_arns_task_definitions_and_messages(config):
    now = time.time()
    dt = datetime.fromtimestamp(now, timezone.utc) - timedelta(minutes=5)

    class ECS:
        def describe_services(self, **kwargs):
            assert kwargs == {"cluster": "private-cluster", "services": ["private-api"]}
            return {
                "services": [
                    {
                        "serviceName": "private-api",
                        "serviceArn": "unset-secret-arn",
                        "deployments": [
                            {
                                "id": "private-id",
                                "createdAt": dt,
                                "rolloutState": "COMPLETED",
                                "taskDefinition": "private-task-definition",
                            }
                        ],
                        "events": [{"message": "private event body"}],
                    }
                ]
            }

    rows, bad = ecs_events(config, ECS(), now)
    assert not bad and len(rows) == 1
    assert rows[0].source == "ecs" and rows[0].observed == dt.timestamp()
    assert rows[0].payload == {"event": "deployment_attempt", "status": "completed"}
    assert "private" not in json.dumps(rows[0].model_dump())


def test_bitbucket_actual_deployment_endpoint_scoped_environment_and_no_redirect(config):
    now = time.time()
    dt = datetime.fromtimestamp(now, timezone.utc) - timedelta(minutes=5)
    calls = []

    def respond(req):
        calls.append(req)
        assert (
            req.method == "GET"
            and req.url.host == "api.bitbucket.org"
            and req.url.path == "/2.0/repositories/private-workspace/private-repo/deployments"
        )
        assert req.headers["Authorization"] == "Bearer fixture-token"
        return httpx.Response(
            200,
            json={
                "values": [
                    {
                        "uuid": "private-deployment",
                        "environment": {"uuid": config.bitbucket[0].environment_uuid},
                        "state": {
                            "name": "COMPLETED",
                            "status": {"name": "SUCCESSFUL"},
                            "start_date": dt.isoformat(),
                            "deployer": {"email": "private@example.test"},
                        },
                    },
                    {
                        "uuid": "another-env",
                        "environment": {"uuid": "{00000000-0000-0000-0000-000000000002}"},
                        "state": {"name": "COMPLETED", "status": {"name": "SUCCESSFUL"}, "start_date": dt.isoformat()},
                    },
                ],
                "next": "https://untrusted.example.test/next",
            },
        )

    with httpx.Client(transport=httpx.MockTransport(respond), follow_redirects=False) as client:
        rows, bad = bitbucket_events(config, client, "fixture-token", now)
    assert bad and len(calls) == 1 and len(rows) == 1
    assert rows[0].source == "bitbucket" and rows[0].payload == {"event": "deployment_attempt", "status": "completed"}
    assert "private" not in json.dumps(rows[0].model_dump())


def test_event_time_correlation_and_llm_privacy(config, monkeypatch):
    now = time.time()
    row = Signal(
        source="ecs",
        kind="deployment",
        namespace="pilot",
        service="api",
        external_id="event1",
        observed=now - 30,
        payload={"event": "deployment_attempt", "status": "completed"},
    )
    failure = {
        "id": "error-1",
        "source": "cloudwatch",
        "kind": "window",
        "namespace": "pilot",
        "service": "api",
        "observed": now,
        "payload": {"window": "5m", "total": 100, "errors": 50, "scope": "alb_target_selected_requests"},
    }
    state = correlate(
        {"service": "api", "detected": now, "evidence": [{"id": "deployment-1", **row.model_dump()}, failure]}
    )
    assert state["deployments"][0]["plausible_precedent"] is True
    monkeypatch.setenv("ARGUS_PROVIDER", "groq")
    ranked = rank(state)
    assert ranked["usage"]["provider"] == "deterministic_aws_privacy"
    payload = row.model_dump()
    payload["payload"]["task_definition"] = "private"
    with pytest.raises(ValueError):
        Signal.model_validate(payload)
