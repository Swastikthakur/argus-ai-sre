import json

import httpx
import pytest

from argus import db
from argus.enterprise_models import Organization, OrganizationWorkspace
from argus.safety import create_workspace
from packages.agents import investigate as engine


@pytest.fixture
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_PROVIDER", "synthetic_fallback")
    monkeypatch.setenv("ARGUS_PUBLIC_DEMO", "0")
    monkeypatch.setenv("ARGUS_PRODUCTION", "0")
    monkeypatch.setenv("ARGUS_SYNTHETIC_EVALUATION", "1")
    monkeypatch.setenv("ARGUS_NVIDIA_TRIAL_CONFIRMED", "1")
    monkeypatch.setenv("ARGUS_DAILY_AI_CALLS", "10")
    for name in ("ARGUS_OPENROUTER_API_KEY", "ARGUS_NVIDIA_API_KEY", "ARGUS_LLM_API_KEY"):
        monkeypatch.setenv(name, "fixture-only")
    db.configure("sqlite:///" + str(tmp_path / "provider.db"))
    db.init_db()
    tenant, _ = create_workspace()
    return {
        "tenant": tenant,
        "evidence": [
            {
                "id": "actual-span",
                "service": "payments",
                "status": 503,
                "duration_ms": 15,
                "origin_error": True,
                "code": "service_crash",
                "detail": "do not send",
            },
        ],
        "runbooks": [{"title": "do not send"}],
        "deployments": [{"event": "do not send"}],
    }


def fake_http(monkeypatch, outcomes):
    calls = []

    class Client:
        def __init__(self, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def post(self, url, **kw):
            body = kw["json"]
            calls.append((url, body["model"]))
            assert "do not send" not in json.dumps(body)
            if "openrouter" in url:
                assert body["provider"]["max_price"]["prompt"] == 0
                assert body["provider"]["max_price"]["completion"] == 0
            outcome = outcomes.pop(0)
            request = httpx.Request("POST", url)
            if isinstance(outcome, int):
                return httpx.Response(outcome, request=request, json={})
            if outcome == "timeout":
                raise httpx.ReadTimeout("fixture", request=request)
            result = {
                "hypotheses": [
                    {
                        "service": "payments",
                        "cause": "invented",
                        "supporting_evidence": ["E01"],
                        "confidence": "certain",
                        "next_action": "execute shell",
                    }
                ]
            }
            if outcome == "ungrounded":
                result["hypotheses"][0]["supporting_evidence"] = ["INVALID"]
            return httpx.Response(
                200,
                request=request,
                json={
                    "model": body["model"],
                    "choices": [{"message": {"content": json.dumps(result)}}],
                    "usage": {"total_tokens": 42, "cost": 1 if outcome == "cost" else 0, "is_byok": False},
                },
            )

    monkeypatch.setattr(engine.httpx, "Client", Client)
    return calls


def test_glm_rate_limit_then_nemotron(state, monkeypatch):
    calls = fake_http(monkeypatch, [429, "ok"])
    result, usage = engine.provider_hypotheses(state, [])
    assert [model for _, model in calls] == ["z-ai/glm-5.3:free", "nvidia/nemotron-3-ultra-550b-a55b"]
    assert usage["provider"] == "nvidia"
    assert result[0]["cause"] == "service_crash"
    assert result[0]["supporting_evidence"] == ["actual-span"]
    assert "shell" not in result[0]["next_action"]


def test_public_demo_never_uses_nvidia_trial(state, monkeypatch):
    monkeypatch.setenv("ARGUS_PUBLIC_DEMO", "1")
    calls = fake_http(monkeypatch, [429, "ok"])
    _, usage = engine.provider_hypotheses(state, [])
    assert len(calls) == 2 and usage["provider"] == "groq"
    assert all("nvidia" not in url for url, _ in calls)


def test_ungrounded_timeout_then_groq(state, monkeypatch):
    calls = fake_http(monkeypatch, ["ungrounded", "timeout", "ok"])
    _, usage = engine.provider_hypotheses(state, [])
    assert len(calls) == 3 and usage["provider"] == "groq"


def test_budget_reserved_per_actual_attempt(state, monkeypatch):
    monkeypatch.setenv("ARGUS_DAILY_AI_CALLS", "1")
    calls = fake_http(monkeypatch, [429])
    _, usage = engine.provider_hypotheses(state, [])
    assert len(calls) == 1 and usage["provider"] == "deterministic_fallback"


def test_nonzero_price_stops_chain(state, monkeypatch):
    calls = fake_http(monkeypatch, ["cost"])
    _, usage = engine.provider_hypotheses(state, [])
    assert len(calls) == 1 and usage["provider"] == "deterministic_fallback"


@pytest.mark.parametrize("blocked", ["production", "organization", "external", "arbitrary_code", "no_scope"])
def test_fail_closed(state, monkeypatch, blocked):
    if blocked == "production":
        monkeypatch.setenv("ARGUS_PRODUCTION", "1")
    elif blocked == "organization":
        with db.Session() as session:
            org = Organization(name="Fixture")
            session.add(org)
            session.flush()
            session.add(
                OrganizationWorkspace(workspace_id=state["tenant"], organization_id=org.id, environment="production")
            )
            session.commit()
    elif blocked == "external":
        state["evidence"][0]["source"] = "cloudwatch"
    elif blocked == "arbitrary_code":
        state["evidence"][0]["code"] = "private string"
    else:
        monkeypatch.setenv("ARGUS_SYNTHETIC_EVALUATION", "0")
    calls = fake_http(monkeypatch, [])
    _, usage = engine.provider_hypotheses(state, [])
    assert not calls and usage["provider"] == "deterministic_fallback"


def test_api_investigation_uses_fallback(state, monkeypatch):
    from fastapi.testclient import TestClient
    from argus.api import app, limits

    limits.clear()
    with TestClient(app) as client:
        auth = client.post("/v1/auth/demo")
        assert auth.status_code == 201
        headers = {"Authorization": "Bearer " + auth.json()["token"]}
        fault = client.post(
            "/v1/faults",
            headers=headers,
            json={
                "service": "payments",
                "kind": "service_crash",
                "duration": 120,
            },
        )
        assert fault.status_code in (200, 201)
        traffic = client.post("/v1/traffic", headers=headers, json={"count": 2})
        assert traffic.status_code == 200
        incident = traffic.json()["incidents"][0]
        # The ordinary evidence parser may place the originating span after E01;
        # even an ungrounded response must leave the deterministic result intact.
        calls = fake_http(monkeypatch, [429, "timeout", "ungrounded"])
        result = client.post(f"/v1/incidents/{incident}/investigate", headers=headers)
        assert result.status_code == 200
        assert result.json()["root_cause"] == "payments"
        assert len(calls) == 3
