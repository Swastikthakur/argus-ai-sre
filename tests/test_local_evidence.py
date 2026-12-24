import json

import pytest
from fastapi.testclient import TestClient

from argus import db, local_evidence
from argus.api import app, limits
from argus.safety import create_workspace
from packages.agents.investigate import deterministic_hypotheses, provider_hypotheses


@pytest.fixture
def local(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_PROVIDER", "local_evidence")
    monkeypatch.setenv("ARGUS_SYNTHETIC_EVALUATION", "1")
    monkeypatch.setenv("ARGUS_PUBLIC_DEMO", "0")
    monkeypatch.setenv("ARGUS_PRODUCTION", "0")
    monkeypatch.setenv("ARGUS_RESTRICTED_METRICS_ONLY", "0")
    db.configure("sqlite:///" + str(tmp_path / "local.db"))
    db.init_db()
    limits.clear()
    tenant, _ = create_workspace()
    row = {"id": "actual", "service": "payments", "status": 503, "origin_error": True, "code": "service_crash"}
    return {"tenant": tenant, "evidence": [row]}


def answer(body, choice):
    assert body["options"] == {"num_ctx": 1024, "num_predict": 220, "temperature": 0}
    assert body["think"] is False and body["keep_alive"] == 0
    assert body["format"]["properties"]["service"]["enum"] == ["payments"]
    assert "actual" not in json.dumps(body)
    return {"model": body["model"], "done": True, "message": {"content": json.dumps(choice)}}


def test_exact_grounded_candidate(local, monkeypatch):
    monkeypatch.setattr(local_evidence, "_call", lambda body: answer(body, {"service": "payments", "evidence": ["E1"]}))
    ranked, usage = provider_hypotheses(local, deterministic_hypotheses(local["evidence"]))
    assert ranked[0]["supporting_evidence"] == ["actual"] and ranked[0]["confidence"] == "evidence candidate"
    assert usage["provider"] == "local_evidence" and "not_causal_proof" in usage["mode"]


@pytest.mark.parametrize(
    "choice",
    [
        None,
        {"service": "nope", "evidence": ["E1"]},
        {"service": "payments", "evidence": ["E2"]},
        {"service": "payments", "evidence": ["E1", "E1"]},
        {"service": "payments", "evidence": ["E1"], "reason": "invented"},
    ],
)
def test_malformed_or_hallucinated_falls_back(local, monkeypatch, choice):
    monkeypatch.setattr(local_evidence, "_call", lambda body: answer(body, choice))
    baseline = deterministic_hypotheses(local["evidence"])
    ranked, usage = provider_hypotheses(local, baseline)
    assert ranked == baseline and usage["provider"] == "deterministic_fallback"


@pytest.mark.parametrize("flag", ["ARGUS_PRODUCTION", "ARGUS_PUBLIC_DEMO", "ARGUS_RESTRICTED_METRICS_ONLY"])
def test_never_calls_on_prohibited_modes(local, monkeypatch, flag):
    monkeypatch.setenv(flag, "1")
    monkeypatch.setattr(local_evidence, "_call", lambda _: pytest.fail("Unexpected model call"))
    _, usage = provider_hypotheses(local, [])
    assert usage["provider"] == "deterministic_fallback"


@pytest.mark.parametrize("failure", [TimeoutError, BlockingIOError])
def test_busy_and_timeout_fall_back(local, monkeypatch, failure):
    def fail(_):
        raise failure()

    monkeypatch.setattr(local_evidence, "_call", fail)
    baseline = deterministic_hypotheses(local["evidence"])
    assert provider_hypotheses(local, baseline)[0] == baseline


def test_real_investigation_api(local, monkeypatch):
    with TestClient(app) as client:
        h = {"Authorization": "Bearer " + client.post("/v1/auth/demo").json()["token"]}
        assert (
            client.post(
                "/v1/faults", headers=h, json={"service": "payments", "kind": "service_crash", "duration": 120}
            ).status_code
            == 201
        )
        incident = client.post("/v1/traffic", headers=h, json={"count": 2}).json()["incidents"][0]

        def model(body):
            rows = json.loads(body["messages"][1]["content"])
            direct = next(r for r in rows if r["service"] == "payments")
            return {
                "model": body["model"],
                "done": True,
                "message": {"content": json.dumps({"service": "payments", "evidence": [direct["id"]]})},
            }

        monkeypatch.setattr(local_evidence, "_call", model)
        result = client.post(f"/v1/incidents/{incident}/investigate", headers=h)
        assert result.status_code == 200 and result.json()["root_cause"] == "payments"
        assert result.json()["usage"]["provider"] == "local_evidence"


def test_actual_advisory_lock_rejects_second_request(tmp_path, monkeypatch):
    import fcntl
    import os

    monkeypatch.setattr(local_evidence.tempfile, "gettempdir", lambda: str(tmp_path))
    lock = tmp_path / f"argus-local-evidence-{os.getuid()}.lock"
    fd = os.open(lock, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        monkeypatch.setattr(local_evidence.httpx, "AsyncClient", lambda **_: pytest.fail("Busy model contacted"))
        with pytest.raises(BlockingIOError):
            local_evidence._call({})
    finally:
        os.close(fd)


@pytest.mark.parametrize("prompt,completion,total", [(42, 18, 60), (None, 18, None), (True, 18, None), (42, -1, None)])
def test_usage_accuracy(local, monkeypatch, prompt, completion, total):
    def response(body):
        result = answer(body, {"service": "payments", "evidence": ["E1"]})
        result.update(prompt_eval_count=prompt, eval_count=completion)
        return result

    monkeypatch.setattr(local_evidence, "_call", response)
    _, usage = provider_hypotheses(local, deterministic_hypotheses(local["evidence"]))
    assert usage["tokens"] == total
    assert usage["provider"] == "local_evidence"


def test_duplicate_fields_and_malformed_types(local, monkeypatch):
    def duplicate(body):
        return {
            "model": body["model"],
            "done": True,
            "message": {"content": '{"service":"payments","service":"payments","evidence":["E1"]}'},
            "prompt_eval_count": 3,
            "eval_count": 5,
        }

    monkeypatch.setattr(local_evidence, "_call", duplicate)
    _, usage = provider_hypotheses(local, deterministic_hypotheses(local["evidence"]))
    assert usage["provider"] == "deterministic_fallback" and usage["tokens"] == 8
    monkeypatch.setattr(local_evidence, "_call", lambda _: [])
    assert provider_hypotheses(local, [])[1]["tokens"] is None
    with pytest.raises(ValueError):
        local_evidence._load_json('{"message":{},"message":{}}')


def test_overall_deadline(monkeypatch):
    import asyncio

    class Slow:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            await asyncio.sleep(1)

        async def __aexit__(self, *args):
            pass

    monkeypatch.setattr(local_evidence.httpx, "AsyncClient", Slow)
    monkeypatch.setattr(local_evidence, "TOTAL_DEADLINE_SECONDS", 0.01)
    with pytest.raises(TimeoutError):
        asyncio.run(local_evidence._exchange({}))


def test_unknown_analytics_total(local, monkeypatch):
    with TestClient(app) as client:
        h = {"Authorization": "Bearer " + client.post("/v1/auth/demo").json()["token"]}
        client.post("/v1/faults", headers=h, json={"service": "payments", "kind": "service_crash", "duration": 120})
        incident = client.post("/v1/traffic", headers=h, json={"count": 2}).json()["incidents"][0]

        def response(body):
            row = next(r for r in json.loads(body["messages"][1]["content"]) if r["service"] == "payments")
            return {
                "model": body["model"],
                "done": True,
                "message": {"content": json.dumps({"service": "payments", "evidence": [row["id"]]})},
            }

        monkeypatch.setattr(local_evidence, "_call", response)
        assert client.post(f"/v1/incidents/{incident}/investigate", headers=h).json()["usage"]["tokens"] is None
        assert client.get("/v1/analytics", headers=h).json()["tokens"] is None
