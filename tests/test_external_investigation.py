import json
from unittest.mock import patch

import pytest
from sqlalchemy import select

from argus import db, external_investigation as investigator
from argus.investigation_worker import dispatch_external_investigations
from scripts.evaluate_external_investigation import cases, evaluate


@pytest.fixture
def external(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_PROVIDER", "deterministic")
    monkeypatch.delenv("ARGUS_PUBLIC_DEMO", raising=False)
    db.configure("sqlite:///" + str(tmp_path / "investigation.db"))
    db.init_db()
    with db.Session() as s:
        workspace = db.Workspace(token_hash="a" * 64)
        other = db.Workspace(token_hash="b" * 64)
        s.add_all([workspace, other])
        s.flush()
        incident = db.Incident(
            tenant=workspace.id,
            service="checkout",
            namespace="sandbox",
            title="Latency alert",
            severity="P1",
            source="external",
        )
        s.add(incident)
        s.flush()
        now = incident.detected
        for i, r in enumerate(cases()[0][3]):
            s.add(
                db.ExternalSignal(
                    tenant=workspace.id,
                    service=r["service"],
                    namespace="sandbox",
                    external_id=f"event-{i}",
                    source=r["source"],
                    kind=r["kind"],
                    observed=now + r["observed"] - 1000,
                    payload=r["payload"],
                )
            )
        # Tenant and time boundaries.
        s.add(
            db.ExternalSignal(
                tenant=other.id,
                service="foreign",
                namespace="sandbox",
                external_id="foreign",
                source="loki",
                kind="log",
                observed=now,
                payload={"severity": "error"},
            )
        )
        s.add(
            db.ExternalSignal(
                tenant=workspace.id,
                service="old",
                namespace="sandbox",
                external_id="old-event",
                source="loki",
                kind="log",
                observed=now - 7200,
                payload={"severity": "error"},
            )
        )
        result = workspace.id, other.id, incident.id
        s.commit()
    return result


def test_automatic_dispatch_and_boundaries(external):
    tenant, other, iid = external
    assert dispatch_external_investigations(tenant=other) == 0
    assert dispatch_external_investigations(tenant=tenant) == 1
    assert dispatch_external_investigations() == 0
    with db.Session() as s:
        inc = s.get(db.Incident, iid)
        assert inc.status == "uncertain"
        assert inc.root_cause is None
        assert inc.hypotheses[0]["service"] == "inventory"
        assert inc.usage["causal_assessment"]["status"] == "leading_candidate"
        assert inc.usage["causal_assessment"]["service"] == "inventory"
        assert {r["service"] for r in inc.evidence} == {"checkout", "inventory"}
        assert inc.usage["provider"] == "deterministic_read_only"
        assert len(list(s.scalars(select(db.Investigation)))) == 1
        assert list(s.scalars(select(db.Approval))) == []
    with pytest.raises(KeyError):
        investigator.investigate_external(other, iid)


def test_crash_resume_uses_last_checkpoint(external, monkeypatch):
    tenant, _, iid = external
    original_rank = investigator.rank
    monkeypatch.setattr(investigator, "rank", lambda _: (_ for _ in ()).throw(RuntimeError("simulated worker crash")))
    assert dispatch_external_investigations() == 0
    with db.Session() as s:
        row = s.scalar(select(db.Investigation))
        assert row.stage == "external_correlated"
        assert row.ended is None
        snapshot = row.state["evidence"]
        run_id = row.id
        row.lease_until = db.now() - 1
        s.commit()
    monkeypatch.setattr(investigator, "rank", original_rank)
    monkeypatch.setattr(investigator, "observe", lambda _: pytest.fail("checkpoint should skip recollecting evidence"))
    assert dispatch_external_investigations() == 1
    with db.Session() as s:
        row = s.get(db.Investigation, run_id)
        assert row.stage == "finished"
        assert row.ended is not None
        assert s.get(db.Incident, iid).evidence == snapshot
        assert len(list(s.scalars(select(db.Investigation)))) == 1


def test_active_lease_and_emergency(external):
    tenant, _, iid = external
    with db.Session() as s:
        s.get(db.Workspace, tenant).emergency = True
        s.commit()
    assert dispatch_external_investigations() == 0
    with pytest.raises(ValueError):
        investigator.investigate_external(tenant, iid)
    with db.Session() as s:
        s.get(db.Workspace, tenant).emergency = False
        s.get(db.Incident, iid).status = "investigating"
        s.add(db.Investigation(tenant=tenant, incident_id=iid, stage="started", lease_until=db.now() + 60))
        s.commit()
    assert dispatch_external_investigations() == 0


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        pass

    def json(self):
        return self.payload


def test_provider_grounding_and_failure(monkeypatch):
    state = investigator.correlate({"service": "checkout", "detected": 1000, "evidence": cases()[0][3]})
    aliases, _ = investigator._model_prompt(state)
    ids = {r["id"]: short for short, r in aliases.items()}
    monkeypatch.setenv("ARGUS_PROVIDER", "groq")
    monkeypatch.setenv("ARGUS_LLM_API_KEY", "test-only")
    monkeypatch.delenv("ARGUS_PUBLIC_DEMO", raising=False)
    payload = {
        "hypotheses": [
            {
                "service": "inventory",
                "cause": "Connection pool saturation may explain timeout",
                "supporting_evidence": [ids["t2"], ids["l1"]],
                "contradictory_evidence": [ids["w2"]],
                "confidence": "tentative",
            }
        ]
    }
    response = {"choices": [{"message": {"content": json.dumps(payload)}}], "usage": {"total_tokens": 301}}
    with patch("httpx.Client.post", return_value=FakeResponse(response)):
        result = investigator.rank(state)
        assert result["usage"]["provider"] == "groq"
        assert result["usage"]["live_hypotheses"] == 1
        assert result["hypotheses"][0]["basis"] == "live_model"
        assert result["hypotheses"][1]["basis"] == "deterministic"
        assert result["hypotheses"][0]["supporting_evidence"] == ["t2", "l1"]
    payload["hypotheses"][0]["supporting_evidence"] = ["FAKE"]
    response["choices"][0]["message"]["content"] = json.dumps(payload)
    with patch("httpx.Client.post", return_value=FakeResponse(response)):
        result = investigator.rank(state)
        assert result["usage"]["provider"] == "deterministic_fallback"
        assert result["usage"]["tokens"] == 301
        assert result["hypotheses"] == state["hypotheses"]
    with patch("httpx.Client.post", side_effect=TimeoutError):
        assert investigator.rank(state)["usage"]["provider"] == "deterministic_fallback"


def test_replay_correlation_and_uncertainty(monkeypatch):
    monkeypatch.setenv("ARGUS_PROVIDER", "deterministic")
    results = evaluate()
    assert len(results) == 5
    assert all(r["all_citations_resolve"] and r["uncertainty_preserved"] for r in results)
    assert all(r["late_deployment_excluded"] for r in results)
    assert all(r["top_service_matches"] for r in results if r["expected_service"])
    assert all(r["live_hypotheses"] == 0 for r in results)


def test_automatic_refresh_on_fresh_signal(external):
    tenant, _, iid = external
    assert dispatch_external_investigations() == 1
    with db.Session() as s:
        inc = s.get(db.Incident, iid)
        inc.investigated -= investigator.REFRESH_SECONDS + 1
        s.add(
            db.ExternalSignal(
                tenant=tenant,
                service="checkout",
                namespace="sandbox",
                external_id="fresh-signal",
                source="loki",
                kind="log",
                observed=db.now(),
                received=db.now() + 0.001,
                payload={"severity": "error", "message": "fresh retry exhaustion"},
            )
        )
        s.commit()
    assert dispatch_external_investigations() == 1
    assert dispatch_external_investigations() == 0
    with db.Session() as s:
        assert len(list(s.scalars(select(db.Investigation)))) == 2
        assert any(r["payload"].get("message") == "fresh retry exhaustion" for r in s.get(db.Incident, iid).evidence)


def test_strict_provider_schema_and_grounding_rules(monkeypatch):
    state = investigator.correlate({"service": "payments", "detected": 1000, "evidence": cases()[4][3]})
    aliases, prompt = investigator._model_prompt(state)
    reverse = {row["id"]: short for short, row in aliases.items()}
    assert prompt["allowed_services"] == ["payments"]
    rules = prompt["citation_rules"]["payments"]
    assert reverse["l1"] in rules["required_direct_failure_one_of"]
    assert reverse["w2"] in rules["optional_healthy_counters"]
    assert reverse["d1"] not in rules["optional_pre_failure_deployment"]
    monkeypatch.setenv("ARGUS_PROVIDER", "groq")
    monkeypatch.setenv("ARGUS_LLM_API_KEY", "test-only")
    monkeypatch.setenv("ARGUS_LLM_MODEL", "openai/gpt-oss-120b")
    monkeypatch.delenv("ARGUS_PUBLIC_DEMO", raising=False)
    payload = {
        "hypotheses": [
            {
                "service": "payments",
                "cause": "Possible rollout regression",
                "supporting_evidence": [reverse["l1"], reverse["d1"]],
                "contradictory_evidence": [reverse["w2"]],
                "confidence": "tentative",
            }
        ]
    }
    response = {"choices": [{"message": {"content": json.dumps(payload)}}], "usage": {"total_tokens": 301}}
    with patch("httpx.Client.post", return_value=FakeResponse(response)) as post:
        result = investigator.rank(state)
        fields = post.call_args.kwargs["json"]["response_format"]["json_schema"]["schema"]["properties"]["hypotheses"][
            "items"
        ]["properties"]
        assert fields["service"]["enum"] == ["payments"]
        assert reverse["d1"] not in fields["supporting_evidence"]["items"]["enum"]
        assert fields["contradictory_evidence"]["items"]["enum"] == [reverse["w2"]]
        assert result["usage"]["rejections"] == {"deployment_after_failure": 1}


def test_evidence_rank_preserves_live_raw_order(monkeypatch):
    state = investigator.correlate({"service": "checkout", "detected": 1000, "evidence": cases()[0][3]})
    aliases, _ = investigator._model_prompt(state)
    ids = {r["id"]: short for short, r in aliases.items()}
    monkeypatch.setenv("ARGUS_PROVIDER", "groq")
    monkeypatch.setenv("ARGUS_LLM_API_KEY", "test-only")
    monkeypatch.delenv("ARGUS_PUBLIC_DEMO", raising=False)
    payload = {"hypotheses": [
        {"service": "checkout", "cause": "Caller error", "supporting_evidence": [ids["t1"]],
         "contradictory_evidence": [], "confidence": "tentative"},
        {"service": "inventory", "cause": "Downstream timeout", "supporting_evidence": [ids["t2"]],
         "contradictory_evidence": [], "confidence": "tentative"},
    ]}
    response = {"choices": [{"message": {"content": json.dumps(payload)}}], "usage": {"total_tokens": 123}}
    with patch("httpx.Client.post", return_value=FakeResponse(response)):
        result = investigator.rank(state)
    assert result["usage"]["raw_model_first_service"] == "checkout"
    assert result["hypotheses"][0]["service"] == "inventory"
    assert result["hypotheses"][0]["basis"] == "live_model"
    assert result["usage"]["rank_strategy"] == "observed_evidence_corroboration"


def _row(i, service, kind, observed=1000, **payload):
    return {"id": i, "namespace": "test", "service": service, "source": "fixture",
            "kind": kind, "observed": observed, "payload": payload}


def _trace(i, service, trace_id, span_id, parent_span_id=None, observed=1000):
    return _row(i, service, "trace", observed, trace_id=trace_id, span_id=span_id,
                parent_span_id=parent_span_id, status="ERROR", http_status=503)


def _correlate(evidence, target="application"):
    return investigator.correlate({"service": target, "detected": 1000, "evidence": evidence})


def test_alert_and_duplicate_metrics_cannot_establish_root():
    evidence = [_row("alert", "application", "alert", status="firing")]
    evidence += [_row(f"w{i}", "application", "window", total=100, errors=10) for i in range(12)]
    state = _correlate(evidence)
    assert state["hypotheses"][0]["service"] == "application"
    assert state["causal_assessment"]["status"] == "insufficient_evidence"
    assert state["causal_assessment"]["service"] is None
    assert all(h["confidence"] == "insufficient evidence" for h in state["hypotheses"])


def test_repeated_trace_links_require_distinct_trace_ids():
    evidence = [_trace("p", "application", "one", "root"),
                _trace("c", "storage", "one", "child1", "root"),
                _trace("c2", "storage", "one", "child2", "root")]
    assert _correlate(evidence)["causal_assessment"]["service"] is None
    evidence += [_trace("p2", "application", "two", "root"),
                 _trace("c3", "storage", "two", "child", "root")]
    state = _correlate(evidence)
    assert state["causal_assessment"]["service"] == "storage"
    assert state["causal_assessment"]["status"] == "leading_candidate"
    assert len(state["causal_assessment"]["evidence_ids"]) == 4
    # An ambiguous child identity cannot be used as a verified trace relationship.
    evidence.append(_trace("duplicate", "storage", "two", "child", "root"))
    assert _correlate(evidence)["causal_assessment"]["service"] is None


def test_competing_traced_failures_abstain_even_if_one_has_more_counts():
    evidence = [_trace("p", "application", "one", "root")]
    for service in ("storage", "cache"):
        evidence += [_trace(f"t-{service}", service, "one", service, "root"),
                     _row(f"l-{service}", service, "log", severity="error")]
    evidence += [_row(f"w{i}", "storage", "window", total=100, errors=50) for i in range(7)]
    state = _correlate(evidence)
    assert state["hypotheses"][0]["service"] == "storage"
    assert state["causal_assessment"]["service"] is None
    assert "Multiple services" in state["causal_assessment"]["reason"]
    assert all(h["confidence"] == "insufficient evidence" for h in state["hypotheses"])


def test_unlinked_or_time_distant_signals_do_not_corroborate_target():
    state = _correlate([
        _row("a", "application", "alert", status="firing"),
        _row("l", "application", "log", observed=500, severity="error"),
        _trace("t", "application", "a", "one"),
        _row("u", "unrelated", "log", severity="error"),
        _trace("v", "unrelated", "b", "two"),
    ])
    assert state["causal_assessment"]["service"] is None


def test_model_does_not_promote_single_alert_or_claim_specific_mechanism():
    state = _correlate([_row("a", "application", "alert", status="firing")])
    aliases, _ = investigator._model_prompt(state)
    result = investigator.ModelResult.model_validate({
        "hypotheses": [{
            "service": "application", "cause": "Confirmed database pool exhaustion",
            "supporting_evidence": [next(iter(aliases))], "contradictory_evidence": [],
            "confidence": "tentative",
        }]
    })
    accepted = investigator.validate_model(result, aliases, state)
    assert accepted[0]["confidence"] == "insufficient evidence"
    assert "pool exhaustion" not in accepted[0]["cause"]
    assert state["causal_assessment"]["service"] is None


def test_all_replay_cases_explicitly_distinguish_candidates_and_abstention():
    results = evaluate()
    assert all(r["leading_candidate_matches"] for r in results if r["expected_service"])
    ambiguous = next(r for r in results if not r["expected_service"])
    assert ambiguous["ambiguous_case_abstained"] is True
    assert ambiguous["top_service"] == "edge"
    assert ambiguous["causal_assessment"]["service"] is None
