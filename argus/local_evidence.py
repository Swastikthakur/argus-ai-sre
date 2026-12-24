"""Opt-in native synthetic evidence selection, not an autonomous RCA engine."""

from __future__ import annotations

import asyncio
import fcntl
import json
import os
import re
import stat
import tempfile
from pathlib import Path

import httpx

from argus import db
from argus.enterprise_models import OrganizationWorkspace
from argus.safety import SERVICES, FAULTS

DEFAULT_MODEL = "qwen3.5:4b-q4_K_M"
URL = "http://127.0.0.1:11434/api/chat"
MODEL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
MAX_RESPONSE = 16_384
TOTAL_DEADLINE_SECONDS = 40


def _fallback(baseline, error, *, usage=None):
    return baseline, {"provider": "deterministic_fallback", "tokens": 0, "error": error, **(usage or {})}


def _strict_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def _invalid_constant(_):
    raise ValueError("Nonfinite JSON constant")


def _load_json(raw):
    return json.loads(raw, object_pairs_hook=_strict_pairs, parse_constant=_invalid_constant)


def _usage(result):
    def count(name):
        value = result.get(name)
        return value if type(value) is int and 0 <= value <= 1_000_000 else None

    prompt, generated = count("prompt_eval_count"), count("eval_count")
    total = prompt + generated if prompt is not None and generated is not None else None
    return {"tokens": total, "prompt_tokens": prompt, "completion_tokens": generated}


async def _exchange(body):
    async with asyncio.timeout(TOTAL_DEADLINE_SECONDS):
        async with httpx.AsyncClient(timeout=35, trust_env=False, follow_redirects=False) as client:
            async with client.stream("POST", URL, json=body) as response:
                response.raise_for_status()
                raw = bytearray()
                async for chunk in response.aiter_bytes():
                    if len(raw) + len(chunk) > MAX_RESPONSE:
                        raise ValueError("Oversized local response")
                    raw.extend(chunk)
    return _load_json(raw)


def _call(body):
    # Native, same-user processes on one host share this nonblocking advisory lock.
    path = Path(tempfile.gettempdir()) / f"argus-local-evidence-{os.getuid()}.lock"
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("Unsafe local lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return asyncio.run(_exchange(body))
    finally:
        os.close(fd)


def select_evidence(state, baseline):
    if (
        os.getenv("ARGUS_PROVIDER") != "local_evidence"
        or os.getenv("ARGUS_SYNTHETIC_EVALUATION") != "1"
        or os.getenv("ARGUS_PRODUCTION") == "1"
        or os.getenv("ARGUS_PUBLIC_DEMO") == "1"
        or os.getenv("ARGUS_RESTRICTED_METRICS_ONLY") == "1"
        or not state.get("tenant")
    ):
        return _fallback(baseline, "Local evidence unavailable outside isolated evaluation")
    with db.Session() as session:
        tenant = state["tenant"]
        if session.get(db.Workspace, tenant) is None or session.get(OrganizationWorkspace, tenant) is not None:
            return _fallback(baseline, "Synthetic workspace required")
    evidence = state.get("evidence", [])
    for row in evidence:
        if (
            row.get("source")
            or row.get("service") not in SERVICES
            or row.get("code")
            not in FAULTS.keys() | {"ok", "dependency_timeout", "upstream_error", "service_exception"}
            or type(row.get("status")) is not int
            or not 100 <= row["status"] <= 599
            or type(row.get("origin_error")) is not bool
        ):
            return _fallback(baseline, "Non-synthetic evidence rejected")
    origins = [row for row in evidence if row["origin_error"]][:12]
    if not origins:
        return _fallback(baseline, "No directly observed error")
    aliases = {f"E{i + 1}": row for i, row in enumerate(origins)}
    candidates = sorted({r["service"] for r in origins})
    model = os.getenv("ARGUS_LOCAL_EVIDENCE_MODEL", DEFAULT_MODEL)
    # No slash or remote Ollama cloud suffix; operator explicitly installs model locally.
    if not MODEL_NAME.fullmatch(model) or model.endswith("-cloud") or ":cloud" in model:
        return _fallback(baseline, "Invalid local model name")
    schema = {
        "type": "object",
        "additionalProperties": False,
        "required": ["service", "evidence"],
        "properties": {
            "service": {"type": "string", "enum": candidates},
            "evidence": {
                "type": "array",
                "items": {"type": "string", "enum": list(aliases)},
                "minItems": 1,
                "maxItems": 3,
            },
        },
    }
    rows = [{"id": k, "service": v["service"], "signal": v["code"], "status": v["status"]} for k, v in aliases.items()]
    body = {
        "model": model,
        "stream": False,
        "think": False,
        "keep_alive": 0,
        "format": schema,
        "options": {"num_ctx": 1024, "num_predict": 220, "temperature": 0},
        "messages": [
            {
                "role": "system",
                "content": "Select one observed error candidate and its same-service citation IDs. Return only schema JSON, no conclusions.",
            },
            {"role": "user", "content": json.dumps(rows, separators=(",", ":"))},
        ],
    }
    usage = {"tokens": None, "prompt_tokens": None, "completion_tokens": None}
    try:
        result = _call(body)
        if not isinstance(result, dict):
            raise ValueError("Invalid local response type")
        usage = _usage(result)
        if result.get("model") != model or result.get("done") is not True:
            raise ValueError("Unexpected local model response")
        chosen = _load_json(result["message"]["content"])
        if (
            not isinstance(chosen, dict)
            or set(chosen) != {"service", "evidence"}
            or chosen["service"] not in candidates
        ):
            raise ValueError("Invalid candidate")
        citations = chosen["evidence"]
        if (
            not isinstance(citations, list)
            or not 1 <= len(citations) <= 3
            or any(not isinstance(key, str) for key in citations)
            or len(set(citations)) != len(citations)
        ):
            raise ValueError("Invalid citations")
        cited = [aliases[key] for key in citations]
        if any(row["service"] != chosen["service"] for row in cited):
            raise ValueError("Cross-service citation")
        candidate = next(x for x in baseline if x["service"] == chosen["service"])
        selected = {
            **candidate,
            "cause": cited[0]["code"],
            "supporting_evidence": [r["id"] for r in cited],
            "confidence": "evidence candidate",
            "basis": "local_evidence_candidate",
        }
        return [selected] + [x for x in baseline if x["service"] != chosen["service"]], {
            "provider": "local_evidence",
            "model": model,
            **usage,
            "estimated_cost": 0,
            "mode": "observed_evidence_selection_not_causal_proof",
        }
    except BlockingIOError:
        return _fallback(baseline, "Local evidence busy")
    except Exception:
        return _fallback(baseline, "Local evidence unavailable or invalid", usage=usage)
