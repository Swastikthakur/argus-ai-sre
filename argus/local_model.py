"""Opt-in private Ollama relay. No URL, model or cloud-key override."""

from __future__ import annotations

import http.client
import json
import os
import re
import ssl

HOST = "host.lima.internal"
PORT = 11435
PATH = "/v1/chat/completions"
MODEL = "qwen3.5:35b-a3b-q4_K_M"
CA_FILE = "/run/private-idp/ca.crt"
MAX_BODY = 24_576
MAX_TEXT = 12_000
MAX_RESULT = 262_144


def configuration():
    if os.getenv("ARGUS_PRODUCTION") != "1" or os.getenv("ARGUS_PUBLIC_DEMO") != "0":
        raise RuntimeError("Local model requires private production runtime")
    if any(os.getenv(k) for k in ("ARGUS_LLM_API_KEY", "ARGUS_LLM_BASE_URL", "ARGUS_LLM_MODEL")):
        raise RuntimeError("Cloud or arbitrary model settings cannot coexist with local model")
    token = os.getenv("ARGUS_LOCAL_MODEL_RELAY_TOKEN", "")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", token) or len(set(token.lower())) < 8:
        raise RuntimeError("Local relay requires a distinct generated bearer secret")
    if token in {os.getenv("ARGUS_INTERNAL_KEY"), os.getenv("ARGUS_AUDIT_KEY")}:
        raise RuntimeError("Local relay bearer must differ from all runtime keys")
    context = ssl.create_default_context(cafile=CA_FILE)
    return token, context


def complete(body):
    token, ctx = configuration()
    if body.get("model") != MODEL or set(body) - {
        "model",
        "messages",
        "response_format",
        "temperature",
        "max_tokens",
        "stream",
    }:
        raise ValueError("Local relay request outside approved model contract")
    if body.get("stream", False) is not False:
        raise ValueError("Local relay streaming disabled")
    messages = body.get("messages")
    if (
        not isinstance(messages, list)
        or len(messages) != 2
        or not all(isinstance(m, dict) for m in messages)
        or [m.get("role") for m in messages] != ["system", "user"]
    ):
        raise ValueError("Local relay message contract rejected")
    if any(not isinstance(m.get("content"), str) or set(m) != {"role", "content"} for m in messages):
        raise ValueError("Local relay message contract rejected")
    if sum(len(m["content"].encode("utf-8")) for m in messages) > MAX_TEXT:
        raise ValueError("Local relay message size limit")
    limit = body.get("max_tokens")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 2000:
        raise ValueError("Local relay output limit")
    encoded = json.dumps(body, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_BODY:
        raise ValueError("Local relay request size limit")
    conn = http.client.HTTPSConnection(HOST, PORT, timeout=30, context=ctx)
    try:
        conn.request(
            "POST",
            PATH,
            body=encoded,
            headers={
                "Authorization": "Bearer " + token,
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Accept-Encoding": "identity",
            },
        )
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError("Local relay unavailable")
        raw = response.read(MAX_RESULT + 1)
        if len(raw) > MAX_RESULT:
            raise ValueError("Local relay response size limit")
        return json.loads(raw)
    finally:
        conn.close()
