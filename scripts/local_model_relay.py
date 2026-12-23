"""Local-only ARGUS model relay, fixed endpoint/model and no outward proxy."""

import argparse
import collections
import os
import re
import stat
import hmac
import http.server
import json
from pathlib import Path
import ssl
import threading
import time
import urllib.request

TOKEN = b""
MODEL = "qwen3.5:35b-a3b-q4_K_M"
UPSTREAM = "http://127.0.0.1:11434/api/chat"
MAX_BODY = 24_576
MAX_TEXT = 12_000
MAX_RESULT = 262_144
MAX_OUTPUT = 2000
FIELDS = {
    "service": {"type": "string", "minLength": 1, "maxLength": 63},
    "cause": {"type": "string", "minLength": 1, "maxLength": 180},
    "supporting_evidence": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 12},
    "contradictory_evidence": {"type": "array", "items": {"type": "string"}, "maxItems": 12},
    "confidence": {"type": "string", "enum": ["tentative", "insufficient evidence"]},
}
FORMAT = {
    "type": "object",
    "properties": {
        "hypotheses": {
            "type": "array",
            "minItems": 1,
            "maxItems": 3,
            "items": {"type": "object", "properties": FIELDS, "required": list(FIELDS), "additionalProperties": False},
        }
    },
    "required": ["hypotheses"],
    "additionalProperties": False,
}
rate = collections.deque()
rate_lock = threading.Lock()
infer = threading.BoundedSemaphore(1)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


class BoundedServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 8
    slots = threading.BoundedSemaphore(4)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(5)
            with self.tls_context.wrap_socket(request, server_side=True) as wrapped:
                super().process_request_thread(wrapped, client_address)
        except (OSError, ssl.SSLError):
            self.shutdown_request(request)
        finally:
            self.slots.release()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    def log_message(self, *args):
        pass

    def reply(self, status, obj):
        data = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def denied(self, status, reason):
        self.reply(status, {"error": reason})

    def do_GET(self):
        self.denied(405, "method denied")

    do_HEAD = do_GET
    do_PUT = do_GET
    do_DELETE = do_GET
    do_PATCH = do_GET
    do_OPTIONS = do_GET

    def do_POST(self):
        if self.path != "/v1/chat/completions":
            return self.denied(404, "path denied")
        if not hmac.compare_digest(self.headers.get("Authorization", "").encode("utf-8"), b"Bearer " + TOKEN):
            return self.denied(401, "authentication required")
        if (
            self.headers.get("Transfer-Encoding")
            or self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json"
        ):
            return self.denied(415, "unsupported request")
        try:
            n = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self.denied(411, "content length required")
        if not 0 < n <= MAX_BODY:
            return self.denied(413, "body limit")
        try:
            source = json.loads(self.rfile.read(n))
            if not isinstance(source, dict) or set(source) - {
                "model",
                "messages",
                "response_format",
                "temperature",
                "max_tokens",
                "stream",
            }:
                raise ValueError()
            if source.get("model") != MODEL or source.get("stream", False) is not False:
                raise ValueError()
            if source.get("response_format") != {"type": "json_object"}:
                raise ValueError()
            messages = source.get("messages")
            if not isinstance(messages, list) or len(messages) != 2:
                raise ValueError()
            for m, role in zip(messages, ("system", "user")):
                if (
                    not isinstance(m, dict)
                    or set(m) != {"role", "content"}
                    or m["role"] != role
                    or not isinstance(m["content"], str)
                ):
                    raise ValueError()
            if sum(len(m["content"].encode("utf-8")) for m in messages) > MAX_TEXT:
                raise ValueError()
            temp = source.get("temperature", 0.1)
            max_tokens = source.get("max_tokens", 1000)
            if isinstance(temp, bool) or not isinstance(temp, (int, float)) or not 0 <= temp <= 0.3:
                raise ValueError()
            if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or not 1 <= max_tokens <= MAX_OUTPUT:
                raise ValueError()
        except (ValueError, TypeError, UnicodeError):
            return self.denied(422, "request outside approved model contract")
        with rate_lock:
            now = time.monotonic()
            while rate and now - rate[0] > 60:
                rate.popleft()
            if len(rate) >= 6:
                return self.denied(429, "local rate limit")
            rate.append(now)
        if not infer.acquire(blocking=False):
            return self.denied(429, "local model busy")
        try:
            payload = {
                "model": MODEL,
                "messages": messages,
                "format": FORMAT,
                "stream": False,
                "think": False,
                "options": {"num_ctx": 4096, "num_predict": max_tokens, "temperature": temp},
                "keep_alive": 0,
            }
            req = urllib.request.Request(
                UPSTREAM, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"}
            )
            with opener.open(req, timeout=45) as response:
                raw = response.read(MAX_RESULT + 1)
            if len(raw) > MAX_RESULT:
                return self.denied(502, "model response limit")
            obj = json.loads(raw)
            if obj.get("model") != MODEL or obj.get("done") is not True:
                raise ValueError()
            content = obj["message"]["content"]
            if not isinstance(content, str) or len(content.encode()) > 16_000:
                raise ValueError()
            parsed = json.loads(content)
            if (
                not isinstance(parsed, dict)
                or not isinstance(parsed.get("hypotheses"), list)
                or not 1 <= len(parsed["hypotheses"]) <= 3
            ):
                raise ValueError()
            usage = {}
            for field, key in (("prompt_eval_count", "prompt_tokens"), ("eval_count", "completion_tokens")):
                v = obj.get(field)
                if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 16384:
                    usage[key] = v
            if len(usage) == 2:
                usage["total_tokens"] = sum(usage.values())
            return self.reply(
                200,
                {
                    "choices": [
                        {
                            "message": {"role": "assistant", "content": json.dumps(parsed, separators=(",", ":"))},
                            "finish_reason": obj.get("done_reason", "stop"),
                        }
                    ],
                    "usage": usage,
                },
            )
        except Exception:
            return self.denied(502, "local model unavailable or invalid response")
        finally:
            infer.release()


def private_file(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("Relay token and TLS key require operator-owned private regular files")
    return path


def main():
    global TOKEN
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--directory", type=Path, required=True, help="Private operator directory with token, server.crt, server.key"
    )
    args = parser.parse_args()
    root = args.directory
    TOKEN = private_file(root / "token").read_bytes().strip()
    if not re.fullmatch(rb"[0-9a-fA-F]{64}", TOKEN) or len(set(TOKEN.lower())) < 8:
        parser.error("Relay bearer must be a randomly generated 64-character hex value")
    key = private_file(root / "server.key")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(root / "server.crt"), str(key))
    with BoundedServer(("127.0.0.1", 11435), Handler) as server:
        server.tls_context = ctx
        print("ARGUS local model relay listening only on 127.0.0.1:11435 with TLS/auth", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
