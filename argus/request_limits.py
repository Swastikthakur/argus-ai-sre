"""Bound request buffering even when Content-Length is absent or incorrect."""

import asyncio
from starlette.responses import JSONResponse

READ_DEADLINE_SECONDS = 15


class RequestBodyLimit:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "").rstrip("/")
        limit = {"/v1/otlp/traces": 1_000_000, "/v1/monitor/alertmanager": 250_000}.get(path, 1_200_000)
        lengths = [value for key, value in scope.get("headers", []) if key.lower() == b"content-length"]
        if lengths:
            if len(lengths) != 1 or not lengths[0].isdigit():
                await JSONResponse({"detail": "Invalid Content-Length"}, status_code=400)(scope, receive, send)
                return
            digits = lengths[0].lstrip(b"0") or b"0"
            if len(digits) > len(str(limit)) or int(digits) > limit:
                await self.reject(scope, receive, send)
                return
        # Consume bounded HTTP request chunks before framework body parsing.
        # No trust in Content-Length and no application dispatch on overflow.
        body = bytearray()
        overflow = False
        try:
            async with asyncio.timeout(READ_DEADLINE_SECONDS):
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    if message["type"] != "http.request":
                        continue
                    chunk = message.get("body", b"")
                    if len(body) + len(chunk) > limit:
                        overflow = True
                        break
                    body.extend(chunk)
                    if not message.get("more_body", False):
                        break
        except TimeoutError:
            await JSONResponse({"detail": "Request body read timed out"}, status_code=408)(scope, receive, send)
            return
        if overflow:
            await self.reject(scope, receive, send)
            return
        replay = bytes(body)
        del body

        async def bounded_receive():
            nonlocal replay
            if replay is not None:
                chunk, replay = replay, None
                return {"type": "http.request", "body": chunk, "more_body": False}
            return await receive()

        await self.app(scope, bounded_receive, send)

    @staticmethod
    async def reject(scope, receive, send):
        await JSONResponse({"detail": "Request body exceeds the configured limit"}, status_code=413)(
            scope, receive, send
        )
