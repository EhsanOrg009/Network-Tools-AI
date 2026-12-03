"""Bound Agent request memory and admission before JSON parsing."""

import logging
import math
import re
import threading
import time

from fastapi.encoders import jsonable_encoder
from fastapi.exception_handlers import request_validation_exception_handler
from starlette.responses import JSONResponse

log = logging.getLogger("uvicorn.error.netagent.http")
_AGENT = "/api/agent/v1/"


async def monitoring_validation_error(request, exc):
    """Keep validation input out of responses on credential and Agent routes."""
    path = request.url.path
    if path.startswith(_AGENT):
        return JSONResponse({"detail": [
            {key: error[key] for key in ("loc", "type", "msg") if key in error} for error in exc.errors()
        ]}, status_code=422)
    if path.startswith(("/api/admin/v1/metrics", "/api/admin/v1/monitoring", "/api/admin/v1/retention")):
        detail = jsonable_encoder(exc.errors(), custom_encoder={
            float: lambda value: value if math.isfinite(value) else str(value),
        })
        return JSONResponse({"detail": detail}, status_code=422)
    return await request_validation_exception_handler(request, exc)


class EnrollmentBodyLimit:
    def __init__(self, app, max_bytes: int = 64 * 1024, metric_max_bytes: int = 256 * 1024,
                 result_max_bytes: int = 8 * 1024 * 1024 + 64 * 1024):
        self.app = app
        self.enrollment_max_bytes = max_bytes
        self.metric_max_bytes = metric_max_bytes
        self.result_max_bytes = result_max_bytes
        self.metrics_slots = threading.BoundedSemaphore(16)
        self.large_result_slots = threading.BoundedSemaphore(4)
        self.result_slots = threading.BoundedSemaphore(16)

    async def __call__(self, scope, receive, send):
        path = scope.get("path", "")
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        agent = path.startswith(_AGENT)
        agent_method = scope.get("method")
        request_headers = dict(scope.get("headers", ()))
        raw_length = request_headers.get(b"content-length", b"")
        length = int(raw_length) if raw_length.isdigit() and len(raw_length) <= 16 else None
        request_id = request_headers.get(b"x-request-id", b"")
        if not re.fullmatch(rb"[A-Za-z0-9_-]{1,80}", request_id):
            request_id = b""
        limit = slots = None
        if agent_method == "POST":
            if path == _AGENT + "enroll" or path.startswith(_AGENT + "register"):
                limit = self.enrollment_max_bytes
            elif path in {_AGENT + "metrics", "/api/admin/v1/metrics/samples"}:
                limit, slots = self.metric_max_bytes, self.metrics_slots
            elif path.startswith(_AGENT + "tasks/") and path.endswith("/result"):
                limit = self.result_max_bytes
                slots = self.large_result_slots if length is None or length > 1024 * 1024 else self.result_slots
            elif agent:
                limit = 1024 * 1024

        started, status, response_bytes = time.perf_counter(), None, 0

        async def observe(message):
            nonlocal status, response_bytes
            if message["type"] == "http.response.start":
                status = message["status"]
                if agent and request_id:
                    message = {**message, "headers": [*message.get("headers", ()), (b"x-request-id", request_id)]}
            elif message["type"] == "http.response.body":
                response_bytes += len(message.get("body", b""))
            await send(message)

        acquired = False
        try:
            if limit is not None and length is not None and length > limit:
                await JSONResponse({"detail": "request body exceeds the byte limit"}, status_code=413)(scope, receive, observe)
                return
            if slots is not None:
                acquired = slots.acquire(blocking=False)
                if not acquired:
                    await JSONResponse({"detail": "ingestion is busy"}, status_code=503,
                                       headers={"Retry-After": "2"})(scope, receive, observe)
                    return
            if limit is None:
                await self.app(scope, receive, observe if agent else send)
                return
            body = bytearray()
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                chunk = message.get("body", b"")
                if len(body) + len(chunk) > limit:
                    await JSONResponse({"detail": "request body exceeds the byte limit"}, status_code=413)(
                        scope, receive, observe,
                    )
                    return
                body.extend(chunk)
                if not message.get("more_body", False):
                    break

            delivered = False

            async def bounded_receive():
                nonlocal delivered
                if not delivered:
                    delivered = True
                    return {"type": "http.request", "body": bytes(body), "more_body": False}
                return await receive()

            await self.app(scope, bounded_receive, observe)
        finally:
            if acquired:
                slots.release()
            if agent and log.isEnabledFor(logging.DEBUG):
                route = getattr(scope.get("route"), "path", _AGENT)
                log.debug("agent request method=%s path=%s status=%s duration_ms=%.2f request_bytes=%s "
                          "response_bytes=%s request_id=%s", agent_method, route, status,
                          (time.perf_counter() - started) * 1000, length, response_bytes, request_id.decode())
