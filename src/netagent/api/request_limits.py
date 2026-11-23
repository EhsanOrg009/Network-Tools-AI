"""Bound enrollment and telemetry bodies before JSON parsing."""

import math

from fastapi.encoders import jsonable_encoder
from fastapi.exception_handlers import request_validation_exception_handler
from starlette.responses import JSONResponse


async def monitoring_validation_error(request, exc):
    """Keep invalid NaN/Infinity diagnostic input JSON-safe without storing it."""
    path = request.url.path
    if path == "/api/agent/v1/metrics" or path.startswith((
        "/api/admin/v1/metrics", "/api/admin/v1/monitoring", "/api/admin/v1/retention",
    )):
        detail = jsonable_encoder(exc.errors(), custom_encoder={
            float: lambda value: value if math.isfinite(value) else str(value),
        })
        return JSONResponse({"detail": detail}, status_code=422)
    return await request_validation_exception_handler(request, exc)


class EnrollmentBodyLimit:
    def __init__(self, app, max_bytes: int = 64 * 1024, metric_max_bytes: int = 256 * 1024):
        self.app = app
        self.max_bytes = max_bytes
        self.metric_max_bytes = metric_max_bytes

    async def __call__(self, scope, receive, send):
        path = scope.get("path", "")
        enrollment = path == "/api/agent/v1/enroll" or path.startswith("/api/agent/v1/register")
        telemetry = path in {"/api/agent/v1/metrics", "/api/admin/v1/metrics/samples"}
        if scope["type"] != "http" or not (enrollment or telemetry):
            await self.app(scope, receive, send)
            return
        body = bytearray()
        limit = self.max_bytes if enrollment else self.metric_max_bytes
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body.extend(message.get("body", b""))
            if len(body) > limit:
                detail = "بدنهٔ ثبت‌نام بیش از حد مجاز است." if enrollment else "بدنهٔ متریک بیش از حد مجاز است."
                await JSONResponse({"detail": detail}, status_code=413)(scope, receive, send)
                return
            if not message.get("more_body", False):
                break

        delivered = False
        async def bounded_receive():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        await self.app(scope, bounded_receive, send)
