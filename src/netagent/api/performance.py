"""Request-scoped timings on the existing SQLite connection. Never collect SQL or bodies."""

import json
import logging
import sqlite3
import time
import uuid
from contextvars import ContextVar
from dataclasses import dataclass
from threading import Lock

log = logging.getLogger("uvicorn.error.netagent.performance")


@dataclass
class QueryTiming:
    count: int = 0
    seconds: float = 0


current = ContextVar("dashboard_query_timing", default=None)


class TimedCursor(sqlite3.Cursor):
    def measure(self, operation, *args):
        start = time.perf_counter()
        try:
            return operation(*args)
        finally:
            self.timing.seconds += time.perf_counter() - start

    def fetchone(self):
        return self.measure(super().fetchone)

    def fetchall(self):
        return self.measure(super().fetchall)

    def __next__(self):
        return self.measure(super().__next__)


class MeasuredConnection(sqlite3.Connection):
    def execute(self, sql, parameters=()):
        timing = current.get()
        if timing is None:
            return super().execute(sql, parameters)
        cursor = self.cursor(TimedCursor)
        cursor.timing = timing
        timing.count += 1
        return cursor.measure(cursor.execute, sql, parameters)


class APIPerformance:
    def __init__(self, app):
        self.app = app
        self.active = 0
        self.lock = Lock()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope["path"].startswith("/api/"):
            return await self.app(scope, receive, send)
        raw_id = dict(scope["headers"]).get(b"x-request-id", b"")
        try:
            request_id = str(uuid.UUID(raw_id.decode("ascii")))
        except (UnicodeError, ValueError):
            request_id = str(uuid.uuid4())
        with self.lock:
            self.active += 1
            concurrent = self.active
        timing = QueryTiming()
        token = current.set(timing)
        status, size = 500, 0
        start = time.perf_counter()

        async def measured_send(message):
            nonlocal request_id, status, size
            if message["type"] == "http.response.start":
                status = message["status"]
                ms = (time.perf_counter() - start) * 1000
                headers = list(message.get("headers", ()))
                existing_id = next((val for name, val in headers if name.lower() == b"x-request-id"), None)
                if existing_id is not None:
                    request_id = existing_id.decode("ascii", "replace")
                else:
                    headers.append((b"x-request-id", request_id.encode()))
                headers.append((b"server-timing", f"app;dur={ms:.2f}, db;dur={timing.seconds*1000:.2f}".encode()))
                message = {**message, "headers": headers}
            elif message["type"] == "http.response.body":
                size += len(message.get("body", b""))
            await send(message)

        try:
            await self.app(scope, receive, measured_send)
        finally:
            current.reset(token)
            with self.lock:
                self.active -= 1
            log.info("%s", json.dumps({
                "event": "api_request", "correlation_id": request_id,
                "route": getattr(scope.get("route"), "path", "unmatched"),
                "method": scope["method"], "status": status, "bytes": size,
                "duration_ms": round((time.perf_counter()-start)*1000, 2),
                "queries": timing.count, "db_ms": round(timing.seconds*1000, 2), "concurrent": concurrent,
            }))
