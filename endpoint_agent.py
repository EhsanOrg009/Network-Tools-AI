#!/usr/bin/env python3
"""عامل نقطه‌پایان (Endpoint Agent) — single-file, cross-platform (Linux/Windows).

یک اسکریپت پایتون مستقل (فقط کتابخانه‌ی استاندارد) که:
  1. با توکن ثبت‌نام یک‌بارمصرف به مرکز معرفی می‌شود (enroll).
  2. ضربان (heartbeat) و فهرست‌برداری ساختاریافته (inventory) می‌فرستد.
  3. تسک‌های تشخیصی پیش‌تعریف را اجرا و نتیجه را برمی‌گرداند.
  4. تسک‌های مدیریتی (اسکریپت پایتون / ترمینال تعاملی) را فقط با پاکت
     امضاشده (HMAC-SHA256) و فقط اگر صریحاً با پرچم فعال شده باشد اجرا می‌کند.

محدودیت‌های امنیتی طراحی:
- هیچ مقداری از شبکه به shell نمی‌رود؛ زیرفرآیندها با فهرست آرگومان ثابت.
- اعتبارنامه فقط در فایل وضعیت محلی با دسترسی 0600 ذخیره می‌شود.
- اجرای اسکریپت/ترمینال به‌صورت پیش‌فرض خاموش است (--allow-admin-exec /
  --allow-admin-console) و با دسترسی حساب سرویس عامل اجرا می‌شود، نه root.
- بدون sandbox است؛ هر کدی که مدیر می‌فرستد با دسترسی همین حساب اجرا می‌شود.

مثال‌ها:
  python endpoint_agent.py enroll --server-url https://core.example:8000 \
      --enrollment-token enr_xxx
  python endpoint_agent.py run --server-url https://core.example:8000
  python endpoint_agent.py run --once          # یک دور (برای تست)
  python endpoint_agent.py inventory           # فقط جمع‌آوری محلی و چاپ
  python endpoint_agent.py status

پیکربندی با آرگومان یا متغیر محیطی: NETAGENT_SERVER_URL,
NETAGENT_AGENT_TOKEN, NETAGENT_AGENT_ID. کلید نسخهٔ ۲ فقط از کانال احرازهویت‌شده دریافت می‌شود.
"""

from __future__ import annotations

import argparse
import ast
import base64
import binascii
import ctypes
import errno
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import math
import os
import platform
import random
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import queue
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlsplit

AGENT_VERSION = "1.1.0"
STATE_DEFAULT = Path(os.path.expanduser("~/.netagent_endpoint_state.json"))
LOG = logging.getLogger("netagent.endpoint")
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_SCREENSHOT_BYTES = 6 * 1024 * 1024
RESULT_RESERVATION_BYTES = 4 * ((MAX_SCREENSHOT_BYTES + 2) // 3) + 64 * 1024
NORMAL_RESULT_RESERVATION_BYTES = 256 * 1024 + 8 * 1024
MAX_EXECUTED_TASK_MEMORY = 200
IS_WINDOWS = platform.system().lower().startswith("win")

DIAGNOSTIC_CAPABILITIES = [
    "inventory", "connectivity_diagnostic", "service_inventory",
    "network_configuration", "approved_network_diagnostic",
]


# ---------------------------------------------------------------------------
# State file (identity + credential; 0600 on POSIX)
# ---------------------------------------------------------------------------


class State:
    def __init__(self, path: Path):
        self.path = path
        self.data: dict = {
            "server_url": None,
            "agent_id": None,
            "agent_token": None,
            "enrolled_at": None,
            "executed_task_ids": [],
        }

    def load(self) -> "State":
        if self.path.exists():
            try:
                self.data.update(json.loads(self.path.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                pass
        return self

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self.data, ensure_ascii=False, indent=2)
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.path.parent,
                                             prefix=self.path.name + ".", delete=False) as stream:
                temporary = Path(stream.name)
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
            if os.name == "posix":
                fd = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    # convenience accessors ---------------------------------------------------

    @property
    def agent_id(self) -> str | None:
        return self.data.get("agent_id")

    @property
    def agent_token(self) -> str | None:
        return self.data.get("agent_token")

    def remember_task(self, task_id: str) -> bool:
        """Replay guard. Returns False when the task was already executed."""
        done: list[str] = self.data.setdefault("executed_task_ids", [])
        if task_id in done:
            return False
        done.append(task_id)
        if len(done) > MAX_EXECUTED_TASK_MEMORY:
            del done[: len(done) - MAX_EXECUTED_TASK_MEMORY]
        return True


MAX_SEEN_NONCES = 200


class ResultSpool:
    """Private durable execution journal and result outbox (stdlib only).

    Unacknowledged results never expire. Acknowledged payloads are removed;
    execution tombstones survive at least the task expiry plus thirty days.
    """

    def __init__(self, state_path: Path, max_pending=128, max_bytes=64 * 1024 * 1024):
        self.directory = self.prepare_directory(state_path)
        self.path = self.directory / "results.sqlite3"
        if self.path.is_symlink():
            raise ValueError("spool database must not be a symlink")
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(fd)
        if os.name == "posix":
            self.path.chmod(0o600)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA secure_delete=ON")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS executions (
                task_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL,
                result_id TEXT NOT NULL UNIQUE, status TEXT NOT NULL,
                started_epoch REAL NOT NULL, expires_epoch REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS results (
                result_id TEXT PRIMARY KEY, task_id TEXT NOT NULL UNIQUE,
                agent_id TEXT NOT NULL, execution_status TEXT NOT NULL,
                payload_json TEXT NOT NULL, created_epoch REAL NOT NULL,
                retry_count INTEGER NOT NULL DEFAULT 0,
                delivery_status TEXT NOT NULL DEFAULT 'pending',
                next_retry_epoch REAL NOT NULL DEFAULT 0, last_error TEXT
            );
            CREATE TABLE IF NOT EXISTS metric_outbox (
                delivery_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL,
                payload_json TEXT NOT NULL, created_epoch REAL NOT NULL,
                retry_count INTEGER NOT NULL DEFAULT 0,
                delivery_status TEXT NOT NULL DEFAULT 'pending',
                next_retry_epoch REAL NOT NULL DEFAULT 0, last_error TEXT
            );
            CREATE TABLE IF NOT EXISTS snapshot_outbox (
                delivery_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, kind TEXT NOT NULL,
                payload_json TEXT NOT NULL, created_epoch REAL NOT NULL,
                retry_count INTEGER NOT NULL DEFAULT 0,
                delivery_status TEXT NOT NULL DEFAULT 'pending',
                next_retry_epoch REAL NOT NULL DEFAULT 0, last_error TEXT
            );
            CREATE INDEX IF NOT EXISTS snapshot_outbox_age ON snapshot_outbox(agent_id, kind, created_epoch);
        """)
        columns = {row[1] for row in self.db.execute("PRAGMA table_info(results)")}
        execution_columns = {row[1] for row in self.db.execute("PRAGMA table_info(executions)")}
        with self.db:
            if "reserved_bytes" not in execution_columns:
                self.db.execute(f"ALTER TABLE executions ADD COLUMN reserved_bytes INTEGER NOT NULL DEFAULT {RESULT_RESERVATION_BYTES}")
            if "lane" not in columns:
                self.db.execute("ALTER TABLE results ADD COLUMN lane TEXT NOT NULL DEFAULT 'results'")
                self.db.execute("UPDATE results SET lane='screenshots' "
                                "WHERE json_type(payload_json, '$.result.data_base64')='text'")
            self.db.execute("CREATE INDEX IF NOT EXISTS results_due ON results(agent_id, lane, next_retry_epoch)")
            self.db.execute("CREATE INDEX IF NOT EXISTS metric_outbox_due ON metric_outbox(agent_id, next_retry_epoch)")
        self.max_pending, self.max_bytes = max_pending, max_bytes
        page_size = self.db.execute("PRAGMA page_size").fetchone()[0]
        pages = self.db.execute("PRAGMA page_count").fetchone()[0]
        page_budget = max(pages, (self.max_bytes + 16 * 1024 * 1024) // page_size)
        self.db.execute(f"PRAGMA max_page_count={page_budget}")


    @staticmethod
    def prepare_directory(state_path: Path) -> Path:
        directory = state_path.with_name(state_path.name + ".spool")
        if directory.is_symlink():
            raise ValueError("spool directory must not be a symlink")
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix":
            if directory.stat().st_uid != os.getuid():
                raise PermissionError("spool must belong to the agent service account")
            directory.chmod(0o700)
        return directory

    def _usage(self):
        pending, size = self.db.execute(
            "SELECT COUNT(*), COALESCE(SUM(length(CAST(payload_json AS BLOB))),0) FROM "
            "(SELECT payload_json FROM results UNION ALL SELECT payload_json FROM metric_outbox "
            "UNION ALL SELECT payload_json FROM snapshot_outbox)"
        ).fetchone()
        running, reserved = self.db.execute(
            "SELECT COUNT(*), COALESCE(SUM(reserved_bytes),0) FROM executions WHERE status='RUNNING'"
        ).fetchone()
        return pending + running, size + reserved

    def has_capacity(self, reserve=RESULT_RESERVATION_BYTES, *, control=False):
        # Keep a small part of the same bounded outbox available for stopping
        # existing console work when large captures or telemetry fill it.
        control_slots = min(2, self.max_pending // 8)
        control_bytes = control_slots * NORMAL_RESULT_RESERVATION_BYTES
        with self.lock:
            slots, size = self._usage()
            return (slots < self.max_pending - (0 if control else control_slots)
                    and size + reserve <= self.max_bytes - (0 if control else control_bytes))

    def has_screenshot_capacity(self):
        with self.lock:
            queued = self.db.execute("SELECT COUNT(*) FROM results WHERE lane='screenshots'").fetchone()[0]
            running = self.db.execute(
                "SELECT COUNT(*) FROM executions WHERE status='RUNNING' AND reserved_bytes>?",
                (NORMAL_RESULT_RESERVATION_BYTES,),
            ).fetchone()[0]
            return queued + running < 4 and self.has_capacity()

    def begin(self, task_id, agent_id, expires_epoch=None, *, reserve=RESULT_RESERVATION_BYTES, control=False):
        with self.lock, self.db:
            if self.db.execute("SELECT 1 FROM executions WHERE task_id=?", (task_id,)).fetchone():
                return False
            if not self.has_capacity(reserve, control=control):
                raise RuntimeError("result spool full; task execution paused")
            self.db.execute(
                "INSERT INTO executions(task_id,agent_id,result_id,status,started_epoch,expires_epoch,reserved_bytes) "
                "VALUES(?,?,?,'RUNNING',?,?,?)",
                (task_id, agent_id, uuid.uuid4().hex, time.time(), expires_epoch or time.time() + 86400, reserve),
            )
            return True

    def put(self, task_id, agent_id, payload, *, max_output_bytes=256 * 1024, lane="results"):
        result = json.dumps(payload.get("result") or {}, ensure_ascii=False, default=str, separators=(",", ":"))
        if len(result.encode()) > max_output_bytes:
            if lane == "screenshots":
                payload = {**payload, "ok": False, "result": {}, "error": "screenshot exceeds the result spool limit"}
                lane = "results"
            else:
                payload = {**payload, "result": {"truncated": True, "excerpt": result[:max_output_bytes // 8]}}
        with self.lock:
            execution = self.db.execute("SELECT * FROM executions WHERE task_id=?", (task_id,)).fetchone()
            if execution is None:
                self.begin(task_id, agent_id)
                execution = self.db.execute("SELECT * FROM executions WHERE task_id=?", (task_id,)).fetchone()
            if execution["agent_id"] != agent_id:
                raise ValueError("result belongs to another agent")
            if execution["status"] != "RUNNING":
                return execution["result_id"]
        payload = {**payload, "error": str(payload.get("error"))[:1000] if payload.get("error") else None,
                   "result_id": execution["result_id"]}
        blob = json.dumps(payload, ensure_ascii=False, default=str, separators=(",", ":"))
        if len(blob.encode("utf-8")) > execution["reserved_bytes"]:
            raise ValueError("task result exceeds reserved spool capacity")
        with self.lock, self.db:
            if not self.db.execute(
                "UPDATE executions SET status='FINISHED' WHERE task_id=? AND status='RUNNING'", (task_id,),
            ).rowcount:
                return execution["result_id"]
            self.db.execute(
                "INSERT INTO results(result_id, task_id, agent_id, execution_status, payload_json, created_epoch, lane)"
                " VALUES(?,?,?,?,?,?,?)",
                (execution["result_id"], task_id, agent_id, "COMPLETED" if payload["ok"] else "FAILED",
                 blob, time.time(), lane),
            )
        return execution["result_id"]

    def recover_interrupted(self, agent_id):
        with self.lock:
            rows = self.db.execute("SELECT * FROM executions WHERE agent_id=? AND status='RUNNING'", (agent_id,)).fetchall()
            for row in rows:
                self.put(row["task_id"], agent_id, {"ok": False, "result": {"interrupted": True},
                         "error": "agent stopped during task execution; task was not re-executed"})

    def due(self, agent_id, limit=8, lane=None):
        lane_filter = " AND lane=?" if lane else ""
        with self.lock:
            return [dict(r) for r in self.db.execute(
                "SELECT * FROM results WHERE agent_id=? AND next_retry_epoch<=? "
                "AND delivery_status!='blocked'" + lane_filter + " ORDER BY created_epoch LIMIT ?",
                (agent_id, time.time(), *((lane,) if lane else ()), limit),
            ).fetchall()]

    def failed_delivery(self, result_id, error, ceiling=300):
        return self._defer_delivery("results", "result_id", result_id, error, ceiling)

    def _defer_delivery(self, table, key, identity, error, ceiling):
        with self.lock, self.db:
            row = self.db.execute(f"SELECT retry_count FROM {table} WHERE {key}=?", (identity,)).fetchone()
            if not row:
                return 0, None
            attempt = row[0] + 1
            category = getattr(error, "category", type(error).__name__)
            permanent = isinstance(error, ApiError) and not error.retryable and error.status not in (401, 403)
            delay = None if permanent else retry_delay(attempt, ceiling, getattr(error, "retry_after", 0))
            self.db.execute(f"UPDATE {table} SET retry_count=?, delivery_status=?, next_retry_epoch=?, last_error=? WHERE {key}=?",
                            (attempt, "blocked" if permanent else "retry", time.time() + (delay or 0), category, identity))
            return attempt, delay

    def put_metrics(self, agent_id, samples, *, max_payload_bytes=256 * 1024):
        """Store one immutable delivery before attempting HTTP; never expire it."""
        if not agent_id or not samples or len(samples) > 500:
            raise ValueError("metrics require an enrolled identity and 1..500 samples")
        delivery_id = "met_" + uuid.uuid4().hex
        collected = time.time()
        prepared = []
        for sample in samples:
            item = dict(sample)
            if item.get("timestamp") is None and item.get("ts_epoch") is None:
                item["ts_epoch"] = collected
            prepared.append(item)
        payload = json.dumps({"delivery_id": delivery_id, "samples": prepared},
                             ensure_ascii=False, allow_nan=False)
        if len(payload.encode("utf-8")) > min(int(max_payload_bytes), 4 * 1024 * 1024):
            raise ValueError("metric batch exceeds the server payload limit")
        with self.lock, self.db:
            if not self.has_metrics_capacity() or not self.has_capacity(
                RESULT_RESERVATION_BYTES + len(payload.encode("utf-8"))
            ):
                raise RuntimeError("result spool full; telemetry collection paused")
            self.db.execute(
                "INSERT INTO metric_outbox(delivery_id, agent_id, payload_json, created_epoch) VALUES(?,?,?,?)",
                (delivery_id, agent_id, payload, collected),
            )
        return delivery_id

    def has_metrics_capacity(self):
        with self.lock:
            pending = self.db.execute("SELECT COUNT(*) FROM metric_outbox").fetchone()[0]
            return pending < max(1, self.max_pending // 2) and self.has_capacity()

    def put_metric_batches(self, agent_id, samples, *, max_payload_bytes=256 * 1024):
        """Byte-aware batching in the same durable outbox, committed together.

        Refuse the entire collection when capacity is insufficient. Never
        silently drop the tail of a resource snapshot or acknowledge a prefix.
        """
        if not agent_id or not samples:
            return []
        if len(samples) > 4096:
            raise ValueError("native collection exceeds 4096 samples")
        limit = min(int(max_payload_bytes), 4*1024*1024)
        collected = time.time()
        chunks, current, size = [], [], 0
        overhead = 100  # exceeds the fixed JSON envelope and UUID size
        for original in samples:
            sample = dict(original)
            if sample.get("timestamp") is None and sample.get("ts_epoch") is None:
                sample["ts_epoch"] = collected
            encoded_size = len(json.dumps(sample, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")) + 1
            if encoded_size + overhead > limit:
                raise ValueError("one metric sample exceeds the server payload limit")
            if current and (len(current) == 500 or size + encoded_size + overhead > limit):
                chunks.append(current)
                current, size = [], 0
            current.append(sample)
            size += encoded_size
        if current:
            chunks.append(current)
        deliveries = []
        for chunk in chunks:
            identifier = "met_" + uuid.uuid4().hex
            payload = json.dumps({"delivery_id": identifier, "samples": chunk}, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
            if len(payload.encode("utf-8")) > limit:
                raise ValueError("metric batch exceeds the server payload limit")
            deliveries.append((identifier, agent_id, payload, collected))
        with self.lock, self.db:
            metric_count = self.db.execute("SELECT COUNT(*) FROM metric_outbox").fetchone()[0]
            pending, payload_size = self._usage()
            incoming = sum(len(row[2].encode("utf-8")) for row in deliveries)
            reserve = min(2, self.max_pending // 8) * NORMAL_RESULT_RESERVATION_BYTES
            if (metric_count + len(deliveries) > max(1, self.max_pending // 2)
                    or pending + len(deliveries) >= self.max_pending - min(2, self.max_pending // 8)
                    or payload_size + incoming + RESULT_RESERVATION_BYTES + reserve > self.max_bytes):
                raise RuntimeError("result spool full; telemetry collection paused")
            self.db.executemany("INSERT INTO metric_outbox(delivery_id,agent_id,payload_json,created_epoch) VALUES(?,?,?,?)", deliveries)
        return [row[0] for row in deliveries]

    def due_metrics(self, agent_id, limit=2):
        with self.lock:
            return [dict(row) for row in self.db.execute(
                "SELECT * FROM metric_outbox WHERE agent_id=? AND next_retry_epoch<=? "
                "AND delivery_status!='blocked' ORDER BY created_epoch, delivery_id LIMIT ?",
                (agent_id, time.time(), max(1, min(limit, 8))),
            ).fetchall()]

    def failed_metrics_delivery(self, delivery_id, error, ceiling=300):
        return self._defer_delivery("metric_outbox", "delivery_id", delivery_id, error, ceiling)

    def has_snapshot_capacity(self, kind, extra_bytes=0):
        limit = 8 if kind == "inventory" else 32
        with self.lock:
            count = self.db.execute("SELECT COUNT(*) FROM snapshot_outbox WHERE kind=?", (kind,)).fetchone()[0]
            pending, size = self._usage()
            control_slots = min(2, self.max_pending // 8)
            return (count < limit and pending + 1 < self.max_pending - control_slots
                    and size + extra_bytes + RESULT_RESERVATION_BYTES
                    + control_slots * NORMAL_RESULT_RESERVATION_BYTES <= self.max_bytes)

    def put_snapshot(self, agent_id, kind, sample):
        delivery_id = "snap_" + uuid.uuid4().hex
        payload = json.dumps({**sample, "delivery_id": delivery_id}, separators=(",", ":"), ensure_ascii=False,
                             allow_nan=False)
        size = len(payload.encode("utf-8"))
        if size > 1024 * 1024:
            raise ValueError("telemetry snapshot exceeds the 1 MiB limit")
        with self.lock, self.db:
            if not self.has_snapshot_capacity(kind, size):
                raise RuntimeError("telemetry snapshot spool is full")
            self.db.execute(
                "INSERT INTO snapshot_outbox(delivery_id,agent_id,kind,payload_json,created_epoch) VALUES(?,?,?,?,?)",
                (delivery_id, agent_id, kind, payload, time.time()),
            )
        return delivery_id

    def due_snapshot(self, agent_id, kind):
        with self.lock:
            row = self.db.execute(
                "SELECT * FROM snapshot_outbox WHERE agent_id=? AND kind=? AND delivery_status!='blocked' "
                "ORDER BY created_epoch, rowid LIMIT 1", (agent_id, kind),
            ).fetchone()
        return dict(row) if row and row["next_retry_epoch"] <= time.time() else None

    def acknowledge_snapshot(self, row, response, *, legacy=False):
        expected = {"status": "stored", "agent_id": row["agent_id"], "kind": row["kind"],
                    "delivery_id": row["delivery_id"]}
        if response.get("ack") != expected and not (legacy and response.get("stored") is not None):
            return False
        with self.lock, self.db:
            self.db.execute("DELETE FROM snapshot_outbox WHERE delivery_id=? AND agent_id=?",
                            (row["delivery_id"], row["agent_id"]))
        return True

    def failed_snapshot_delivery(self, delivery_id, error, ceiling=300):
        return self._defer_delivery("snapshot_outbox", "delivery_id", delivery_id, error, ceiling)

    def acknowledge_metrics(self, row, response):
        if response.get("ack") != {"status": "stored", "agent_id": row["agent_id"], "delivery_id": row["delivery_id"]}:
            return False
        with self.lock, self.db:
            self.db.execute("DELETE FROM metric_outbox WHERE delivery_id=? AND agent_id=?",
                            (row["delivery_id"], row["agent_id"]))
        return True

    def acknowledge(self, row, response):
        expected = {"status": "stored", "result_id": row["result_id"],
                    "task_id": row["task_id"], "agent_id": row["agent_id"]}
        if response.get("ack") != expected:
            return False
        with self.lock, self.db:
            self.db.execute("DELETE FROM results WHERE result_id=? AND agent_id=?", (row["result_id"], row["agent_id"]))
            self.db.execute("UPDATE executions SET status='DELIVERED' WHERE task_id=?", (row["task_id"],))
            self.db.execute("DELETE FROM executions WHERE status='DELIVERED' AND expires_epoch < ?", (time.time() - 30 * 86400,))
        return True

    def close(self):
        with self.lock:
            self.db.close()


# ---------------------------------------------------------------------------
# HTTP client (stdlib urllib; TLS verification never disabled)
# ---------------------------------------------------------------------------


class ApiError(RuntimeError):
    def __init__(self, status: int, message: str = "", *, category: str | None = None,
                 retryable: bool | None = None, retry_after: float = 0):
        self.status = status
        self.category = category or {
            400: "validation", 401: "authentication", 403: "forbidden", 404: "not_found",
            409: "conflict", 413: "payload_too_large", 422: "validation", 429: "rate_limited",
            408: "request_timeout",
        }.get(status, "server_error" if 500 <= status < 600 else "transport" if not status else "http_error")
        self.retryable = (status in {0, 408, 429} or 500 <= status < 600) if retryable is None else retryable
        self.retry_after = retry_after
        super().__init__(message or self.category)


def retry_delay(attempt: int, ceiling: float, retry_after: float = 0) -> float:
    cap = min(ceiling, 2.0 ** min(attempt, 16))
    return max(retry_after, random.uniform(cap / 2, cap))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Agent credentials and claim bodies are scoped to the configured origin.
        return None


class ApiClient:
    def __init__(self, server_url: str, agent_token: str | None = None,
                 ca_bundle: str | None = None, timeout: float = 15.0):
        self.base = server_url.rstrip("/")
        parts = urlsplit(self.base)
        if parts.scheme not in {"https", "http"} or not parts.hostname or parts.username is not None:
            raise ValueError("use an http(s) server URL without embedded credentials")
        if parts.query or parts.fragment:
            raise ValueError("server URL must not contain a query or fragment")
        self.agent_token = agent_token
        self.timeout = timeout
        self._ctx = ssl.create_default_context(cafile=ca_bundle)
        self._opener = urllib.request.build_opener(
            _NoRedirect(), urllib.request.HTTPSHandler(context=self._ctx),
        )

    @staticmethod
    def _retry_after(value: str | None) -> float:
        if value:
            try:
                return max(0, min(threading.TIMEOUT_MAX, int(value)))
            except ValueError:
                try:
                    return max(0.0, parsedate_to_datetime(value).timestamp() - time.time())
                except (TypeError, ValueError, OverflowError):
                    pass
        return 0

    @staticmethod
    def _transport_error(exc: Exception, *, reading: bool) -> ApiError:
        wrapped = isinstance(exc, urllib.error.URLError)
        cause = exc.reason if wrapped else exc
        if isinstance(cause, ssl.SSLCertVerificationError):
            return ApiError(0, category="tls_certificate", retryable=False)
        if isinstance(cause, ssl.SSLError):
            return ApiError(0, category="tls_protocol", retryable=False)
        if isinstance(cause, socket.gaierror):
            return ApiError(0, category="dns_resolution")
        if isinstance(cause, ConnectionRefusedError) or getattr(cause, "errno", None) in {errno.ECONNREFUSED, 10061}:
            return ApiError(0, category="connection_refused")
        if isinstance(cause, TimeoutError):
            category = "read_timeout" if reading or not wrapped else "connect_timeout"
            return ApiError(0, category=category)
        return ApiError(0, category="connection_interrupted")

    def request(self, method: str, path: str, payload: dict | None = None,
                auth: bool = True) -> dict:
        correlation = uuid.uuid4().hex
        headers = {"Content-Type": "application/json", "X-Request-ID": correlation,
                   "User-Agent": f"netagent-endpoint/{AGENT_VERSION}"}
        if auth:
            if not self.agent_token:
                raise ApiError(0, category="missing_credential", retryable=False)
            headers["Authorization"] = f"Bearer {self.agent_token}"
        data = None
        if payload is not None:
            data = json.dumps(payload, ensure_ascii=False, default=str, separators=(",", ":")).encode("utf-8")
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        started = time.monotonic()
        route = path.partition("?")[0]
        status, received, reading = 0, 0, False
        category = "ok"
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                reading = True
                status = resp.status
                response_id = resp.headers.get("X-Request-ID") or ""
                if re.fullmatch(r"[A-Za-z0-9_-]{1,80}", response_id):
                    correlation = response_id
                length = resp.headers.get("Content-Length")
                if length and length.isdecimal() and int(length) > MAX_RESPONSE_BYTES:
                    raise ApiError(status, category="response_too_large", retryable=False)
                body = resp.read(MAX_RESPONSE_BYTES + 1)
                received = len(body)
                if received > MAX_RESPONSE_BYTES:
                    raise ApiError(status, category="response_too_large", retryable=False)
                if length and length.isdecimal() and received != int(length):
                    raise ApiError(status, category="incomplete_response", retryable=True)
            try:
                result = json.loads(body)
            except (ValueError, UnicodeError):
                raise ApiError(status, category="invalid_json", retryable=True) from None
            if not isinstance(result, dict):
                raise ApiError(status, category="invalid_response_shape", retryable=True)
            return result
        except urllib.error.HTTPError as exc:
            status = exc.code
            error_headers = exc.headers or {}
            response_id = error_headers.get("X-Request-ID") or ""
            if re.fullmatch(r"[A-Za-z0-9_-]{1,80}", response_id):
                correlation = response_id
            error = ApiError(status, retry_after=self._retry_after(error_headers.get("Retry-After")))
            category = error.category
            exc.close()
            raise error from None
        except (urllib.error.URLError, OSError, http.client.HTTPException) as exc:
            error = self._transport_error(exc, reading=reading)
            category = error.category
            raise error from None
        except ApiError as exc:
            category = exc.category
            raise
        finally:
            LOG.debug("http method=%s path=%s status=%s duration_ms=%.1f request_bytes=%s response_bytes=%s category=%s request_id=%s",
                      method, route, status or "-", (time.monotonic() - started) * 1000,
                      len(data or b""), received, category, correlation)


# ---------------------------------------------------------------------------
# Signed-envelope verification (must match central services/tasks.py)
# ---------------------------------------------------------------------------

ENVELOPE_KIND = "netagent.admin-task.v1"


def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, default=str).encode("utf-8")


def derive_signing_key(master: str, agent_id: str) -> str:
    """Same derivation as the central server: two sha256 hex digests."""
    first = hashlib.sha256(master.encode("utf-8")).hexdigest()
    second = hashlib.sha256(f"{master}:{agent_id}".encode("utf-8")).hexdigest()
    return f"{first}:{second}"


def verify_envelope(message: dict, master_key: str, agent_id: str,
                    seen_nonces: list[str] | None = None, *, allow_legacy=False) -> tuple[bool, str]:
    """Version 2 takes only this agent's key; upgraded agents reject downgrade."""
    import math
    env = message.get("envelope")
    if not isinstance(env, dict) or not master_key:
        return False, "missing envelope or credential"
    required = ("kind", "task_id", "agent_id", "type", "params_sha256", "expires_epoch", "nonce")
    if env.get("kind") == "netagent.admin-task.v2":
        required += ("protocol_version", "key_id", "timeout_seconds")
        key = master_key
        if env.get("protocol_version") != 2 or env.get("timeout_seconds") != message.get("timeout_seconds"):
            return False, "protocol or timeout mismatch"
    elif allow_legacy and env.get("kind") == ENVELOPE_KIND:
        key = derive_signing_key(master_key, agent_id)
    else:
        return False, "unsupported or legacy envelope"
    if any(k not in env for k in required):
        return False, "incomplete envelope"
    payload = {k: env[k] for k in required}
    signature = env.get("signature")
    if not isinstance(signature, str):
        return False, "invalid signature type"
    expected = hmac.new(key.encode(), _canonical(payload), hashlib.sha256).hexdigest()
    if not signature.isascii() or not hmac.compare_digest(signature, expected):
        return False, "bad signature"
    if payload["agent_id"] != agent_id:
        return False, "envelope addressed to another agent"
    if payload["task_id"] != message.get("task_id") or payload["type"] != message.get("type"):
        return False, "envelope/task identity mismatch"
    params_digest = hashlib.sha256(_canonical(message.get("params") or {})).hexdigest()
    if params_digest != payload["params_sha256"]:
        return False, "params do not match the signed digest"
    try:
        expires = float(payload["expires_epoch"])
        if not math.isfinite(expires) or time.time() > expires:
            return False, "envelope expired"
    except (ValueError, TypeError):
        return False, "invalid expiry"
    nonce = payload["nonce"]
    if not isinstance(nonce, str) or not nonce:
        return False, "invalid nonce"
    if seen_nonces is not None:
        if nonce in seen_nonces:
            return False, "nonce replay (already accepted)"
        seen_nonces.append(nonce)
        del seen_nonces[:-MAX_SEEN_NONCES]
    return True, "ok"


# ---------------------------------------------------------------------------
# Collectors — shared core, platform-specific branches (same file)
# ---------------------------------------------------------------------------


def classify_iface_name(name: str) -> str:
    n = (name or "").lower()
    if n == "lo" or n.startswith("lo0") or "loopback" in n:
        return "loopback"
    if any(m in n for m in ("tun", "tap", "wg", "ppp", "vpn", "tunnel", "zt")):
        return "vpn"
    if any(m in n for m in ("docker", "veth", "br-", "virbr", "vmnet", "vbox",
                            "hyper-v", "virtual", "vmware", "vethernet")):
        return "virtual"
    return "unknown"


def _safe_network(addr: str, prefix: int | None) -> tuple[str, str | None]:
    """Return (ip, cidr_or_None) — never raises on odd input."""
    try:
        ip = ipaddress.ip_address(addr.split("%")[0])
    except ValueError:
        return addr, None
    cidr = None
    if prefix is not None:
        try:
            cidr = str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
        except ValueError:
            cidr = None
    return str(ip), cidr


def _run_cmd(argv: list[str], timeout: float = 10.0,
             max_bytes: int = 256 * 1024, *, env=None) -> tuple[int, str, str]:
    """Run a fixed-argument command; never shell=True; bounded output."""
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=timeout, env=env)  # noqa: S603
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as exc:
        return 127, "", f"{exc.__class__.__name__}"
    out = proc.stdout.decode("utf-8", "replace")[:max_bytes]
    err = proc.stderr.decode("utf-8", "replace")[:4096]
    return proc.returncode, out, err


def _windows_function(library, name, argtypes, restype):
    """Declare the native ABI explicitly, including 64-bit pointer returns."""
    function = getattr(getattr(ctypes.windll, library), name)
    function.argtypes = argtypes
    function.restype = restype
    return function


def _windows_system_directory() -> Path:
    buffer = ctypes.create_unicode_buffer(32768)
    function = _windows_function("kernel32", "GetSystemDirectoryW",
                                 [ctypes.c_wchar_p, ctypes.c_uint32], ctypes.c_uint32)
    length = function(buffer, len(buffer))
    if not 0 < length < len(buffer):
        raise OSError("GetSystemDirectoryW failed")
    return Path(buffer.value)


def _run_telemetry_cmd(argv: list[str], timeout: float = 8.0,
                       max_bytes: int = 256 * 1024) -> tuple[int, str, str]:
    """Read-only collector commands with bounded capture, fixed paths and no shell.

    Unlike truncating subprocess.run() after it exits, reader buffers are
    bounded while the process runs. Excess output terminates the observation.
    No script or executable is supplied by the server.
    """
    arguments = list(argv)
    try:
        if IS_WINDOWS:
            system_directory = _windows_system_directory()
            if arguments[0] == "powershell":
                arguments[0] = str(system_directory / "WindowsPowerShell" / "v1.0" / "powershell.exe")
                command_index = arguments.index("-Command") + 1
                arguments[command_index] = ("[Console]::OutputEncoding=New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false; try { " +
                    arguments[command_index] + " } catch { [Console]::Error.WriteLine('native_error:'+($_.Exception.HResult)); exit 1 }")
            elif arguments[0] == "sc.exe":
                arguments[0] = str(system_directory / "sc.exe")
            else:
                raise ValueError("unsupported Windows telemetry executable")
        elif arguments[0] == "systemctl":
            arguments[0] = next((p for p in ("/usr/bin/systemctl", "/bin/systemctl")
                                 if Path(p).is_file()), "/usr/bin/systemctl")
        else:
            raise ValueError("unsupported Linux telemetry executable")
        process = subprocess.Popen(arguments, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False)
    except (AttributeError, FileNotFoundError, OSError, ValueError) as exc:
        return 127, "", type(exc).__name__
    buffers = [bytearray(), bytearray()]
    exceeded = threading.Event()

    def drain(stream, index, limit):
        try:
            while chunk := stream.read(4096):
                remaining = max(0, limit - len(buffers[index]))
                buffers[index].extend(chunk[:remaining])
                if len(chunk) > remaining:
                    exceeded.set()
                    process.kill()
                    break
        except OSError:
            pass

    readers = [threading.Thread(target=drain, args=(stream, index, limit), daemon=True)
               for index, (stream, limit) in enumerate(((process.stdout, max_bytes), (process.stderr, 4096)))]
    for reader in readers:
        reader.start()
    timed_out = False
    try:
        process.wait(timeout=min(30.0, max(0.1, timeout)))
    except subprocess.TimeoutExpired:
        timed_out = True
        process.kill()
        process.wait(timeout=2)
    finally:
        for reader in readers:
            reader.join(timeout=1)
        process.stdout.close()
        process.stderr.close()
    out, err = (bytes(buffer).decode("utf-8-sig", "replace") for buffer in buffers)
    if timed_out or exceeded.is_set():
        return 124, "", "timeout" if timed_out else "output_limit"
    return process.returncode, out, err


def collect_platform() -> dict:
    uname = platform.uname()
    os_name = None
    if not IS_WINDOWS:
        for candidate in ("/etc/os-release", "/usr/lib/os-release"):
            try:
                for line in Path(candidate).read_text(encoding="utf-8").splitlines():
                    if line.startswith("PRETTY_NAME="):
                        os_name = line.split("=", 1)[1].strip().strip('"')
                        break
            except OSError:
                continue
            if os_name:
                break
    return {
        "os_family": uname.system or None,
        "os_name": os_name or (f"{uname.system} {uname.release}" if IS_WINDOWS else None),
        "os_version": uname.release or None,
        "kernel": uname.version or None,
        "arch": uname.machine or None,
    }


def collect_boot_uptime() -> tuple[float | None, float | None]:
    if IS_WINDOWS:
        rc, out, _ = _run_cmd([
            "powershell", "-NoProfile", "-NonInteractive", "-Command",
            "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')",
        ], timeout=20)
        if rc == 0 and out.strip():
            try:
                from datetime import datetime

                boot = datetime.fromisoformat(out.strip()).timestamp()
                return boot, max(0.0, time.time() - boot)
            except ValueError:
                return None, None
        return None, None
    try:
        uptime = float(Path("/proc/uptime").read_text().split()[0])
        return time.time() - uptime, uptime
    except (OSError, ValueError, IndexError):
        return None, None


def _collect_interfaces_linux() -> tuple[list[dict], str | None]:
    rc, out, err = _run_cmd(["ip", "-j", "addr"], timeout=10)
    ifaces: list[dict] = []
    if rc == 0 and out.strip():
        try:
            for item in json.loads(out):
                ipv4, ipv6, networks_v4 = [], [], []
                for addr in item.get("addr_info", []):
                    local = str(addr.get("local") or "")
                    plen = addr.get("prefixlen")
                    ip = _to_ip(local)
                    if ip is None:
                        continue
                    entry = f"{ip}/{plen}" if plen is not None else str(ip)
                    if ip.version == 4:
                        if str(ip).startswith("169.254."):
                            continue
                        ipv4.append(entry)
                        if plen is not None:
                            try:
                                networks_v4.append(str(ipaddress.ip_network(
                                    f"{ip}/{plen}", strict=False)))
                            except ValueError:
                                pass
                    else:
                        if str(ip).lower().startswith("fe80:"):
                            continue  # link-local
                        ipv6.append(entry)
                ifaces.append({
                    "name": item.get("ifname"),
                    "ifindex": item.get("ifindex"),
                    "status": "up" if item.get("operstate") == "UP" else
                              (item.get("operstate") or "unknown").lower(),
                    "mac": item.get("address"),
                    "ipv4": ipv4, "ipv6": ipv6,
                    "connected_networks": networks_v4,
                    "gateway": None,
                    "classification": classify_iface_name(item.get("ifname", "")),
                    "dns_servers": [],
                })
        except (ValueError, KeyError, TypeError):
            ifaces = []
    if ifaces:
        # default gateway (JSON first, text fallback)
        rc2, out2, _ = _run_cmd(["ip", "-j", "route", "show", "default"], timeout=5)
        gateway = None
        if rc2 == 0 and out2.strip():
            try:
                routes = json.loads(out2)
                if routes:
                    gateway = routes[0].get("gateway")
            except ValueError:
                pass
        if gateway is None:
            rc3, out3, _ = _run_cmd(["ip", "route", "show", "default"], timeout=5)
            if rc3 == 0:
                match = re.search(r"default via (\S+)", out3)
                gateway = match.group(1) if match else None
        for iface in ifaces:
            if iface["classification"] != "loopback":
                iface["gateway"] = gateway
        # DNS from resolv.conf
        try:
            dns = [l.split()[1] for l in
                   Path("/etc/resolv.conf").read_text().splitlines()
                   if l.startswith("nameserver") and len(l.split()) >= 2][:5]
            for iface in ifaces:
                iface["dns_servers"] = dns
        except OSError:
            pass
        return ifaces, None
    return [], err or "ip command unavailable"


def _to_ip(value: str):
    try:
        return ipaddress.ip_address(value.split("/")[0].split("%")[0])
    except ValueError:
        return None


_PS_IPCONFIG = (
    "Get-NetIPConfiguration | ForEach-Object { $a = $_; "
    "[pscustomobject]@{ name=$a.InterfaceAlias; "
    "idx=$a.InterfaceIndex; guid=[string]$a.NetAdapter.InterfaceGuid; "
    "status=$a.NetAdapter.Status; mac=$a.NetAdapter.MacAddress; "
    "ipv4=@($a.IPv4Address | ForEach-Object { \"$($_.IPAddress)/$($_.PrefixLength)\" }); "
    "ipv6=@($a.IPv6Address | ForEach-Object { \"$($_.IPAddress)/$($_.PrefixLength)\" }); "
    "gw=@($a.IPv4DefaultGateway | ForEach-Object { $_.NextHop }); "
    "dns=@($a.DNSServer | ForEach-Object { $_.ServerAddresses }) } } | ConvertTo-Json -Depth 3"
)


def _collect_interfaces_windows() -> tuple[list[dict], str | None]:
    rc, out, err = _run_cmd(
        ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
         "Bypass", "-Command", _PS_IPCONFIG], timeout=30)
    ifaces: list[dict] = []
    if rc == 0 and out.strip():
        try:
            data = json.loads(out)
            if isinstance(data, dict):
                data = [data]
            for item in data:
                ipv4, ipv6, nets = [], [], []
                for raw in item.get("ipv4") or []:
                    raw = str(raw)
                    if "/" in raw:
                        addr_s, plen_s = raw.split("/", 1)
                        try:
                            plen = int(plen_s)
                        except ValueError:
                            plen = None
                    else:
                        addr_s, plen = raw, None
                    ip = _to_ip(addr_s)
                    if ip is None or ip.version != 4 or str(ip).startswith("169.254."):
                        continue
                    ipv4.append(f"{ip}/{plen}" if plen is not None else str(ip))
                    if plen is not None:
                        try:
                            nets.append(str(ipaddress.ip_network(f"{ip}/{plen}", strict=False)))
                        except ValueError:
                            pass
                ipv6 = [str(v) for v in (item.get("ipv6") or [])
                        if "fe80::" not in str(v).lower()][:8]
                gw = (item.get("gw") or [None])[0]
                ifaces.append({
                    "name": item.get("name"),
                    "ifindex": item.get("idx"),
                    "interface_guid": item.get("guid"),
                    "status": str(item.get("status") or "unknown").lower(),
                    "mac": item.get("mac"),
                    "ipv4": ipv4, "ipv6": ipv6,
                    "connected_networks": nets,
                    "gateway": gw,
                    "classification": classify_iface_name(item.get("name", "")),
                    "dns_servers": [str(d) for d in (item.get("dns") or [])][:5],
                })
        except (ValueError, KeyError, TypeError):
            ifaces = []
    if ifaces:
        return ifaces, None
    # honest failure: no fabricated data
    return [], err or "PowerShell interface enumeration failed"


def collect_interfaces() -> tuple[list[dict], str | None]:
    if IS_WINDOWS:
        return _collect_interfaces_windows()
    return _collect_interfaces_linux()


def collect_listening_ports() -> dict:
    """Selected local listening TCP ports (no process cmdlines — privacy)."""
    if IS_WINDOWS:
        ps = ("Get-NetTCPConnection -State Listen | Select-Object -First 50 "
              "-Property LocalAddress,LocalPort | ConvertTo-Json -Compress")
        rc, out, err = _run_cmd(["powershell", "-NoProfile", "-NonInteractive",
                                 "-ExecutionPolicy", "Bypass", "-Command", ps], timeout=30)
        if rc != 0:
            return {"ok": False, "error": err or "Get-NetTCPConnection failed"}
        try:
            data = json.loads(out)
            data = data if isinstance(data, list) else [data]
            ports = sorted({int(d["LocalPort"]) for d in data if d.get("LocalPort")})
            return {"ok": True, "listening_tcp_ports": ports[:50]}
        except (ValueError, KeyError, TypeError) as exc:
            return {"ok": False, "error": f"parse failed: {exc}"}
    rc, out, err = _run_cmd(["ss", "-tln"], timeout=10)
    if rc != 0:
        return {"ok": False, "error": err or "ss unavailable"}
    ports = set()
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 4 and parts[0] == "LISTEN":
            addr = parts[3].rsplit(":", 1)
            if len(addr) == 2 and addr[1].isdigit():
                ports.add(int(addr[1]))
    return {"ok": True, "listening_tcp_ports": sorted(ports)[:50]}


def collect_arp_cache() -> dict:
    """Local ARP/neighbor cache — cheap, passive Layer-2 context."""
    if IS_WINDOWS:
        rc, out, err = _run_cmd(["arp", "-a"], timeout=15)
        if rc != 0:
            return {"ok": False, "error": err or "arp failed"}
        entries = []
        for line in out.splitlines():
            m = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{12,17})\s+(\S+)", line)
            if m:
                entries.append({"ip": m.group(1), "mac": m.group(2).lower().replace("-", ":"),
                                "state": m.group(3)})
        return {"ok": True, "arp": entries[:100]}
    rc, out, err = _run_cmd(["ip", "-j", "neigh"], timeout=10)
    if rc == 0 and out.strip():
        try:
            data = json.loads(out)
            entries = [{"ip": d.get("dst"), "mac": d.get("lladdr"),
                        "state": d.get("state") if isinstance(d.get("state"), str)
                        else (d.get("state") or [""])[0]}
                       for d in data if d.get("dst")][:100]
            return {"ok": True, "arp": entries}
        except ValueError:
            pass
    rc, out, err = _run_cmd(["ip", "neigh"], timeout=10)
    if rc != 0:
        return {"ok": False, "error": err or "ip neigh unavailable"}
    entries = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 5 and "dev" in parts:
            try:
                idx = parts.index("lladdr")
                mac = parts[idx + 1]
            except ValueError:
                mac = None
            entries.append({"ip": parts[0], "mac": mac, "state": parts[-1]})
    return {"ok": True, "arp": entries[:100]}


def collect_optional_stats() -> dict:
    """Bounded, privacy-conscious optional stats; unavailable is reported."""
    stats: dict = {"cpu_percent": None, "memory": None}
    mem, _, _ = _read_memory_and_swap_snapshot()
    if mem is not None:
        stats["memory"] = {
            "total_kb": mem["total_kb"],
            "available_kb": mem["available_kb"],
            "used_percent": round(mem["used_percent"], 1) if mem.get("used_percent") is not None else None,
        }
    return stats


# ---------------------------------------------------------------------------
# Advanced endpoint telemetry collectors (stdlib-only, Linux & Windows)
# ---------------------------------------------------------------------------

_SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._:-]{0,127}$")
_CPU_CORE_LINE_RE = re.compile(r"^cpu(\d+)$")
_WHOLE_DISK_NAME_RE = re.compile(
    r"^(?:sd[a-z]+|vd[a-z]+|hd[a-z]+|xvd[a-z]+|nvme\d+n\d+|mmcblk\d+)$"
)
_EXCLUDED_DISK_PREFIXES = ("loop", "ram", "zram", "sr", "fd", "nbd", "dm-", "md")

DEFAULT_EXCLUDED_FS_TYPES = frozenset({
    "proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2",
    "pstore", "bpf", "tracefs", "debugfs", "securityfs", "configfs",
    "fusectl", "hugetlbfs", "mqueue", "ramfs", "autofs", "binfmt_misc",
    "rpc_pipefs", "nfsd", "overlay", "squashfs", "nsfs", "efivarfs",
    "fuse.portal", "fuse.gvfsd-fuse", "selinuxfs", "devfs", "fdescfs",
})
REMOTE_FS_TYPES = frozenset({"nfs", "nfs4", "cifs", "smbfs", "ceph", "glusterfs", "fuse.sshfs", "fuse.rclone"})
DEFAULT_EXCLUDED_MOUNT_PREFIXES = (
    "/proc", "/sys", "/dev", "/run", "/snap/",
    "/var/lib/docker/", "/var/lib/containers/",
)
DEFAULT_CATEGORY_INTERVALS: dict[str, int] = {
    "cpu": 15,
    "network": 15,
    "disk_io": 15,
    "memory": 30,
    "swap": 30,
    "service": 30,
    "filesystem": 60,
    "sensor": 60,
}


def parse_service_allowlist(raw: str | list[str] | None, *, max_items: int = 32) -> list[str]:
    """Validate an explicit allowlist of OS service names (no shell injection)."""
    if not raw:
        return []
    parts = raw if isinstance(raw, list) else str(raw).split(",")
    out: list[str] = []
    for item in parts:
        name = str(item or "").strip()
        if not name:
            continue
        if not _SERVICE_NAME_RE.fullmatch(name):
            raise ValueError("invalid monitored service identifier")
        if IS_WINDOWS:
            name = name.lower()
        if name not in out:
            out.append(name)
            if len(out) > max_items:
                raise ValueError("too many monitored services")
    return out


def _unescape_proc_mount_field(value: str) -> str:
    return (
        value.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
    )


def _read_native_file(path: Path | str, max_bytes: int = 1024 * 1024) -> str:
    with Path(path).open("r", encoding="utf-8") as stream:
        content = stream.read(max_bytes + 1)
    if len(content) > max_bytes:
        raise ValueError("native snapshot exceeds collection limit")
    return content


def _resource_id(resource_type: str, *identity_parts) -> str:
    identity = json.dumps(identity_parts, ensure_ascii=False, separators=(",", ":"))
    return resource_type + ":" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]


class CpuCounters(NamedTuple):
    total: int
    idle: int
    iowait: int
    components: tuple[int, ...] = ()
    iowait_supported: bool = True


def parse_proc_stat(text: str) -> dict[str, CpuCounters]:
    """Parse Linux /proc/stat into cumulative CPU snapshots.

    Per Linux proc(5), user/nice already include guest/guest_nice, so we sum the
    8 base columns (user, nice, system, idle, iowait, irq, softirq, steal) to
    avoid double-counting guest CPU time.
    """
    out: dict[str, CpuCounters] = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if not parts:
            continue
        label = parts[0]
        if label != "cpu" and not _CPU_CORE_LINE_RE.fullmatch(label):
            continue
        nums: list[int] = []
        for token in parts[1:9]:
            try:
                val = int(token)
            except ValueError:
                nums = []
                break
            if val < 0:
                nums = []
                break
            nums.append(val)
        if len(nums) < 4:
            continue
        iowait_supported = len(nums) >= 5
        while len(nums) < 8:
            nums.append(0)
        total = sum(nums)
        key = "total" if label == "cpu" else label
        out[key] = CpuCounters(total, nums[3], nums[4], tuple(nums), iowait_supported)
    return out


def parse_proc_loadavg(text: str) -> tuple[float, float, float] | None:
    parts = (text or "").split()
    if len(parts) < 3:
        return None
    try:
        l1, l5, l15 = float(parts[0]), float(parts[1]), float(parts[2])
    except ValueError:
        return None
    if any(v < 0 or v != v or v == float("inf") for v in (l1, l5, l15)):
        return None
    return l1, l5, l15


def parse_proc_meminfo(text: str) -> dict[str, int]:
    """Parse /proc/meminfo KiB values cleanly."""
    meminfo: dict[str, int] = {}
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        tokens = value.strip().split()
        if len(tokens) != 2 or tokens[1] != "kB":
            continue
        try:
            num = int(tokens[0])
        except ValueError:
            continue
        if num >= 0:
            meminfo[key.strip()] = num
    return meminfo


def _memory_and_swap_from_meminfo(meminfo: dict[str, int]) -> tuple[dict | None, dict | None, str | None]:
    memory = None
    swap = None
    swap_status = "unavailable"
    total_kb = meminfo.get("MemTotal")
    if total_kb is not None and total_kb > 0:
        avail_kb = meminfo.get("MemAvailable")
        estimated = False
        if avail_kb is None and all(k in meminfo for k in ("MemFree", "Buffers", "Cached")):
            # A labelled approximation for old kernels; MemFree alone is
            # insufficient to claim available memory.
            avail_kb = min(total_kb, max(0, meminfo["MemFree"] + meminfo["Buffers"] +
                           meminfo["Cached"] + meminfo.get("SReclaimable", 0) - meminfo.get("Shmem", 0)))
            estimated = True
        if avail_kb is not None and not 0 <= avail_kb <= total_kb:
            avail_kb = None
        used_kb = total_kb - avail_kb if avail_kb is not None else None
        memory = {
                "total_kb": total_kb,
                "available_kb": avail_kb,
                "used_kb": used_kb,
                "total_bytes": total_kb * 1024,
                "available_bytes": avail_kb * 1024 if avail_kb is not None else None,
                "used_bytes": used_kb * 1024 if used_kb is not None else None,
                "used_percent": round((used_kb * 100.0) / total_kb, 2) if used_kb is not None else None,
                "available_estimated": estimated,
            }
    if "SwapTotal" in meminfo:
        swap_total_kb = meminfo["SwapTotal"]
        swap_free_kb = meminfo.get("SwapFree")
        if swap_total_kb == 0:
            swap = {
                "total_bytes": 0,
                "used_bytes": 0,
                "free_bytes": 0,
                "used_percent": None,
            }
            swap_status = "not_configured"
        elif swap_free_kb is not None and 0 <= swap_free_kb <= swap_total_kb:
            swap_used_kb = swap_total_kb - swap_free_kb
            swap = {
                "total_bytes": swap_total_kb * 1024,
                "used_bytes": swap_used_kb * 1024,
                "free_bytes": swap_free_kb * 1024,
                "used_percent": round((swap_used_kb * 100.0) / swap_total_kb, 2),
            }
            swap_status = "available"
        else:
            swap_status = "error"
    return memory, swap, swap_status


def _read_windows_memory_ctypes() -> tuple[int, int] | None:
    if not IS_WINDOWS:
        return None
    try:
        class _MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_uint32),
                ("dwMemoryLoad", ctypes.c_uint32),
                ("ullTotalPhys", ctypes.c_uint64),
                ("ullAvailPhys", ctypes.c_uint64),
                ("ullTotalPageFile", ctypes.c_uint64),
                ("ullAvailPageFile", ctypes.c_uint64),
                ("ullTotalVirtual", ctypes.c_uint64),
                ("ullAvailVirtual", ctypes.c_uint64),
                ("ullAvailExtendedVirtual", ctypes.c_uint64),
            ]

        mem_status = _MEMORYSTATUSEX()
        mem_status.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
        function = _windows_function("kernel32", "GlobalMemoryStatusEx",
                                     [ctypes.POINTER(_MEMORYSTATUSEX)], ctypes.c_int32)
        if function(ctypes.byref(mem_status)):
            return int(mem_status.ullTotalPhys), int(mem_status.ullAvailPhys)
    except (AttributeError, OSError, ValueError):
        return None
    return None


def _read_memory_and_swap_snapshot(*, include_swap: bool = False) -> tuple[dict | None, dict | None, str]:
    if not IS_WINDOWS:
        try:
            with open("/proc/meminfo", encoding="utf-8") as fh:
                meminfo = parse_proc_meminfo(fh.read(64 * 1024))
            mem, swap, swap_status = _memory_and_swap_from_meminfo(meminfo)
            return mem, swap, swap_status
        except PermissionError:
            return None, None, "permission_denied"
        except OSError:
            return None, None, "unavailable"

    memory = None
    ct_mem = _read_windows_memory_ctypes()
    if ct_mem and ct_mem[0] > 0 and 0 <= ct_mem[1] <= ct_mem[0]:
        total_b, avail_b = ct_mem
        used_b = total_b - avail_b
        memory = {
            "total_kb": total_b // 1024,
            "available_kb": avail_b // 1024,
            "used_kb": used_b // 1024,
            "total_bytes": total_b,
            "available_bytes": avail_b,
            "used_bytes": used_b,
            "used_percent": round((used_b * 100.0) / total_b, 2),
        }
    else:
        ps = ("$ErrorActionPreference='Stop'; $o=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop; "
              "[pscustomobject]@{t=$o.TotalVisibleMemorySize;f=$o.FreePhysicalMemory} | ConvertTo-Json -Compress")
        rc, out, _ = _run_telemetry_cmd(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps])
        if rc == 0 and out.strip():
            try:
                d = json.loads(out)
                total_kb, free_kb = _native_counter(d["t"]), _native_counter(d["f"])
                if total_kb > 0 and 0 <= free_kb <= total_kb:
                    used_kb = total_kb - free_kb
                    memory = {
                        "total_kb": total_kb,
                        "available_kb": free_kb,
                        "used_kb": used_kb,
                        "total_bytes": total_kb * 1024,
                        "available_bytes": free_kb * 1024,
                        "used_bytes": used_kb * 1024,
                        "used_percent": round((used_kb * 100.0) / total_kb, 2),
                    }
            except (ValueError, KeyError, TypeError):
                pass

    if not include_swap:
        return memory, None, "unavailable"

    swap = None
    swap_status = "unavailable"
    ps_swap = (
        "$ErrorActionPreference='Stop'; @(Get-CimInstance Win32_PageFileUsage -ErrorAction Stop | Select-Object "
        "@{n='t';e={$_.AllocatedBaseSize}},@{n='u';e={$_.CurrentUsage}}) | "
        "ConvertTo-Json -Compress"
    )
    rc, out, error = _run_telemetry_cmd(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_swap])
    if rc != 0:
        return memory, None, "permission_denied" if _native_permission_denied(error) else "unavailable"
    if rc == 0:
        stripped = out.strip()
        if not stripped or stripped == "null" or stripped == "[]":
            swap = {"total_bytes": 0, "used_bytes": 0, "free_bytes": 0, "used_percent": None}
            swap_status = "not_configured"
        else:
            try:
                rows = json.loads(stripped)
                rows = rows if isinstance(rows, list) else [rows]
                values = [(_native_counter(r["t"]), _native_counter(r["u"])) for r in rows]
                if any(used > total for total, used in values):
                    raise ValueError("pagefile used exceeds capacity")
                total_mb = sum(total for total, used in values)
                used_mb = sum(used for total, used in values)
                if total_mb == 0:
                    swap = {"total_bytes": 0, "used_bytes": 0, "free_bytes": 0, "used_percent": None}
                    swap_status = "not_configured"
                elif 0 <= used_mb <= total_mb:
                    total_b = total_mb * 1024 * 1024
                    used_b = used_mb * 1024 * 1024
                    free_b = total_b - used_b
                    swap = {
                        "total_bytes": total_b,
                        "used_bytes": used_b,
                        "free_bytes": free_b,
                        "used_percent": round((used_b * 100.0) / total_b, 2),
                    }
                    swap_status = "available"
            except (ValueError, KeyError, TypeError):
                swap_status = "error"
    return memory, swap, swap_status


def _native_counter(value) -> int:
    """Validate an unsigned native integer without turning NULL/bool into 0."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValueError("missing or invalid native counter")
    if isinstance(value, str) and not re.fullmatch(r"\d{1,20}", value):
        raise ValueError("invalid native counter")
    number = int(value)
    if not 0 <= number <= 2**64 - 1:
        raise ValueError("native counter outside uint64 range")
    return number


def _native_permission_denied(error: str) -> bool:
    lowered = (error or "").lower()
    return any(value in lowered for value in ("denied", "unauthorized", "permissionerror", "-2147024891", "-2147217405"))


class CpuDeltaTracker:
    """Computes CPU utilization % from cumulative OS counters via monotonic time."""

    def __init__(self) -> None:
        self._prev: dict[str, tuple[float, CpuCounters]] = {}
        self._last_observed_mono = None

    def compute(
        self,
        counters: dict[str, CpuCounters | tuple[int, int, int]],
        now_mono: float,
    ) -> dict[str, dict[str, float]]:
        results: dict[str, dict[str, float]] = {}
        if not isinstance(now_mono, (float, int)) or not math.isfinite(now_mono):
            return results
        if self._last_observed_mono is not None and now_mono <= self._last_observed_mono:
            return results
        self._last_observed_mono = now_mono
        active_keys = set(counters)
        for stale_key in list(self._prev):
            if stale_key not in active_keys:
                self._prev.pop(stale_key, None)

        for key, raw in counters.items():
            current = raw if isinstance(raw, CpuCounters) else CpuCounters(*raw)
            curr_total, curr_idle, curr_iowait = current[:3]
            if min(current[:3]) < 0 or curr_idle + curr_iowait > curr_total:
                self._prev.pop(key, None)
                continue
            prev = self._prev.get(key)
            if prev is None:
                self._prev[key] = (now_mono, current)
                continue
            prev_mono, previous = prev
            dt = now_mono - prev_mono
            if dt <= 0:
                # An older observation must not replace the valid baseline.
                continue
            prev_total, prev_idle, prev_iowait = previous[:3]
            self._prev[key] = (now_mono, current)
            if current.components and previous.components and (
                len(current.components) != len(previous.components) or
                any(c < p for c, p in zip(current.components, previous.components))
            ):
                continue
            d_total = curr_total - prev_total
            d_idle = curr_idle - prev_idle
            d_iowait = curr_iowait - prev_iowait
            if d_total <= 0 or d_idle < 0 or d_iowait < 0 or d_idle + d_iowait > d_total:
                # Counter reset or out-of-order/wrapped counter: never fabricate 0%.
                continue
            busy = d_total - d_idle - d_iowait
            results[key] = {
                "utilization_percent": round(max(0.0, min(100.0, (busy * 100.0) / d_total)), 2),
                "idle_percent": round(max(0.0, min(100.0, (d_idle * 100.0) / d_total)), 2),
                "iowait_percent": round(max(0.0, min(100.0, (d_iowait * 100.0) / d_total)), 2),
            }
        return results


def parse_proc_mounts(mountinfo_text: str | None = None, mounts_text: str | None = None) -> list[tuple[str, str, str]]:
    """Parse /proc/self/mountinfo or /proc/mounts into [(device, mountpoint, fstype)]."""
    entries: list[tuple[str, str, str]] = []
    if mountinfo_text:
        for line in mountinfo_text.splitlines():
            if " - " not in line:
                continue
            pre, post = line.split(" - ", 1)
            pre_parts = pre.split()
            post_parts = post.split()
            if len(pre_parts) < 5 or len(post_parts) < 2:
                continue
            mountpoint = _unescape_proc_mount_field(pre_parts[4])
            fstype = post_parts[0]
            device = _unescape_proc_mount_field(post_parts[1])
            entries.append((device, mountpoint, fstype))
        return entries
    if mounts_text:
        for line in mounts_text.splitlines():
            parts = line.split()
            if len(parts) < 3:
                continue
            device = _unescape_proc_mount_field(parts[0])
            mountpoint = _unescape_proc_mount_field(parts[1])
            fstype = parts[2]
            entries.append((device, mountpoint, fstype))
    return entries


def is_excluded_filesystem(
    mountpoint: str,
    fstype: str,
    *,
    exclude_types: frozenset[str] | None = None,
    exclude_prefixes: tuple[str, ...] | None = None,
) -> bool:
    types_set = exclude_types if exclude_types is not None else DEFAULT_EXCLUDED_FS_TYPES
    prefixes = exclude_prefixes if exclude_prefixes is not None else DEFAULT_EXCLUDED_MOUNT_PREFIXES
    if fstype in types_set or fstype.startswith("fuse.gvfs") or fstype.startswith("cgroup"):
        return True
    for prefix in prefixes:
        if mountpoint == prefix.rstrip("/") or mountpoint.startswith(prefix.rstrip("/") + "/"):
            return True
    return False


def _configured_fs_exclusions() -> tuple[frozenset[str], tuple[str, ...]]:
    extra_types = {
        t.strip() for t in os.environ.get("ENDPOINT_FS_EXCLUDE_TYPES", "").split(",") if t.strip()
    }
    extra_prefixes = tuple(
        p.strip() for p in os.environ.get("ENDPOINT_FS_EXCLUDE_PREFIXES", "").split(",") if p.strip()
    )
    included_types = {t.strip() for t in os.environ.get("ENDPOINT_FS_INCLUDE_TYPES", "").split(",") if t.strip()}
    remote_excluded = REMOTE_FS_TYPES if os.environ.get("ENDPOINT_FS_INCLUDE_REMOTE", "").lower() not in ("1", "true") else frozenset()
    return (DEFAULT_EXCLUDED_FS_TYPES | remote_excluded | frozenset(extra_types)) - included_types, DEFAULT_EXCLUDED_MOUNT_PREFIXES + extra_prefixes


def collect_filesystems(*, statvfs_fn=None) -> tuple[list[dict], str, str | None]:
    """Collect capacity metrics for physical/local filesystems across Linux and Windows."""
    if IS_WINDOWS:
        return _collect_filesystems_windows(
            include_removable=os.environ.get("ENDPOINT_FS_INCLUDE_REMOVABLE", "").lower() in ("1", "true"),
            include_remote=os.environ.get("ENDPOINT_FS_INCLUDE_REMOTE", "").lower() in ("1", "true"),
        )
    stat_fn = statvfs_fn or os.statvfs
    mountinfo_text = None
    mounts_text = None
    try:
        mountinfo_text = _read_native_file("/proc/self/mountinfo")
    except (OSError, ValueError):
        try:
            mounts_text = _read_native_file("/proc/mounts")
        except (OSError, ValueError) as exc:
            return [], "unavailable", f"mount list unavailable: {exc.__class__.__name__}"

    exclude_types, exclude_prefixes = _configured_fs_exclusions()
    entries = parse_proc_mounts(mountinfo_text, mounts_text)
    seen_mounts: set[str] = set()
    filesystems: list[dict] = []
    perm_errors = 0
    for device, mountpoint, fstype in entries[:4096]:
        if not mountpoint or mountpoint in seen_mounts:
            continue
        if is_excluded_filesystem(mountpoint, fstype, exclude_types=exclude_types, exclude_prefixes=exclude_prefixes):
            continue
        seen_mounts.add(mountpoint)
        try:
            st = stat_fn(mountpoint)
        except PermissionError:
            perm_errors += 1
            continue
        except OSError:
            continue
        frsize = int(getattr(st, "f_frsize", 0) or getattr(st, "f_bsize", 0) or 0)
        blocks = int(getattr(st, "f_blocks", 0) or 0)
        bfree = int(getattr(st, "f_bfree", 0) or 0)
        bavail = int(getattr(st, "f_bavail", 0) or 0)
        if frsize <= 0 or blocks < 0 or not 0 <= bfree <= blocks or not 0 <= bavail <= bfree:
            continue
        total_bytes = blocks * frsize
        free_all_bytes = min(total_bytes, max(0, bfree * frsize))
        avail_bytes = min(total_bytes, max(0, bavail * frsize))
        used_bytes = max(0, total_bytes - free_all_bytes)
        used_percent = round((used_bytes * 100.0) / total_bytes, 2) if total_bytes else None
        normalized_mount = os.path.normpath(mountpoint)
        fs_identity = getattr(st, "f_fsid", None)
        filesystems.append({
            "mountpoint": normalized_mount[:256],
            "resource_id": _resource_id("fs", normalized_mount, device, fs_identity),
            "device": device[:128],
            "fstype": fstype[:64],
            "total_bytes": total_bytes,
            "used_bytes": used_bytes,
            "available_bytes": avail_bytes,
            "used_percent": used_percent,
            "read_only": bool(getattr(st, "f_flag", 0) & getattr(os, "ST_RDONLY", 1)),
        })
        if len(filesystems) >= 64:
            break
    if not filesystems and perm_errors:
        return [], "permission_denied", "permission denied reading mounted filesystems"
    return filesystems, ("available" if filesystems else "unavailable"), None


def _collect_filesystems_windows(
    *,
    include_removable: bool = False,
    include_remote: bool = False,
) -> tuple[list[dict], str, str | None]:
    if not IS_WINDOWS:
        return [], "unsupported", None
    try:
        buf = ctypes.create_unicode_buffer(512)
        drive_strings = _windows_function("kernel32", "GetLogicalDriveStringsW",
                                          [ctypes.c_uint32, ctypes.c_wchar_p], ctypes.c_uint32)
        drive_type = _windows_function("kernel32", "GetDriveTypeW", [ctypes.c_wchar_p], ctypes.c_uint32)
        disk_free = _windows_function("kernel32", "GetDiskFreeSpaceExW",
                                     [ctypes.c_wchar_p] + [ctypes.POINTER(ctypes.c_uint64)] * 3, ctypes.c_int32)
        length = drive_strings(len(buf), buf)
        if not 0 < length < len(buf):
            return [], "unavailable", "GetLogicalDriveStringsW returned 0"
        raw = buf[:length]
        drives = [d for d in raw.split("\x00") if d]
        allowed_types = {3}  # DRIVE_FIXED
        if include_removable:
            allowed_types.add(2)
        if include_remote:
            allowed_types.add(4)
        filesystems: list[dict] = []
        for root in drives:
            dtype = drive_type(root)
            if dtype not in allowed_types:
                continue
            avail = ctypes.c_uint64(0)
            total = ctypes.c_uint64(0)
            total_free = ctypes.c_uint64(0)
            ok = disk_free(
                ctypes.c_wchar_p(root),
                ctypes.byref(avail),
                ctypes.byref(total),
                ctypes.byref(total_free),
            )
            if not ok or not 0 <= avail.value <= total_free.value <= total.value:
                continue
            total_b = int(total.value)
            avail_b = min(total_b, int(avail.value))
            free_all_b = min(total_b, int(total_free.value))
            used_b = max(0, total_b - free_all_b)
            name = root.rstrip("\\/").upper()
            volume_identity = name
            try:
                volume_buffer = ctypes.create_unicode_buffer(128)
                volume_name = _windows_function("kernel32", "GetVolumeNameForVolumeMountPointW",
                                               [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32], ctypes.c_int32)
                if volume_name(root, volume_buffer, len(volume_buffer)):
                    volume_identity = volume_buffer.value.lower()
            except (AttributeError, OSError):
                pass
            filesystems.append({
                "mountpoint": name,
                "resource_id": _resource_id("fs", volume_identity),
                "device": name,
                "fstype": "fixed" if dtype == 3 else ("removable" if dtype == 2 else "remote"),
                "total_bytes": total_b,
                "used_bytes": used_b,
                "available_bytes": avail_b,
                "used_percent": round((used_b * 100.0) / total_b, 2) if total_b else None,
            })
            if len(filesystems) >= 64:
                break
        return filesystems, ("available" if filesystems else "unavailable"), None
    except (AttributeError, OSError, ValueError) as exc:
        return [], "error", f"Windows volume collection failed: {exc.__class__.__name__}"


def is_whole_disk_name(name: str, sys_block_root: Path | None = Path("/sys/block")) -> bool:
    """Return True only for whole block devices, excluding partitions/virtual loop/dm/md."""
    if not name or name.startswith(_EXCLUDED_DISK_PREFIXES):
        return False
    if sys_block_root is not None:
        try:
            if sys_block_root.is_dir():
                dev_dir = sys_block_root / name
                if not dev_dir.exists():
                    return False
                # Skip device-mapper / virtual devices even if present under /sys/block
                if (dev_dir / "dm").exists() or (dev_dir / "md").exists():
                    return False
                return True
        except OSError:
            pass
    return bool(_WHOLE_DISK_NAME_RE.fullmatch(name))


def parse_proc_diskstats(text: str, *, sys_block_root: Path | None = Path("/sys/block")) -> list[dict]:
    """Parse Linux /proc/diskstats for whole physical/virtual disks (no partition double-count)."""
    disks: list[dict] = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 14:
            continue
        name = parts[2]
        if not is_whole_disk_name(name, sys_block_root=sys_block_root):
            continue
        try:
            major, minor = _native_counter(parts[0]), _native_counter(parts[1])
            reads_completed = int(parts[3])
            sectors_read = int(parts[5])
            ms_reading = int(parts[6])
            writes_completed = int(parts[7])
            sectors_written = int(parts[9])
            ms_writing = int(parts[10])
            ms_doing_io = int(parts[12])
        except ValueError:
            continue
        if min(reads_completed, sectors_read, ms_reading, writes_completed, sectors_written, ms_writing, ms_doing_io) < 0:
            continue
        # Linux kernel /proc/diskstats sectors are always 512-byte sectors.
        disks.append({
            "disk": name[:64],
            "resource_id": _resource_id("disk", name, major, minor),
            "device_number": f"{major}:{minor}",
            "read_bytes": sectors_read * 512,
            "write_bytes": sectors_written * 512,
            "read_ops_total": reads_completed,
            "write_ops_total": writes_completed,
            "read_time_ms_total": ms_reading,
            "write_time_ms_total": ms_writing,
            "busy_time_ms_total": ms_doing_io,
        })
        if len(disks) >= 64:
            break
    return disks


def collect_disk_io() -> tuple[list[dict], str, str | None]:
    if not IS_WINDOWS:
        try:
            text = _read_native_file("/proc/diskstats")
        except PermissionError:
            return [], "permission_denied", "permission denied reading /proc/diskstats"
        except (OSError, ValueError) as exc:
            return [], "unavailable", f"/proc/diskstats: {exc.__class__.__name__}"
        disks = parse_proc_diskstats(text)
        try:
            boot_id = _read_native_file("/proc/sys/kernel/random/boot_id", 128).strip()
        except (OSError, ValueError):
            boot_id = None
        for disk in disks:
            try:
                sequence = _native_counter(_read_native_file(Path("/sys/block") / disk["disk"] / "diskseq", 64).strip())
                if boot_id:
                    disk["generation"] = hashlib.sha256(f"{boot_id}:{sequence}".encode()).hexdigest()[:16]
            except (OSError, ValueError):
                pass
        return disks, ("available" if disks else "unavailable"), None

    ps = (
        "$ErrorActionPreference='Stop'; @(Get-CimInstance Win32_PerfRawData_PerfDisk_PhysicalDisk -ErrorAction Stop | "
        "Where-Object { $_.Name -ne '_Total' } | Select-Object -First 64 "
        "Name,@{n='rb';e={$_.DiskReadBytesPersec}},"
        "@{n='wb';e={$_.DiskWriteBytesPersec}},"
        "@{n='ro';e={$_.DiskReadsPersec}},"
        "@{n='wo';e={$_.DiskWritesPersec}}) | ConvertTo-Json -Compress"
    )
    rc, out, err = _run_telemetry_cmd(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps])
    if rc != 0:
        low = (err or "").lower()
        if _native_permission_denied(low):
            return [], "permission_denied", "Windows disk performance access denied"
        return [], "unavailable", err or "Win32_PerfRawData_PerfDisk_PhysicalDisk unavailable"
    stripped = out.strip()
    if not stripped or stripped in ("null", "[]"):
        return [], "unavailable", "no physical disks reported"
    try:
        rows = json.loads(stripped)
        rows = rows if isinstance(rows, list) else [rows]
        disks: list[dict] = []
        for row in rows[:64]:
            name = str(row.get("Name") or "").strip()
            if not name or name == "_Total":
                continue
            match = re.match(r"^(\d+)(?:\s|$)", name)
            if not match:
                continue
            disk = {
                "disk": name[:64],
                "resource_id": "disk:windows:" + match[1],
            }
            for field, alias in (("read_bytes", "rb"), ("write_bytes", "wb"),
                                 ("read_ops_total", "ro"), ("write_ops_total", "wo")):
                if row.get(alias) is not None:
                    disk[field] = _native_counter(row[alias])
            if len(disk) > 2:
                disks.append(disk)
        return disks, ("available" if disks else "unavailable"), None
    except (ValueError, KeyError, TypeError) as exc:
        return [], "error", f"disk io parse error: {exc}"


def parse_proc_net_dev(text: str) -> list[dict]:
    interfaces: list[dict] = []
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        iface, rest = line.rsplit(":", 1)
        name = iface.strip()
        if not name or len(name) > 128 or "/" in name or any(ord(c) < 32 for c in name):
            continue
        fields = rest.split()
        if len(fields) < 9:
            continue
        entry = {"interface": name}
        for key, index in (("rx_bytes", 0), ("rx_packets", 1), ("rx_errors", 2), ("rx_dropped", 3),
                           ("tx_bytes", 8), ("tx_packets", 9), ("tx_errors", 10), ("tx_dropped", 11)):
            if index < len(fields):
                try:
                    entry[key] = _native_counter(fields[index])
                except ValueError:
                    pass
        _interface_totals(entry)
        if len(entry) > 1:
            interfaces.append(entry)
        if len(interfaces) >= 64:
            break
    return interfaces


def _interface_totals(entry: dict) -> None:
    for key, rx, tx in (("errors", "rx_errors", "tx_errors"), ("drops", "rx_dropped", "tx_dropped")):
        if rx in entry and tx in entry:
            entry[key] = entry[rx] + entry[tx]


def _interface_resource_id(entry: dict) -> str:
    guid = entry.get("interface_guid")
    if guid:
        try:
            return "if:" + str(uuid.UUID(str(guid).strip("{}")))
        except ValueError:
            pass
    index = entry.get("ifindex")
    if entry.get("permanent_mac") and entry.get("device_identity"):
        return _resource_id("if", entry["permanent_mac"], entry["device_identity"])
    if index is not None:
        permanent = entry.get("permanent_mac")
        return _resource_id("if", index, permanent or "")
    return _resource_id("if", entry["interface"])


def _read_linux_sysfs_net(iface_name: str, sys_net_root: Path = Path("/sys/class/net"),
                          missing_statistics: set[str] | None = None) -> dict:
    if not iface_name or "/" in iface_name or iface_name in (".", ".."):
        return {}
    base = sys_net_root / iface_name
    info: dict = {}
    try:
        if not base.is_dir():
            return info
    except OSError:
        return info
    info["link_speed_reliable"] = (base / "device").exists()
    if info["link_speed_reliable"]:
        info["device_identity"] = hashlib.sha256(str((base / "device").resolve()).encode()).hexdigest()[:24]
    try:
        info["ifindex"] = int((base / "ifindex").read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        pass
    try:
        oper = (base / "operstate").read_text(encoding="utf-8").strip().lower()
        if oper:
            info["oper_state"] = oper if oper in {"up", "down", "unknown", "dormant", "notpresent", "lowerlayerdown", "testing"} else "unknown"
    except OSError:
        pass
    try:
        flags_raw = (base / "flags").read_text(encoding="utf-8").strip()
        flags = int(flags_raw, 16)
        info["admin_state"] = "up" if (flags & 0x1) else "down"
    except (OSError, ValueError):
        pass
    try:
        speed_mbps = int((base / "speed").read_text(encoding="utf-8").strip())
        if 0 < speed_mbps <= 1_000_000_000:
            info["link_speed_mbps"] = speed_mbps
            info["link_speed_bps"] = speed_mbps * 1_000_000
    except (OSError, ValueError):
        pass
    try:
        mac = (base / "address").read_text(encoding="utf-8").strip().lower()
        if mac and mac != "00:00:00:00:00:00":
            info["mac"] = mac
            assign_type = _read_native_file(base / "addr_assign_type", 64).strip()
            if assign_type == "0" and re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac):
                info["permanent_mac"] = mac
    except (OSError, ValueError):
        pass
    statistics = {"rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped"}
    for key in sorted(statistics if missing_statistics is None else statistics & missing_statistics):
        try:
            info[key] = _native_counter(_read_native_file(base / "statistics" / key, 64).strip())
        except (OSError, ValueError):
            pass
    return info


class InterfaceRateTracker:
    """Computes interface RX/TX bitrates & utilization from valid monotonic counter deltas."""

    def __init__(self) -> None:
        self._prev: dict[str, tuple[float, int, int, int | None]] = {}

    def compute(
        self,
        iface_name: str,
        rx_bytes: int | None,
        tx_bytes: int | None,
        *,
        ifindex: int | None = None,
        identity_token: str | None = None,
        link_speed_bps: int | None = None,
        now_mono: float,
    ) -> dict[str, float]:
        identity = identity_token or (f"ifindex:{ifindex}" if ifindex is not None else iface_name)
        if rx_bytes is None or tx_bytes is None or rx_bytes < 0 or tx_bytes < 0:
            self._prev.pop(identity, None)
            return {}
        if not math.isfinite(now_mono):
            return {}
        prev = self._prev.get(identity)
        if prev is not None and now_mono <= prev[0]:
            return {}
        self._prev[identity] = (now_mono, rx_bytes, tx_bytes, ifindex)
        if prev is None:
            return {}
        prev_mono, prev_rx, prev_tx, prev_ifindex = prev
        if ifindex is not None and prev_ifindex is not None and ifindex != prev_ifindex:
            # Interface index changed (recreated/replaced): reset baseline.
            return {}
        dt = now_mono - prev_mono
        if dt <= 0:
            return {}
        d_rx = rx_bytes - prev_rx
        d_tx = tx_bytes - prev_tx
        if d_rx < 0 or d_tx < 0:
            # Counter reset or rollover: never produce negative traffic rates.
            return {}
        rx_bps = round((d_rx * 8.0) / dt, 2)
        tx_bps = round((d_tx * 8.0) / dt, 2)
        out: dict[str, float] = {
            "rx_rate_bps": rx_bps,
            "tx_rate_bps": tx_bps,
        }
        if link_speed_bps is not None and link_speed_bps > 0:
            peak_bps = max(rx_bps, tx_bps)
            utilization = (peak_bps * 100.0) / link_speed_bps
            if utilization <= 100:
                out["bandwidth_utilization_percent"] = round(utilization, 2)
        return out


def _collect_network_interfaces_snapshot(
    *,
    sys_net_root: Path = Path("/sys/class/net"),
) -> tuple[list[dict], list[str]]:
    errors: list[str] = []
    if IS_WINDOWS:
        ps = (
            "$ErrorActionPreference='Stop'; function PacketSum($x,$y,$z) { if($null -eq $x -or $null -eq $y -or $null -eq $z){$null}else{$x+$y+$z} }; "
            "$adapters=@{}; Get-NetAdapter -IncludeHidden -ErrorAction Stop | Select-Object -First 64 | ForEach-Object { $adapters[$_.Name]=$_ }; "
            "@(Get-NetAdapterStatistics | Select-Object -First 64 | ForEach-Object { "
            "$a=$adapters[$_.Name]; "
            "[pscustomobject]@{i=$_.Name; idx=$(if($a){[uint32]$a.ifIndex}else{$null}); "
            "guid=$(if($a){[string]$a.InterfaceGuid}else{$null}); reliable=$(if($a){[bool]$a.HardwareInterface}else{$false}); "
            "r=$_.ReceivedBytes; t=$_.SentBytes; "
            "rp=(PacketSum $_.ReceivedUnicastPackets $_.ReceivedMulticastPackets $_.ReceivedBroadcastPackets); "
            "tp=(PacketSum $_.SentUnicastPackets $_.SentMulticastPackets $_.SentBroadcastPackets); "
            "re=$_.ReceivedPacketErrors; te=$_.OutboundPacketErrors; "
            "rd=$_.ReceivedDiscardedPackets; td=$_.OutboundDiscardedPackets; "
            "spd=$(if($a -and $a.ReceiveLinkSpeed -gt 0 -and $a.ReceiveLinkSpeed -eq $a.TransmitLinkSpeed){$a.ReceiveLinkSpeed}else{$null}); "
            "st=$(if($a){[string]$a.InterfaceOperationalStatus}else{'Unknown'}); "
            "adm=$(if($a){[string]$a.InterfaceAdminStatus}else{'Unknown'})} }) | ConvertTo-Json -Compress"
        )
        rc, out, err = _run_telemetry_cmd(
            ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps],
            timeout=8,
        )
        if rc != 0 or not out.strip():
            return [], [err or "Get-NetAdapterStatistics unavailable"]
        try:
            data = json.loads(out)
            data = data if isinstance(data, list) else [data]
            interfaces: list[dict] = []
            for d in data[:64]:
                name = str(d.get("i") or "").strip()
                if not name or len(name) > 128:
                    continue
                raw_state = str(d.get("st") or "unknown").strip().lower()
                oper_state = {"1": "up", "2": "down", "3": "testing", "4": "unknown", "5": "dormant", "6": "notpresent", "7": "lowerlayerdown"}.get(raw_state,
                             "up" if raw_state == "up" else ("down" if raw_state in ("disconnected", "disabled", "down") else "unknown"))
                raw_adm = str(d.get("adm") or "unknown").strip().lower()
                admin_state = "up" if raw_adm in ("up", "1") else ("down" if raw_adm in ("down", "disabled", "2") else "unknown")
                item: dict = {
                    "interface": name,
                    "ifindex": int(d["idx"]) if d.get("idx") is not None else None,
                    "interface_guid": d.get("guid"),
                    "link_speed_reliable": d.get("reliable") is True,
                    "oper_state": oper_state,
                    "admin_state": admin_state,
                }
                for field, alias in (("rx_bytes", "r"), ("tx_bytes", "t"), ("rx_packets", "rp"), ("tx_packets", "tp"),
                                     ("rx_errors", "re"), ("tx_errors", "te"), ("rx_dropped", "rd"), ("tx_dropped", "td")):
                    if d.get(alias) is not None:
                        try:
                            item[field] = _native_counter(d[alias])
                        except ValueError:
                            errors.append(f"{name}: invalid {field}")
                _interface_totals(item)
                spd = d.get("spd")
                if spd is not None and 0 < _native_counter(spd) < 2**64-1:
                    item["link_speed_bps"] = int(spd)
                    item["link_speed_mbps"] = round(int(spd) / 1_000_000, 2)
                item["resource_id"] = _interface_resource_id(item)
                interfaces.append(item)
            return interfaces, errors
        except (ValueError, KeyError, TypeError) as exc:
            return [], [f"adapter statistics parse: {exc}"]

    try:
        text = _read_native_file("/proc/net/dev")
    except (OSError, ValueError) as exc:
        errors.append(f"/proc/net/dev: {exc.__class__.__name__}")
        text = ""
    interfaces = parse_proc_net_dev(text)
    if not interfaces:
        try:
            interfaces = [{"interface": path.name} for path in sorted(sys_net_root.iterdir())[:64] if path.is_dir()]
        except OSError:
            return [], errors
    for item in interfaces:
        fields = {"rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped"}
        item.update(_read_linux_sysfs_net(item["interface"], sys_net_root=sys_net_root,
                                          missing_statistics=fields - item.keys()))
        _interface_totals(item)
        item["resource_id"] = _interface_resource_id(item)
    return interfaces, errors


def parse_systemctl_show(output: str, requested_services: list[str]) -> list[dict]:
    """Parse `systemctl show` stanzas into normalized service state records."""
    stanzas: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for line in (output or "").splitlines():
        if not line.strip():
            if current:
                stanzas.append(current)
                current = {}
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            current[k.strip()] = v.strip()
    if current:
        stanzas.append(current)

    by_name = {}
    for properties in stanzas:
        for name in [properties.get("Id", ""), *properties.get("Names", "").split()]:
            if name:
                by_name[name] = properties

    results: list[dict] = []
    for req_name in requested_services:
        props = by_name.get(req_name) or by_name.get(req_name + ".service") or {}
        load_state = props.get("LoadState", "").lower()
        active_state = props.get("ActiveState", "").lower()
        unit_file = props.get("UnitFileState", "").lower()
        if not props or load_state == "not-found":
            state = "UNAVAILABLE"
            state_num = None
        elif active_state == "active":
            state = "RUNNING"
            state_num = 1.0
        elif active_state == "activating":
            state = "START_PENDING"
            state_num = 0.0
        elif active_state == "deactivating":
            state = "STOP_PENDING"
            state_num = 0.0
        elif active_state in ("inactive", "failed"):
            state = "STOPPED"
            state_num = 0.0
        else:
            state = "UNKNOWN"
            state_num = None

        enabled = unit_file if unit_file in ("enabled", "enabled-runtime", "disabled", "static", "masked", "indirect") else (
            "unavailable" if state == "UNAVAILABLE" else "unknown"
        )
        enabled_num = 1.0 if enabled in ("enabled", "enabled-runtime") else (0.0 if enabled in ("disabled", "masked") else None)
        results.append({
            "service": req_name,
            "state": state,
            "state_numeric": state_num,
            "enabled": enabled,
            "enabled_numeric": enabled_num,
            "collection_status": "available" if props and load_state != "not-found" else "unavailable",
            "detail": props.get("SubState") or None,
        })
    return results


def parse_windows_sc_query(output: str) -> tuple[str, float | None]:
    m = re.search(r"STATE\s*:\s*(\d+)\s+([A-Z_]+)", output or "")
    if not m:
        return "UNKNOWN", None
    code = m.group(1)
    if code == "4":
        return "RUNNING", 1.0
    if code == "1":
        return "STOPPED", 0.0
    if code == "2":
        return "START_PENDING", 0.0
    if code == "3":
        return "STOP_PENDING", 0.0
    return "UNKNOWN", None


def parse_windows_sc_qc(output: str) -> tuple[str, float | None]:
    m = re.search(r"START_TYPE\s*:\s*(\d+)\s+([A-Z_]+)", output or "")
    if not m:
        return "unknown", None
    code = m.group(1)
    if code == "2":
        return "enabled", 1.0
    if code == "3":
        return "manual", 0.0
    if code == "4":
        return "disabled", 0.0
    return "unknown", None


def _collect_windows_services(allowlist: list[str]) -> tuple[list[dict], str, str | None]:
    """SCM query rights only. No process enumeration or service control rights."""
    class ServiceStatus(ctypes.Structure):
        _fields_ = [(name, ctypes.c_uint32) for name in
                    ("type", "state", "controls", "exit_code", "specific_exit", "checkpoint",
                     "wait_hint", "process_id", "flags")]

    manager = None
    try:
        open_manager = _windows_function("advapi32", "OpenSCManagerW",
                                        [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32], ctypes.c_void_p)
        open_service = _windows_function("advapi32", "OpenServiceW",
                                        [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32], ctypes.c_void_p)
        query_status = _windows_function("advapi32", "QueryServiceStatusEx",
                                         [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
                                          ctypes.POINTER(ctypes.c_uint32)], ctypes.c_int32)
        query_config = _windows_function("advapi32", "QueryServiceConfigW",
                                         [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32,
                                          ctypes.POINTER(ctypes.c_uint32)], ctypes.c_int32)
        close = _windows_function("advapi32", "CloseServiceHandle", [ctypes.c_void_p], ctypes.c_int32)
        last_error = _windows_function("kernel32", "GetLastError", [], ctypes.c_uint32)
        manager = open_manager(None, None, 1)  # SC_MANAGER_CONNECT
        if not manager:
            return [], "permission_denied" if last_error() == 5 else "unavailable", "SCM connection failed"
        results = []
        for name in allowlist:
            service = open_service(manager, name, 5)  # QUERY_CONFIG | QUERY_STATUS
            if not service and last_error() == 5:
                service = open_service(manager, name, 4)
            row = {"service": name, "state": "UNKNOWN", "state_numeric": None,
                   "enabled": "unknown", "enabled_numeric": None, "collection_status": "error"}
            if not service:
                error = last_error()
                row["collection_status"] = "permission_denied" if error == 5 else ("unavailable" if error == 1060 else "error")
                if error == 1060:
                    row["state"], row["enabled"] = "UNAVAILABLE", "unavailable"
                results.append(row)
                continue
            try:
                status = ServiceStatus()
                needed = ctypes.c_uint32()
                if query_status(service, 0, ctypes.byref(status), ctypes.sizeof(status), ctypes.byref(needed)):
                    row["state"] = {1: "STOPPED", 2: "START_PENDING", 3: "STOP_PENDING", 4: "RUNNING"}.get(status.state, "UNKNOWN")
                    row["state_numeric"] = 1.0 if status.state == 4 else (0.0 if status.state in (1, 2, 3) else None)
                    row["collection_status"] = "available"
                else:
                    row["collection_status"] = "permission_denied" if last_error() == 5 else "error"
                config = ctypes.create_string_buffer(8192)
                if query_config(service, ctypes.byref(config), len(config), ctypes.byref(needed)):
                    start_type = (ctypes.c_uint32 * 3).from_buffer(config)[1]
                    row["enabled"] = {2: "enabled", 3: "manual", 4: "disabled"}.get(start_type, "unknown")
                    row["enabled_numeric"] = 1.0 if start_type == 2 else (0.0 if start_type in (3, 4) else None)
            finally:
                close(service)
            results.append(row)
        states = {row["collection_status"] for row in results}
        status = "available" if "available" in states else ("permission_denied" if states == {"permission_denied"} else "unavailable")
        return results, status, None
    except (AttributeError, OSError, ValueError) as exc:
        return [], "unavailable", f"SCM query: {type(exc).__name__}"
    finally:
        if manager:
            close(manager)


def collect_monitored_services(services: list[str]) -> tuple[list[dict], str, str | None]:
    """Read-only status check for an explicit allowlist of OS services."""
    allowlist = parse_service_allowlist(services)
    if not allowlist:
        return [], "not_configured", None
    if IS_WINDOWS:
        return _collect_windows_services(allowlist)

    if not shutil.which("systemctl"):
        return [], "unsupported", "systemctl not installed"
    if not Path("/run/systemd/system").exists():
        return [], "unsupported", "systemd is not active on this host"
    argv = [
        "systemctl", "show",
        "--property=Id,Names,LoadState,ActiveState,SubState,UnitFileState",
        "--no-pager", "--", *allowlist,
    ]
    rc, out, err = _run_telemetry_cmd(argv, timeout=8)
    low = (err or "").lower()
    if rc != 0 and not out.strip():
        if "permission" in low or "access denied" in low:
            return [], "permission_denied", err[:200]
        if "not been booted with systemd" in low or "system has not been booted" in low:
            return [], "unsupported", "systemd is not booted"
        return [], "error", err[:200] or "systemctl show failed"
    return parse_systemctl_show(out, allowlist), "available", None


def read_linux_thermal_sensors(
    *,
    thermal_root: Path = Path("/sys/class/thermal"),
    hwmon_root: Path = Path("/sys/class/hwmon"),
) -> tuple[list[dict], str, str | None]:
    """Safely read unprivileged thermal sensors on Linux without fabricating 0."""
    if IS_WINDOWS:
        return [], "unsupported", "unprivileged thermal sensors unsupported on Windows"
    sensors: list[dict] = []
    seen: set[str] = set()
    permission_errors = 0
    if thermal_root.is_dir():
        try:
            zones = sorted(thermal_root.glob("thermal_zone*"))[:16]
        except OSError:
            zones = []
        for zone in zones:
            try:
                raw_temp = (zone / "temp").read_text(encoding="utf-8").strip()
                temp_c = int(raw_temp) / 1000.0
            except PermissionError:
                permission_errors += 1
                continue
            except (OSError, ValueError):
                continue
            if not (-50.0 <= temp_c <= 150.0):
                continue
            try:
                ztype = (zone / "type").read_text(encoding="utf-8").strip()
            except OSError:
                ztype = zone.name
            name = f"thermal:{ztype or zone.name}:{zone.name}"[:128]
            identity = _resource_id("sensor", str(zone.resolve()), ztype)
            if identity not in seen:
                seen.add(identity)
                sensors.append({"sensor": name, "resource_id": identity, "temperature_celsius": round(temp_c, 2)})
    if hwmon_root.is_dir():
        try:
            hwmons = sorted(hwmon_root.glob("hwmon*"))[:16]
        except OSError:
            hwmons = []
        for hw in hwmons:
            try:
                chip = (hw / "name").read_text(encoding="utf-8").strip()
            except OSError:
                chip = hw.name
            try:
                inputs = sorted(hw.glob("temp*_input"))[:16]
            except OSError:
                inputs = []
            for inp in inputs:
                try:
                    temp_c = int(inp.read_text(encoding="utf-8").strip()) / 1000.0
                except PermissionError:
                    permission_errors += 1
                    continue
                except (OSError, ValueError):
                    continue
                if not (-50.0 <= temp_c <= 150.0):
                    continue
                prefix = inp.name[:-len("_input")]
                try:
                    label = (hw / f"{prefix}_label").read_text(encoding="utf-8").strip()
                except OSError:
                    label = prefix
                name = f"{chip}:{label}"[:128]
                resolved_path = hw.resolve()
                physical_path = str(resolved_path.parent.parent) if hw.is_symlink() and resolved_path.parent.name == "hwmon" else str(resolved_path)
                identity = _resource_id("sensor", physical_path, chip, prefix)
                if identity not in seen:
                    seen.add(identity)
                    sensors.append({"sensor": name, "resource_id": identity, "temperature_celsius": round(temp_c, 2)})
                if len(sensors) >= 32:
                    break
    if not sensors:
        return [], "permission_denied" if permission_errors else "unavailable", "no readable thermal sensors exposed"
    return sensors[:32], "available", None


def _read_windows_per_core_counters() -> dict[str, CpuCounters]:
    """Native processor times; refuse an incomplete or ambiguous processor group.

    SystemProcessorPerformanceInformation exposes idle, kernel (including
    idle) and user time in 100 ns units. On hosts with >64 processors we do
    not assign uncertain group-local indices to individual core resources.
    """
    class ProcessorTimes(ctypes.Structure):
        _fields_ = [("idle", ctypes.c_int64), ("kernel", ctypes.c_int64),
                    ("user", ctypes.c_int64), ("dpc", ctypes.c_int64),
                    ("interrupt", ctypes.c_int64), ("interrupt_count", ctypes.c_uint32)]

    try:
        count = _windows_active_processor_count()
        if not 1 <= count <= 64:
            return {}
        buffer = (ProcessorTimes * count)()
        size = ctypes.c_uint32()
        query = _windows_function("ntdll", "NtQuerySystemInformation",
                                 [ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
                                  ctypes.POINTER(ctypes.c_uint32)], ctypes.c_int32)
        status = query(8, ctypes.byref(buffer), ctypes.sizeof(buffer), ctypes.byref(size))
        if status != 0 or size.value != ctypes.sizeof(buffer):
            return {}
        result = {}
        for index, entry in enumerate(buffer):
            idle, kernel, user = int(entry.idle), int(entry.kernel), int(entry.user)
            if min(idle, kernel, user) < 0 or idle > kernel:
                return {}
            result[f"cpu{index}"] = CpuCounters(kernel + user, idle, 0, (kernel, user, idle))
        return result
    except (AttributeError, OSError, ValueError):
        return {}


def _windows_active_processor_count():
    try:
        function = _windows_function("kernel32", "GetActiveProcessorCount", [ctypes.c_uint16], ctypes.c_uint32)
        count = int(function(0xFFFF))
        if 1 <= count <= 4096:
            return count
    except (AttributeError, OSError, TypeError, ValueError):
        pass
    return os.cpu_count()


def _read_windows_cpu_counters() -> tuple[dict[str, CpuCounters], int | None, int | None, str]:
    """Native CPU counters; optional queue length has its own Windows semantics."""
    if not IS_WINDOWS:
        return {}, None, None, "unsupported"
    counters: dict[str, CpuCounters] = _read_windows_per_core_counters()
    if counters:
        counters["total"] = CpuCounters(sum(c.total for c in counters.values()),
                                         sum(c.idle for c in counters.values()), 0)
    try:
        class _FILETIME(ctypes.Structure):
            _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]

        def _ft_int(ft: _FILETIME) -> int:
            return (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)

        idle_ft, kernel_ft, user_ft = _FILETIME(), _FILETIME(), _FILETIME()
        function = _windows_function("kernel32", "GetSystemTimes",
                                     [ctypes.POINTER(_FILETIME)] * 3, ctypes.c_int32)
        if "total" not in counters and function(ctypes.byref(idle_ft), ctypes.byref(kernel_ft), ctypes.byref(user_ft)):
            idle_v = _ft_int(idle_ft)
            kernel_v = _ft_int(kernel_ft)
            user_v = _ft_int(user_ft)
            # Win32 kernel_v includes idle_v.
            total_v = kernel_v + user_v
            if total_v > 0 and 0 <= idle_v <= total_v:
                counters["total"] = CpuCounters(total_v, idle_v, 0, (kernel_v, user_v, idle_v))
    except (AttributeError, OSError, ValueError):
        pass

    queue_len = None
    ps = "$ErrorActionPreference='Stop'; (Get-CimInstance Win32_PerfRawData_PerfOS_System -ErrorAction Stop).ProcessorQueueLength"
    rc, out, _ = _run_telemetry_cmd(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], timeout=5)
    if rc == 0 and out.strip():
        try:
            q = int(out.strip())
            if q >= 0:
                queue_len = q
        except ValueError:
            pass
    status = "available" if counters else "unavailable"
    return counters, _windows_active_processor_count(), queue_len, status


_MEMORY_FIELDS = (("total_bytes", "system.memory.total"), ("available_bytes", "system.memory.available"),
                  ("used_bytes", "system.memory.used_bytes"), ("used_percent", "system.memory.used_percent"))
_SWAP_FIELDS = tuple((field, "system.swap." + field) for field in ("total_bytes", "used_bytes", "free_bytes", "used_percent"))
_FS_FIELDS = tuple((field, "system.disk.filesystem." + field) for field in ("total_bytes", "used_bytes", "available_bytes", "used_percent"))
_IO_FIELDS = (("read_bytes", "system.disk.io.read_bytes"), ("write_bytes", "system.disk.io.write_bytes"),
              *((field, "system.disk.io." + field) for field in
                ("read_ops_total", "write_ops_total", "read_time_ms_total", "write_time_ms_total", "busy_time_ms_total")))
_NET_FIELDS = tuple((field, "network.interface." + key) for field, key in
                    (("rx_bytes", "rx_bytes"), ("tx_bytes", "tx_bytes"), ("rx_packets", "rx_packets"), ("tx_packets", "tx_packets"),
                     ("rx_errors", "rx_errors_total"), ("tx_errors", "tx_errors_total"),
                     ("rx_dropped", "rx_dropped_total"), ("tx_dropped", "tx_dropped_total"), ("errors", "errors"), ("drops", "drops"),
                     ("link_speed_mbps", "link_speed"), ("link_speed_bps", "link_speed_bps"), ("oper_state", "oper_state"), ("admin_state", "admin_state")))
_CATEGORY_KEYS = {
    "cpu": {"system.cpu.utilization", "system.cpu.core.utilization_percent", "system.cpu.idle_percent", "system.cpu.iowait_percent",
            "system.cpu.logical_cores", "system.cpu.load", "system.cpu.load5", "system.cpu.load15",
            "system.cpu.processor_queue_length", "system.uptime_seconds"},
    **{category: {key for _, key in fields} for category, fields in
       (("memory", _MEMORY_FIELDS), ("swap", _SWAP_FIELDS), ("filesystem", _FS_FIELDS), ("disk_io", _IO_FIELDS), ("network", _NET_FIELDS))},
    "service": {"system.service.status", "system.service.enabled"}, "sensor": {"system.sensor.temperature_celsius"},
}
_COUNTER_KEYS = {key for _, key in _IO_FIELDS} | {key for field, key in _NET_FIELDS if field not in
                 {"link_speed_mbps", "link_speed_bps", "oper_state", "admin_state"}}


class LinuxPlatformCollector:
    """Native reads only; no storage, delivery, scheduling or database knowledge."""
    os_name = "linux"
    unsupported_keys = {"system.cpu.processor_queue_length"}

    def cpu(self):
        data = {"counters": {}, "cores": None, "loads": None, "queue": None, "uptime": None}
        try:
            data["counters"] = parse_proc_stat(_read_native_file("/proc/stat", 2*1024*1024))
            data["cores"] = sum(k != "total" for k in data["counters"]) or os.cpu_count()
            data["status"] = "available" if data["counters"] else "unavailable"
        except PermissionError:
            data["status"] = "permission_denied"
        except (OSError, ValueError):
            data["status"] = "unavailable"
        try:
            data["loads"] = parse_proc_loadavg(_read_native_file("/proc/loadavg", 4096))
        except (OSError, ValueError):
            pass
        try:
            uptime = float(_read_native_file("/proc/uptime", 4096).split()[0])
            if math.isfinite(uptime) and uptime >= 0:
                data["uptime"] = uptime
        except (OSError, ValueError, IndexError):
            pass
        return data

    def memory(self, include_swap):
        return _read_memory_and_swap_snapshot(include_swap=include_swap)

    def resources(self, category, services):
        if category == "filesystem":
            return collect_filesystems()
        if category == "disk_io":
            return collect_disk_io()
        if category == "network":
            rows, errors = _collect_network_interfaces_snapshot()
            known = any(any(key in row for key in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "oper_state", "admin_state")) for row in rows)
            status = "available" if known else ("permission_denied" if any(_native_permission_denied(e) for e in errors) else "unavailable")
            return rows, status, "; ".join(errors)[:200] or None
        if category == "service":
            return collect_monitored_services(services)
        if category == "sensor":
            return read_linux_thermal_sensors()
        return [], "unsupported", None


class WindowsPlatformCollector(LinuxPlatformCollector):
    os_name = "windows"
    unsupported_keys = {"system.cpu.load", "system.cpu.load5", "system.cpu.load15", "system.cpu.iowait_percent",
                        "system.disk.io.read_time_ms_total", "system.disk.io.write_time_ms_total", "system.disk.io.busy_time_ms_total",
                        "system.sensor.temperature_celsius"}

    def cpu(self):
        counters, cores, queue, status = _read_windows_cpu_counters()
        uptime = None
        try:
            function = _windows_function("kernel32", "GetTickCount64", [], ctypes.c_uint64)
            uptime = int(function()) / 1000.0
        except (AttributeError, OSError, ValueError):
            pass
        if cores and cores > 64 and not any(k != "total" for k in counters):
            # GetSystemTimes may be group-local on these hosts.
            counters, status = {}, "unsupported"
        return {"counters": counters, "cores": cores, "queue": queue, "status": status, "loads": None, "uptime": uptime}


class UnsupportedPlatformCollector(LinuxPlatformCollector):
    os_name = "unsupported"
    unsupported_keys = set().union(*_CATEGORY_KEYS.values())

    def cpu(self):
        return {"counters": {}, "cores": None, "queue": None, "status": "unsupported", "loads": None, "uptime": None}

    def memory(self, include_swap):
        return None, None, "unsupported"

    def resources(self, category, services):
        return [], "unsupported", None


class EndpointTelemetryCollector:
    """Normalize shared native snapshots for the existing endpoint due loop.

    Per-item configuration comes from MonitoringScheduler's heartbeat policy.
    Missed intervals coalesce into one current snapshot, never queued history.
    Only the agent delivery worker knows about the existing ResultSpool.
    """

    def __init__(self, *, services=None, category_intervals=None, mono_fn=None, wall_fn=None, platform_collector=None):
        self.cpu_tracker = CpuDeltaTracker()
        self.iface_tracker = InterfaceRateTracker()  # compatibility for local consumers; stored rates are derived by MetricStore
        self.local_services = parse_service_allowlist(services or [])
        self.services = list(self.local_services)
        self.category_intervals = dict(DEFAULT_CATEGORY_INTERVALS)
        for key, value in (category_intervals or {}).items():
            if key in self.category_intervals and isinstance(value, int) and not isinstance(value, bool) and 5 <= value <= 86400:
                self.category_intervals[key] = value
        self.last_run_mono = {}
        self._last_key_mono = {}
        self._metric_items = None
        self._policy_lock = threading.Lock()
        self._collection_lock = threading.Lock()
        self._seen_resources = {}
        self._interface_name_ids = {}
        self._counter_baselines = {}
        self._counter_generations = {}
        self.counter_epoch = secrets.token_hex(16)
        self.mono_fn, self.wall_fn = mono_fn or time.monotonic, wall_fn or time.time
        self.platform = platform_collector or (WindowsPlatformCollector() if IS_WINDOWS else
                        (LinuxPlatformCollector() if platform.system().lower() == "linux" else UnsupportedPlatformCollector()))

    def update_policy(self, *, metric_intervals=None, metric_items=None, monitored_services=None, default_interval=None):
        new_services = None
        if monitored_services is not None:
            new_services = parse_service_allowlist(list(dict.fromkeys(self.local_services + parse_service_allowlist(monitored_services))))
        with self._policy_lock:
            if isinstance(default_interval, int) and not isinstance(default_interval, bool) and 5 <= default_interval <= 86400 and metric_intervals is None:
                self.category_intervals = {category: default_interval for category in self.category_intervals}
            for category, interval in (metric_intervals or {}).items():
                if category in self.category_intervals and isinstance(interval, int) and not isinstance(interval, bool) and 5 <= interval <= 86400:
                    self.category_intervals[category] = interval
            if isinstance(metric_items, list):
                allowed = set().union(*_CATEGORY_KEYS.values()) | {"system.collector.status"}
                self._metric_items = {row["key"]: row["interval_seconds"] for row in metric_items[:128]
                    if isinstance(row, dict) and row.get("key") in allowed and isinstance(row.get("interval_seconds"), int)
                    and not isinstance(row["interval_seconds"], bool) and 5 <= row["interval_seconds"] <= 86400}
            if monitored_services is not None:
                # Replaces the previous remote allowlist, retaining only explicit local consent.
                self.services = new_services

    def due_categories(self, now_mono=None, *, force=False):
        now = self.mono_fn() if now_mono is None else now_mono
        with self._policy_lock:
            items = None if self._metric_items is None else dict(self._metric_items)
            intervals = dict(self.category_intervals)
        result = set()
        for category, keys in _CATEGORY_KEYS.items():
            if items is not None:
                selected = keys & items.keys()
                if selected and (force or any(key not in self._last_key_mono or now-self._last_key_mono[key] >= items[key] for key in selected)):
                    result.add(category)
            elif force or category not in self.last_run_mono or now-self.last_run_mono[category] >= intervals[category]:
                result.add(category)
        return result

    def _capture_cpu(self):
        observation = self.platform.cpu()
        deltas = self.cpu_tracker.compute(observation["counters"], self.mono_fn())
        total = deltas.get("total", {})
        status = "available" if total else ("unavailable" if observation["counters"] else observation["status"])
        values = {"system.cpu.utilization": total.get("utilization_percent"), "system.cpu.idle_percent": total.get("idle_percent"),
                  "system.cpu.iowait_percent": total.get("iowait_percent"), "system.cpu.logical_cores": observation["cores"],
                  "system.cpu.processor_queue_length": observation["queue"], "system.uptime_seconds": observation["uptime"]}
        unsupported = []
        if observation["counters"].get("total") and not getattr(observation["counters"]["total"], "iowait_supported", True):
            values["system.cpu.iowait_percent"] = None
            unsupported.append("system.cpu.iowait_percent")
        for key, value in zip(("system.cpu.load", "system.cpu.load5", "system.cpu.load15"), observation["loads"] or (None, None, None)):
            values[key] = value
        records = [("host", "", values, {"unsupported_keys": unsupported})]
        cores = sorted((key for key in observation["counters"] if key != "total"), key=lambda name: int(name[3:]))
        for core in cores[:256]:
            records.append(("cpu", core, {"system.cpu.core.utilization_percent": deltas.get(core, {}).get("utilization_percent")}, {"display_name": core}))
        reason = "awaiting valid counter delta" if status == "unavailable" else ("per_core_limit_256" if len(cores) > 256 else None)
        return records, status, reason

    def collect_due(self, categories=None, *, force=False, include_status=True):
        if not self._collection_lock.acquire(blocking=False):
            return []
        try:
            return self._collect_due(categories, force=force, include_status=include_status)
        finally:
            self._collection_lock.release()

    def _collect_due(self, categories, *, force, include_status):
        admission_mono = self.mono_fn()
        target = categories if categories is not None else self.due_categories(admission_mono, force=force)
        with self._policy_lock:
            items = None if self._metric_items is None else dict(self._metric_items)
            services = list(self.services)
        due_keys = None if items is None else {key for key, interval in items.items()
                   if force or key not in self._last_key_mono or admission_mono-self._last_key_mono[key] >= interval}
        samples, observed_keys = [], set()
        memory_snapshot = None
        observed_mono, observed_wall = admission_mono, self.wall_fn()

        def add(key, value=None, *, resource_type="host", resource_name="", metadata=None, category=None, status=None, reason=None):
            if items is not None and (key not in items or (key != "system.collector.status" and key not in due_keys)):
                return
            meta = dict(metadata or {})
            if key in self.platform.unsupported_keys or key in meta.pop("unsupported_keys", []):
                value, status = None, "unsupported"
            if isinstance(value, bool) or (isinstance(value, float) and not math.isfinite(value)):
                value, status, reason = None, "error", "invalid native value"
            state = status or ("available" if value is not None else "unavailable")
            meta.update(category=category, os=self.platform.os_name, collection_status=state, monotonic_seconds=observed_mono)
            if reason:
                meta["reason"] = str(reason)[:200]
            row = {"metric_key": key, "resource_type": resource_type, "resource_name": resource_name,
                   "ts_epoch": observed_wall, "source": "agent", "metadata": meta}
            if isinstance(value, str):
                row["value_text"] = value
            elif value is not None:
                row["value_numeric"] = value
            if key in _COUNTER_KEYS:
                identity = (key, resource_name)
                if identity not in self._counter_generations:
                    self._counter_generations[identity] = secrets.token_hex(8)
                previous = self._counter_baselines.get(identity)
                if previous is not None and (value is None or value < previous):
                    self._counter_generations[identity] = secrets.token_hex(8)
                if value is None:
                    self._counter_baselines.pop(identity, None)
                else:
                    self._counter_baselines[identity] = value
                meta["counter_epoch"] = self.counter_epoch + (":"+str(meta["generation"]) if meta.get("generation") else "") + ":" + self._counter_generations[identity]
                if isinstance(value, int) and 0 <= value <= 2**64-1:
                    meta["counter_value_decimal"] = str(value)
            samples.append(row)
            observed_keys.add(key)

        for category in (c for c in DEFAULT_CATEGORY_INTERVALS if c in target):
            started = self.mono_fn()
            records, status, reason = [], "unsupported", None
            try:
                if category == "cpu":
                    records, status, reason = self._capture_cpu()
                elif category in {"memory", "swap"}:
                    if memory_snapshot is None:
                        memory_snapshot = self.platform.memory("swap" in target)
                    memory, swap, swap_status = memory_snapshot
                    raw, fields = (memory, _MEMORY_FIELDS) if category == "memory" else (swap, _SWAP_FIELDS)
                    if category == "memory":
                        status = "available" if memory and memory.get("used_percent") is not None else (swap_status if swap_status in {"permission_denied", "unsupported"} else "unavailable")
                    else:
                        status = swap_status
                    records = [("host", "", {key: (raw or {}).get(field) for field, key in fields},
                                {"available_estimated": bool((memory or {}).get("available_estimated"))} if category == "memory" else {})]
                else:
                    rows, status, reason = self.platform.resources(category, services)
                    for raw in rows:
                        meta = {"display_name": raw.get("mountpoint") or raw.get("disk") or raw.get("interface") or raw.get("service") or raw.get("sensor")}
                        if category == "filesystem":
                            fields, resource_type = _FS_FIELDS, "filesystem"
                            name = raw.get("resource_id") or raw["mountpoint"]
                            meta.update({k: raw[k] for k in ("fstype", "device", "read_only") if k in raw})
                        elif category == "disk_io":
                            fields, resource_type = _IO_FIELDS, "disk"
                            name = raw.get("resource_id") or raw["disk"]
                            meta.update({k: raw[k] for k in ("device_number", "generation") if k in raw})
                        elif category == "network":
                            fields, resource_type = _NET_FIELDS, "interface"
                            name = raw.get("resource_id") or raw["interface"]
                            if not raw.get("ifindex") and not raw.get("interface_guid"):
                                name = self._interface_name_ids.get(raw["interface"], name)
                            self._interface_name_ids[raw["interface"]] = name
                            meta.update({k: raw[k] for k in ("ifindex", "interface_guid", "link_speed_reliable") if raw.get(k) is not None})
                        elif category == "service":
                            fields, resource_type, name = (("state", "system.service.status"), ("enabled", "system.service.enabled")), "service", raw["service"]
                            meta["collection_status"] = raw.get("collection_status", "available")
                        else:
                            fields, resource_type, name = (("temperature_celsius", "system.sensor.temperature_celsius"),), "sensor", raw.get("resource_id") or raw["sensor"]
                        records.append((resource_type, name, {key: raw.get(field) for field, key in fields}, meta))
            except PermissionError:
                status, reason = "permission_denied", "native observation denied"
            except (OSError, ValueError, TypeError, KeyError) as exc:
                status, reason = "error", type(exc).__name__
            observed_mono, observed_wall = self.mono_fn(), self.wall_fn()
            current = {}
            for resource_type, name, values, meta in records:
                for key, value in values.items():
                    sample_status = meta.get("collection_status")
                    if value is None:
                        sample_status = sample_status or (status if status != "available" else "unavailable")
                    elif category == "swap" and status == "not_configured":
                        sample_status = "not_configured"
                    add(key, value, resource_type=resource_type, resource_name=name, metadata=meta,
                        category=category, status=sample_status, reason=reason if value is None else None)
                if resource_type != "host":
                    current[name] = (resource_type, values.keys(), meta)
            previous = self._seen_resources.get(category, {})
            for name, (resource_type, keys, meta) in previous.items():
                if name in current:
                    continue
                disappeared = status in {"available", "not_configured"}
                for key in keys:
                    add(key, "UNAVAILABLE" if key == "system.service.status" else None,
                        resource_type=resource_type, resource_name=name,
                        metadata={**meta, "resource_active": not disappeared}, category=category,
                        status="not_configured" if category == "service" and status == "not_configured" else "unavailable",
                        reason="resource_disappeared" if disappeared else reason or "observation unavailable")
            self._seen_resources[category] = current if current or status in {"available", "not_configured"} else previous
            active_counter_identities = {(key, name) for name, (_, keys, _) in self._seen_resources[category].items() for key in keys}
            for identity in list(self._counter_generations):
                if identity[0] in _CATEGORY_KEYS[category] and identity not in active_counter_identities:
                    self._counter_generations.pop(identity, None)
                    self._counter_baselines.pop(identity, None)
            if category == "network" and records:
                active_names = {meta.get("display_name") for _, _, _, meta in records}
                self._interface_name_ids = {name: identity for name, identity in self._interface_name_ids.items() if name in active_names}
            if include_status:
                add("system.collector.status", status, resource_type="collector", resource_name=category, category=category,
                    status=status, reason=reason, metadata={"duration_ms": round(max(0, observed_mono-started)*1000, 2)})
            self.last_run_mono[category] = observed_mono
            # Even a category with no discovered resources was attempted;
            # do not continuously retry an empty/failed discovery every poll.
            for key in _CATEGORY_KEYS[category]:
                if items is None or key in due_keys:
                    self._last_key_mono[key] = observed_mono
        return samples


# ---------------------------------------------------------------------------
# Traffic monitoring: host-local metadata only (no payload capture)
# ---------------------------------------------------------------------------


def collect_interface_counters() -> tuple[list[dict], list[str]]:
    """Shared OS counters for existing traffic reporting and metric telemetry."""
    interfaces, errors = _collect_network_interfaces_snapshot()
    return interfaces[:20], errors


def collect_traffic() -> dict:
    """Host-local counters and connections, using the shared OS collector."""
    interfaces, errors = collect_interface_counters()
    connections: list[dict] = []
    if IS_WINDOWS:
        ps2 = ("Get-NetTCPConnection -State Established | Select-Object -First 50 "
               "@{n='l';e={$_.LocalAddress+':'+$_.LocalPort}},"
               "@{n='r';e={$_.RemoteAddress+':'+$_.RemotePort}},"
               "@{n='s';e={$_.State}} | ConvertTo-Json -Compress")
        rc, out, err = _run_cmd(["powershell", "-NoProfile", "-NonInteractive",
                                 "-ExecutionPolicy", "Bypass", "-Command", ps2], timeout=30)
        if rc == 0 and out.strip():
            try:
                data = json.loads(out)
                data = data if isinstance(data, list) else [data]
                connections = [{"local": d["l"], "remote": d["r"],
                                "state": d["s"]} for d in data][:50]
            except (ValueError, KeyError, TypeError) as exc:
                errors.append(f"tcp connections parse: {exc}")
    else:
        rc, out, err = _run_cmd(["ss", "-tn"], timeout=10)
        if rc == 0:
            for line in out.splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 5 and parts[0] in ("ESTAB", "SYN-SENT", "CLOSE-WAIT",
                                                    "TIME-WAIT", "LISTEN"):
                    connections.append({"local": parts[3], "remote": parts[4],
                                        "state": parts[0]})
                if len(connections) >= 50:
                    break
        else:
            errors.append(err or "ss unavailable")

    return {"interfaces": interfaces[:20], "connections": connections,
            "errors": errors}


def collect_system_metrics() -> list[dict]:
    """Reuse memory/interface collectors; unavailable CPU utilization stays unknown."""
    now = time.time()
    samples: list[dict] = []
    stats = collect_optional_stats()
    memory = stats.get("memory") or {}
    for key, value in (
        ("system.memory.total", memory.get("total_kb") * 1024 if memory.get("total_kb") is not None else None),
        ("system.memory.available", memory.get("available_kb") * 1024 if memory.get("available_kb") is not None else None),
        ("system.memory.used_percent", memory.get("used_percent")),
        ("system.cpu.utilization", stats.get("cpu_percent")),
    ):
        if value is not None:
            samples.append({"metric_key": key, "resource_type": "host", "value_numeric": value,
                            "ts_epoch": now, "source": "agent"})
    if not IS_WINDOWS:
        try:
            with open("/proc/loadavg", "r", encoding="utf-8") as f:
                load1 = float(f.read().split()[0])
                samples.append({
                    "metric_key": "system.cpu.load",
                    "resource_type": "host",
                    "value_numeric": load1,
                    "ts_epoch": now,
                    "source": "agent",
                })
        except (OSError, ValueError, IndexError):
            pass
    interfaces, errors = collect_interface_counters()
    for interface in interfaces:
        for key in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "errors", "drops"):
            if interface.get(key) is not None:
                samples.append({"metric_key": f"network.interface.{key}", "resource_type": "interface",
                                "resource_name": interface["interface"], "value_numeric": interface[key],
                                "ts_epoch": now, "source": "agent"})
    if errors:
        print("metric interface collector: " + "; ".join(errors), file=sys.stderr)
    return samples


_DEFAULT_COLLECT_SYSTEM_METRICS = collect_system_metrics


def collect_inventory(collectors_status: list | None = None) -> dict:
    status: list[dict] = collectors_status or []
    errors: list[str] = []

    ifaces, iface_err = collect_interfaces()
    status.append({"name": "interfaces", "ok": bool(ifaces),
                   "message": iface_err if iface_err and not ifaces else None})
    if iface_err and not ifaces:
        errors.append(f"interfaces: {iface_err}")

    boot, uptime = collect_boot_uptime()
    ports = collect_listening_ports()
    status.append({"name": "listening_ports", "ok": bool(ports.get("ok")),
                   "message": ports.get("error")})
    arp = collect_arp_cache()
    status.append({"name": "arp_cache", "ok": bool(arp.get("ok")),
                   "message": arp.get("error")})

    return {
        "collected_at_epoch": round(time.time(), 3),
        "hostname": platform.node() or None,
        "platform": collect_platform(),
        "boot_time_epoch": round(boot, 3) if boot else None,
        "uptime_seconds": round(uptime, 1) if uptime else None,
        "interfaces": ifaces,
        "collectors_status": status,
        "optional_stats": collect_optional_stats(),
        "errors": errors,
        "listening_tcp_ports": ports.get("listening_tcp_ports"),
        "arp_cache": arp.get("arp"),
    }


# ---------------------------------------------------------------------------
# Diagnostic task executors (validated inputs; fixed argv; bounded output)
# ---------------------------------------------------------------------------

_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]{0,253}[A-Za-z0-9])?$")


def _validated_host(value) -> str:
    host = str(value or "").strip().rstrip(".")
    if not host or len(host) > 253 or any(c.isspace() for c in host) or host.startswith("-"):
        raise ValueError("invalid host")
    literal, separator, zone = host.partition("%")
    try:
        address = ipaddress.ip_address(literal)
    except ValueError:
        address = None
    if separator and (address is None or address.version != 6 or not address.is_link_local
                      or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", zone)):
        raise ValueError("invalid IPv6 zone")
    if address is not None:
        if address.version == 6 and address.ipv4_mapped:
            address = address.ipv4_mapped
        return str(address) + (f"%{zone}" if separator else "")
    if not _HOSTNAME_RE.fullmatch(host):
        raise ValueError("invalid host")
    return host


def run_connectivity_diagnostic(params: dict) -> dict:
    host = _validated_host(params.get("host") or params.get("target"))
    kind = str(params.get("kind") or "ping").lower()
    started = time.monotonic()
    if kind == "tcp":
        try:
            port = int(params.get("port"))
        except (TypeError, ValueError) as exc:
            raise ValueError("port must be an integer") from exc
        if not 1 <= port <= 65535:
            raise ValueError("port out of range")
        try:
            with socket.create_connection((host, port), timeout=3.0):
                return {"ok": True, "kind": "tcp", "host": host, "port": port,
                        "duration_ms": round((time.monotonic() - started) * 1000, 1)}
        except OSError as exc:
            return {"ok": False, "kind": "tcp", "host": host, "port": port,
                    "error": exc.__class__.__name__,
                    "duration_ms": round((time.monotonic() - started) * 1000, 1)}
    if kind == "ping":
        count = min(max(int(params.get("count") or 2), 1), 3)
        if IS_WINDOWS:
            argv = ["ping", "-n", str(count), "-w", "2000", host]
        else:
            argv = ["ping", "-c", str(count), "-W", "2", host]
        rc, out, err = _run_cmd(argv, timeout=15)
        ok = rc == 0
        latency = None
        if ok:
            m = re.search(r"(?:time[=<]|avg = |Minimum = | متوسط = )(\d+(?:\.\d+)?)", out)
            if m:
                latency = float(m.group(1))
        return {"ok": ok, "kind": "ping", "host": host, "count": count,
                "latency_ms": latency, "error": None if ok else (err or "no reply"),
                "duration_ms": round((time.monotonic() - started) * 1000, 1)}
    raise ValueError(f"unsupported diagnostic kind: {kind!r}")


# ---------------------------------------------------------------------------
# Administrator remote execution (envelope-verified; local flags required)
# ---------------------------------------------------------------------------


ADMIN_SCRIPT_STREAM_BYTES = 64 * 1024
ADMIN_SCRIPT_TOTAL_BYTES = 128 * 1024
ADMIN_SCRIPT_MAX_BYTES = 1024 * 1024
ADMIN_SCRIPT_READ_BYTES = 4096


class _WindowsScriptJob:
    """Assign the interpreter before delivering any signed script bytes."""

    def __init__(self):
        from ctypes import wintypes as win

        class BasicLimits(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", win.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", win.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", win.DWORD),
                ("SchedulingClass", win.DWORD),
            ]

        class ExtendedLimits(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", BasicLimits),
                ("IoInfo", ctypes.c_uint64 * 6),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        create = _windows_function("kernel32", "CreateJobObjectW", [ctypes.c_void_p, win.LPCWSTR], win.HANDLE)
        configure = _windows_function("kernel32", "SetInformationJobObject",
                                      [win.HANDLE, ctypes.c_int, ctypes.c_void_p, win.DWORD], win.BOOL)
        self._close = _windows_function("kernel32", "CloseHandle", [win.HANDLE], win.BOOL)
        self._open_process = _windows_function("kernel32", "OpenProcess",
                                               [win.DWORD, win.BOOL, win.DWORD], win.HANDLE)
        self._assign = _windows_function("kernel32", "AssignProcessToJobObject", [win.HANDLE, win.HANDLE], win.BOOL)
        self.handle = create(None, None)
        if not self.handle:
            raise ctypes.WinError()
        limits = ExtendedLimits()
        limits.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not configure(self.handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            error = ctypes.WinError()
            self.close()
            raise error

    def assign(self, pid: int) -> None:
        process = self._open_process(0x0101, False, pid)  # SET_QUOTA | TERMINATE
        if not process:
            raise ctypes.WinError()
        try:
            if not self._assign(self.handle, process):
                raise ctypes.WinError()
        finally:
            self._close(process)

    def close(self) -> None:
        if self.handle:
            self._close(self.handle)
            self.handle = None


def _script_pipe_reader():
    """Return a nonblocking read: None for idle, empty bytes for EOF."""
    if not IS_WINDOWS:
        def read(stream, size):
            try:
                return os.read(stream.fileno(), size)
            except BlockingIOError:
                return None
        return read

    import msvcrt
    from ctypes import wintypes as win

    peek = _windows_function("kernel32", "PeekNamedPipe",
                             [win.HANDLE, ctypes.c_void_p, win.DWORD, ctypes.c_void_p,
                              ctypes.POINTER(win.DWORD), ctypes.c_void_p], win.BOOL)

    def read(stream, size):
        available = win.DWORD()
        if not peek(msvcrt.get_osfhandle(stream.fileno()), None, 0, None, ctypes.byref(available), None):
            error = ctypes.WinError()
            if error.winerror in (109, 232):  # broken / closing pipe
                return b""
            raise error
        return os.read(stream.fileno(), min(size, available.value)) if available.value else None

    return read


def _stop_script_tree(process, job) -> None:
    if job is not None:
        job.close()
        # Also handles failure to assign the newly spawned process.
        process.kill()
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def _capture_script(code: bytes, deadline: float, limits: tuple[int, int], total_limit: int):
    job = _WindowsScriptJob() if IS_WINDOWS else None
    process = writer = None
    output = (bytearray(), bytearray())
    truncated = [False, False]
    input_errors = []

    def write_script():
        try:
            with process.stdin:
                remaining = memoryview(code)
                while remaining:
                    remaining = remaining[process.stdin.write(remaining):]
        except BrokenPipeError:
            pass
        except OSError as exc:
            input_errors.append(exc)

    try:
        process = subprocess.Popen([sys.executable, "-I", "-"], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
                                   start_new_session=not IS_WINDOWS)
        if job is not None:
            job.assign(process.pid)
        pipes = {0: process.stdout, 1: process.stderr}
        if not IS_WINDOWS:
            for pipe in pipes.values():
                os.set_blocking(pipe.fileno(), False)
        read = _script_pipe_reader()
        writer = threading.Thread(target=write_script, name="admin-script-input")
        writer.start()
        used, error = 0, None
        exited = False
        while pipes or not exited:
            if time.monotonic() >= deadline:
                error = "execution timeout"
                break
            if not exited and process.poll() is not None:
                exited = True
                _stop_script_tree(process, job)
            progress = False
            for index, pipe in tuple(pipes.items()):
                room = min(limits[index] - len(output[index]), total_limit - used)
                chunk = read(pipe, min(room + 1, ADMIN_SCRIPT_READ_BYTES))
                if chunk is None:
                    continue
                progress = True
                if not chunk:
                    del pipes[index]
                    continue
                output[index].extend(memoryview(chunk)[:room])
                used += min(room, len(chunk))
                if len(chunk) > room:
                    truncated[index] = True
                    error = "output limit exceeded"
                    break
            if error:
                break
            if not progress and (pipes or not exited):
                time.sleep(min(0.01, max(0, deadline - time.monotonic())))
    finally:
        try:
            if process is not None:
                try:
                    _stop_script_tree(process, job)
                    process.wait(timeout=2)
                finally:
                    if writer is not None and writer.ident is not None:
                        writer.join(timeout=2)
                    else:
                        process.stdin.close()
                    process.stdout.close()
                    process.stderr.close()
        finally:
            if job is not None:
                job.close()
    if input_errors and not error:
        raise input_errors[0]
    return process.returncode, output, truncated, error


def run_admin_script(params: dict, timeout_seconds: int, *,
                     stdout_limit: int = ADMIN_SCRIPT_STREAM_BYTES,
                     stderr_limit: int = ADMIN_SCRIPT_STREAM_BYTES,
                     total_limit: int = ADMIN_SCRIPT_TOTAL_BYTES) -> dict:
    """Run an already authorized script as the agent's service account."""
    code = str(params.get("code") or "")
    if not code:
        return {"ok": False, "error": "empty script"}
    limits = (stdout_limit, stderr_limit, total_limit)
    if any(not 1 <= value <= ADMIN_SCRIPT_MAX_BYTES for value in limits):
        raise ValueError("invalid administrative script output limit")
    started = time.monotonic()
    try:
        exit_code, output, truncated, error = _capture_script(
            code.encode("utf-8"), started + max(5, int(timeout_seconds or 60)),
            (stdout_limit, stderr_limit), total_limit)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "error": f"script process failed: {exc.__class__.__name__}"}
    result = {
        "ok": error is None and exit_code == 0,
        "exit_code": exit_code,
        "stdout": output[0].decode("utf-8", "replace"),
        "stderr": output[1].decode("utf-8", "replace"),
        "stdout_truncated": truncated[0],
        "stderr_truncated": truncated[1],
        "duration_ms": round((time.monotonic() - started) * 1000, 1),
    }
    if error:
        result["error"] = error
        result["timed_out"] = error == "execution timeout"
        result["output_limit_exceeded"] = error == "output limit exceeded"
    return result


def _admin_output_limit(value: str) -> int:
    size = int(value)
    if not 1 <= size <= ADMIN_SCRIPT_MAX_BYTES:
        raise argparse.ArgumentTypeError(f"limit must be 1..{ADMIN_SCRIPT_MAX_BYTES} bytes")
    return size


# ---------------------------------------------------------------------------
# On-demand screen capture (explicit local opt-in: --allow-screenshot)
# ---------------------------------------------------------------------------

# Fixed candidate commands per platform, tried in order; first success wins.
# No command is invented, nothing is installed, and missing tools/desktop
# sessions produce a precise structured error instead of a fake image.
_SCREENSHOT_LINUX_CANDIDATES: list[list[str]] = [
    ["gnome-screenshot", "-f"],
    ["spectacle", "-b", "-n", "-o"],
    ["scrot", "-o"],
    ["import", "-window", "root"],
]


_WINDOWS_SCREENSHOT = """
$ErrorActionPreference = 'Stop'
if (-not [Environment]::UserInteractive -or [Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0) {
    throw 'An interactive desktop session is required (Windows service Session 0 cannot capture it).'
}
# Resolve the virtual desktop and copy its pixels in the same DPI context.
# Fall back on older Windows builds where the thread API is unavailable.
try {
    Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class NetAgentCaptureDpi {
    [DllImport("user32.dll")]
    public static extern IntPtr SetThreadDpiAwarenessContext(IntPtr context);
    [DllImport("user32.dll")]
    public static extern bool SetProcessDPIAware();
}
'@
    $dpi = [IntPtr]::Zero
    try { $dpi = [NetAgentCaptureDpi]::SetThreadDpiAwarenessContext([IntPtr](-4)) } catch {}
    if ($dpi -eq [IntPtr]::Zero) { [void][NetAgentCaptureDpi]::SetProcessDPIAware() }
} catch {}
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
$b = [System.Windows.Forms.SystemInformation]::VirtualScreen
if ($b.Width -lt 1 -or $b.Height -lt 1 -or ([long]$b.Width * $b.Height) -gt 64000000) {
    throw 'Desktop dimensions are unavailable or exceed the capture limit.'
}
$bitmap = New-Object System.Drawing.Bitmap $b.Width, $b.Height
try {
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    try {
        $graphics.CopyFromScreen($b.X, $b.Y, 0, 0, $bitmap.Size)
        $bitmap.Save($env:NETAGENT_CAPTURE_FILE, [System.Drawing.Imaging.ImageFormat]::Png)
    } finally { $graphics.Dispose() }
} finally { $bitmap.Dispose() }
"""


def _validate_png_chunks(png: bytes) -> None:
    # Validate chunk boundaries and CRCs without decompressing pixels. Bound
    # chunk count as well as bytes, including on a malformed capture.
    cursor = 8
    image_data = False
    view = memoryview(png)
    for _ in range(2048):
        if cursor + 12 > len(png):
            break
        size = int.from_bytes(png[cursor:cursor + 4], "big")
        kind = png[cursor + 4:cursor + 8]
        end = cursor + 8 + size
        if end + 4 > len(png) or binascii.crc32(view[cursor + 4:end]) != int.from_bytes(png[end:end + 4], "big"):
            break
        if kind == b"IDAT" and size:
            image_data = True
        if kind == b"IEND":
            if image_data and size == 0 and end + 4 == len(png):
                return
            break
        cursor = end + 4
    raise ValueError("PNG contains incomplete or invalid image chunks")


def _read_screen_png(path: Path, max_bytes: int) -> tuple[bytes, int, int]:
    if path.stat().st_size > max_bytes:
        raise ValueError(f"screenshot exceeds the {max_bytes}-byte PNG limit")
    with path.open("rb") as stream:
        png = stream.read(max_bytes + 1)
    if len(png) > max_bytes:
        raise ValueError(f"screenshot exceeds the {max_bytes}-byte PNG limit")
    if (len(png) < 45 or png[:16] != b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
            or png[-12:] != b"\x00\x00\x00\x00IEND\xaeB\x60\x82"):
        raise ValueError("capture returned an empty or invalid PNG")
    width, height = int.from_bytes(png[16:20], "big"), int.from_bytes(png[20:24], "big")
    if width < 1 or height < 1 or width * height > 64_000_000:
        raise ValueError("screenshot dimensions exceed the capture limit or are invalid")
    _validate_png_chunks(png)
    return png, width, height


def capture_screen(params: dict, timeout_seconds: int, *, max_bytes: int = MAX_SCREENSHOT_BYTES) -> dict:
    """Capture the current local desktop as a bounded PNG."""
    started = time.monotonic()
    deadline = started + max(10, int(timeout_seconds or 45))
    name = "windows" if IS_WINDOWS else "linux"
    error = "no screenshot tool succeeded; an accessible graphical desktop session is required"
    with tempfile.TemporaryDirectory(prefix="netagent-screen-") as directory:
        path = Path(directory) / "screen.png"
        if IS_WINDOWS:
            powershell = (_windows_system_directory() / "WindowsPowerShell" / "v1.0" / "powershell.exe"
                          if os.name == "nt" else Path("powershell"))
            rc, _, failure = _run_cmd([str(powershell), "-NoProfile", "-NonInteractive", "-Command", _WINDOWS_SCREENSHOT],
                                 timeout=max(0.1, deadline - time.monotonic()),
                                 env={**os.environ, "NETAGENT_CAPTURE_FILE": str(path)})
            if rc != 0:
                error = {
                    "FileNotFoundError": "Windows PowerShell is unavailable",
                    "TimeoutExpired": "Windows desktop capture timed out",
                }.get(failure, "Windows desktop capture failed; run the Agent in an unlocked interactive desktop session")
                return {"ok": False, "platform": name, "error": error}
            tool = "powershell"
        else:
            candidates = list(_SCREENSHOT_LINUX_CANDIDATES)
            if os.environ.get("XDG_SESSION_TYPE", "").lower() == "wayland" or os.environ.get("WAYLAND_DISPLAY"):
                candidates.insert(0, ["grim"])
            for argv in candidates:
                if time.monotonic() >= deadline:
                    return {"ok": False, "platform": name, "error": error}
                path.unlink(missing_ok=True)
                rc, _, _ = _run_cmd([*argv, str(path)], timeout=max(0.1, deadline - time.monotonic()))
                if rc == 0 and path.is_file() and path.stat().st_size:
                    tool = argv[0]
                    break
            else:
                return {"ok": False, "platform": name, "error": error}
        try:
            png, width, height = _read_screen_png(path, max_bytes)
        except (OSError, ValueError) as exc:
            return {"ok": False, "platform": name,
                    "error": str(exc) if isinstance(exc, ValueError) else "desktop capture did not produce a readable PNG"}
    return {"ok": True, "format": "png", "size_bytes": len(png), "width": width, "height": height,
            "data_base64": base64.b64encode(png).decode("ascii"), "tool": tool,
            "duration_ms": round((time.monotonic() - started) * 1000, 1)}


# ---------------------------------------------------------------------------
# Interactive console: persistent interpreter subprocess per session
# ---------------------------------------------------------------------------

# Both pipes emit a delimiter after each cell. The agent waits for both
# delimiters before publishing output, including writes without a newline.
_CONSOLE_BOOTSTRAP = r"""
import ast, base64, sys, traceback
G = {"__name__": "__console__"}
prefix = "\x02" + sys.argv[1] + " "
out, err = sys.stdout, sys.stderr
def _cell(b64):
    status, value = "ok", ""
    try:
        src = base64.b64decode(b64.encode("ascii")).decode("utf-8")
        tree = ast.parse(src, "<console>", "exec")
        if tree.body and isinstance(tree.body[-1], ast.Expr):
            last = tree.body.pop()
            exec(compile(tree, "<console>", "exec"), G)
            val = eval(compile(ast.Expression(last.value), "<console>", "eval"), G)
            value = base64.b64encode(repr(val)[:2000].encode("utf-8")[:2000]).decode("ascii")
        else:
            exec(compile(tree, "<console>", "exec"), G)
    except BaseException:
        status = "err"
        traceback.print_exc(file=err)
    err.write("\n" + prefix + "ERR\n")
    err.flush()
    out.write("\n" + prefix + "DONE " + status + " " + value + "\n")
    out.flush()
out.write(prefix + "READY\n")
out.flush()
for line in sys.stdin:
    if line.strip():
        _cell(line)
"""


class ConsoleSession:
    """One interpreter subprocess with a bounded capture for each pipe."""

    def __init__(self, session_id: str, idle_timeout_seconds: float = 300.0, ttl_seconds: float | None = None):
        self.id = session_id
        self.idle_timeout = float(idle_timeout_seconds or 300.0)
        self.expiry = time.monotonic() + float(ttl_seconds) if ttl_seconds else None
        self.proc: subprocess.Popen | None = None
        self.lock = threading.Lock()
        self._process_lock = threading.Lock()
        self._closed = False
        self._token = secrets.token_hex(16)
        self._prefix = b"\x02" + self._token.encode("ascii") + b" "
        self._output = (bytearray(), bytearray())
        self._limits = (64 * 1024, 32 * 1024)
        self._frames = (threading.Event(), threading.Event())
        self._truncated = [False, False]
        self.val_repr: str | None = None
        self._status = "err"
        self.ready = threading.Event()
        self.alive = False
        self.busy = False
        self.last_active = time.monotonic()

    def start(self) -> None:
        with self._process_lock:
            if self._closed:
                return
            self.proc = subprocess.Popen(  # noqa: S603 - fixed interpreter, no shell
                [sys.executable, "-I", "-X", "utf8", "-u", "-c", _CONSOLE_BOOTSTRAP, self._token],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            self.alive = True
            for index, stream in enumerate((self.proc.stdout, self.proc.stderr)):
                threading.Thread(target=self._pump, args=(stream, index),
                                 name=f"console-{self.id[:8]}-{index}", daemon=True).start()

    def _pump(self, stream, index):
        try:
            with stream:
                for raw in iter(lambda: stream.readline(4096), b""):
                    if raw.startswith(self._prefix):
                        self._read_frame(raw[len(self._prefix):].rstrip(b"\r\n"), index)
                        continue
                    if self.busy and not self._frames[index].is_set():
                        remaining = self._limits[index] + 2 - len(self._output[index])
                        self._output[index].extend(raw[:remaining])
                        if len(raw) > remaining:
                            self._truncated[index] = True
        finally:
            self.alive = False
            self.ready.set()
            for done in self._frames:
                done.set()

    def _read_frame(self, frame, index):
        if index == 0 and frame == b"READY":
            self.ready.set()
            return
        if index == 0 and frame.startswith(b"DONE "):
            status, _, encoded = frame[5:].partition(b" ")
            self._status = "ok" if status == b"ok" else "err"
            self.val_repr = base64.b64decode(encoded).decode("utf-8", "replace") if encoded else None
        elif index != 1 or frame != b"ERR":
            return
        if not self._truncated[index] and self._output[index].endswith(b"\n"):
            self._output[index].pop()
            if self._output[index].endswith(b"\r"):
                self._output[index].pop()
        self._frames[index].set()

    def execute(self, code: str, timeout_seconds: float) -> dict:
        with self.lock:
            self.busy = True
            try:
                return self._execute_locked(code, timeout_seconds)
            finally:
                self.last_active = time.monotonic()
                self.busy = False

    def _execute_locked(self, code: str, timeout_seconds: float) -> dict:
        if not self.alive or self.proc is None:
            return {"ok": False, "session_lost": True, "error": "interpreter is not running"}
        for index, done in enumerate(self._frames):
            self._output[index].clear()
            self._truncated[index] = False
            done.clear()
        self.val_repr, self._status = None, "err"
        started = time.monotonic()
        deadline = started + max(1.0, float(timeout_seconds))
        try:
            self.proc.stdin.write(base64.b64encode(code.encode("utf-8")) + b"\n")
            self.proc.stdin.flush()
        except (OSError, ValueError):
            self.kill()
            return {"ok": False, "session_lost": True, "error": "interpreter pipe closed"}
        finished = all(done.wait(max(0.0, deadline - time.monotonic())) for done in self._frames)
        duration = round((time.monotonic() - started) * 1000, 1)
        if finished and getattr(self, "_status", "ok") != "ok":
            time.sleep(0.06)
        if not finished:
            self.kill()
        out, err = [value[:limit].decode("utf-8", "replace").replace("\r\n", "\n")
                    for value, limit in zip(self._output, self._limits)]
        result = {"stdout": out, "stderr": err, "duration_ms": duration,
                  "truncated": any(self._truncated) or any(len(v) > limit for v, limit in zip(self._output, self._limits))}
        if not finished:
            return {**result, "ok": False, "session_lost": True, "timed_out": True,
                    "error": "command timeout; interpreter terminated"}
        if not self.alive:
            return {**result, "ok": False, "session_lost": True,
                    "error": "interpreter exited during command"}
        return {**result, "ok": self._status == "ok", "result_repr": self.val_repr,
                "error": err[:1000] if self._status != "ok" and err else None}

    def kill(self) -> None:
        with self._process_lock:
            self._closed = True
            self.alive = False
            self.ready.set()
            for done in self._frames:
                done.set()
            if self.proc is None:
                return
            try:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                pass
            finally:
                if self.proc.stdin:
                    try:
                        self.proc.stdin.close()
                    except OSError:
                        pass


class ConsoleManager:
    """Bounded registry for the Agent's opt-in console processes."""

    def __init__(self, max_sessions: int = 3):
        self.sessions: dict[str, ConsoleSession] = {}
        self.max_sessions = max_sessions
        self._lock = threading.Lock()
        self._terminated: dict[str, float] = {}

    def start(self, session_id: str, idle_timeout_seconds: float | None = None,
              ttl_seconds: float | None = None) -> dict:
        self.reap()
        with self._lock:
            if session_id in self._terminated:
                return {"ok": False, "error": "session already terminated"}
            existing = self.sessions.get(session_id)
            if existing and existing.alive:
                return {"ok": True, "session_id": session_id, "detail": "already running"}
            if len(self.sessions) >= self.max_sessions:
                return {"ok": False, "error": "local session limit reached"}
            session = ConsoleSession(session_id, float(idle_timeout_seconds or 300.0), ttl_seconds)
            self.sessions[session_id] = session
        try:
            session.start()
            if session.ready.wait(5) and session.alive:
                return {"ok": True, "session_id": session_id}
        except OSError:
            pass
        self.terminate(session_id)
        return {"ok": False, "error": "Python interpreter failed to start"}

    def execute(self, session_id: str, code: str, timeout_seconds: float) -> dict:
        with self._lock:
            session = self.sessions.get(session_id)
        if session is None or not session.alive:
            return {"ok": False, "session_lost": True, "error": "session not found on this endpoint"}
        return session.execute(code, timeout_seconds)

    def session_ids(self):
        with self._lock:
            return list(self.sessions)

    def terminate(self, session_id: str) -> dict:
        with self._lock:
            session = self.sessions.pop(session_id, None)
            if len(self._terminated) >= 256:
                self._terminated.pop(next(iter(self._terminated)))
            self._terminated[session_id] = time.monotonic() + 300
        if session is not None:
            session.kill()
        return {"ok": True, "detail": "terminated" if session is not None else "session not present"}

    def reap(self) -> None:
        now = time.monotonic()
        with self._lock:
            self._terminated = {key: expiry for key, expiry in self._terminated.items() if expiry > now}
            closed = [key for key, session in self.sessions.items() if not session.busy and session.ready.is_set()
                      and (not session.alive or now - session.last_active > session.idle_timeout
                           or (session.expiry is not None and now >= session.expiry))]
        for key in closed:
            self.terminate(key)


# ---------------------------------------------------------------------------
# The agent loop
# ---------------------------------------------------------------------------


class EndpointAgent:
    def __init__(self, args: argparse.Namespace):
        self.state = State(Path(args.state_file or STATE_DEFAULT)).load()
        self.server_url = args.server_url or os.environ.get("NETAGENT_SERVER_URL") \
            or self.state.data.get("server_url")
        token_env = os.environ.get("NETAGENT_AGENT_TOKEN")
        if token_env:
            self.state.data["agent_token"] = token_env
        if args.server_url:
            self.state.data["server_url"] = self.server_url
        self.signing_key = ""
        self.signing_key_id = None
        self._signing_protocol_known = False
        self.max_screenshot_bytes = min(MAX_SCREENSHOT_BYTES, max(64 * 1024, getattr(args, "screenshot_max_bytes", MAX_SCREENSHOT_BYTES)))
        self._screenshot_local_limit = self.max_screenshot_bytes
        self.max_task_result_bytes = 256 * 1024
        self.http_timeout = max(1, min(120, getattr(args, "http_timeout", 15.0)))
        self.retry_max_delay = max(2, min(3600, getattr(args, "retry_max_delay", 300.0)))
        # enroll/status subparsers don't carry the run-only flags; default them.
        self.heartbeat_interval = max(5, int(getattr(args, "heartbeat_interval", 30) or 30))
        self.inventory_interval = max(30, int(getattr(args, "inventory_interval", 300) or 300))
        self.metrics_interval = min(86400, max(5, int(getattr(args, "metrics_interval", 60) or 60)))
        self.enable_metrics = not bool(getattr(args, "disable_metrics", False))
        self._metrics_supported = bool(self.state.data.get("metrics_supported", False))
        self._snapshot_receipts = self.state.data.get("snapshot_receipts")
        self._traffic_allowed = self.state.data.get("traffic_allowed", True)
        self.max_metric_payload_bytes = 256 * 1024
        services_raw = getattr(args, "services", None) or os.environ.get("NETAGENT_MONITORED_SERVICES", "")
        self.telemetry = EndpointTelemetryCollector(services=parse_service_allowlist(services_raw))
        restored_policy = self.state.data.get("metric_policy") or {}
        self.telemetry.update_policy(metric_items=restored_policy.get("metric_items"),
                                     metric_intervals=restored_policy.get("metric_intervals"),
                                     monitored_services=restored_policy.get("monitored_services"), default_interval=self.metrics_interval)
        self.poll_interval = min(60.0, max(1.0, float(getattr(args, "poll_interval", 5.0) or 5.0)))
        self.allow_admin_exec = bool(getattr(args, "allow_admin_exec", False))
        self.admin_stdout_limit = getattr(args, "admin_stdout_limit", ADMIN_SCRIPT_STREAM_BYTES)
        self.admin_stderr_limit = getattr(args, "admin_stderr_limit", ADMIN_SCRIPT_STREAM_BYTES)
        self.admin_output_limit = getattr(args, "admin_output_limit", ADMIN_SCRIPT_TOTAL_BYTES)
        self.allow_admin_console = bool(getattr(args, "allow_admin_console", False))
        self.allow_screenshot = bool(getattr(args, "allow_screenshot", False))
        self.allow_insecure_http = bool(getattr(args, "allow_insecure_http", False))
        self.enable_traffic = bool(getattr(args, "enable_traffic", False))
        self.console = ConsoleManager(max_sessions=3)
        self.client: ApiClient | None = None
        self.last_heartbeat = 0.0
        self.last_inventory = 0.0
        self.last_metrics = 0.0
        self.last_inventory_payload: dict | None = None
        self.spool: ResultSpool | None = None
        self.max_workers = min(4, max(1, int(getattr(args, "task_workers", 1))))
        self._task_queue = queue.Queue(maxsize=self.max_workers)
        self._control_queue = queue.Queue(maxsize=2)
        self._slots = threading.BoundedSemaphore(self.max_workers)
        self._stop = threading.Event()
        self._workers: list[threading.Thread] = []
        self._delivery_locks = {lane: threading.Lock() for lane in ("results", "screenshots", "metrics")}
        self._delivery_hold = dict.fromkeys(self._delivery_locks, 0.0)
        self._exit_code = 0
        self._periodic = False
        self._inventory_wake = threading.Event()
        self._inventory_wake.set()
        self._traffic_wake = threading.Event()
        self._traffic_wake.set()
        self._poll_wake = threading.Event()
        self._poll_id = None
        self._regular_claims = 0
        self._waiting_on_tasks = False
        self._execution_lock = threading.Lock()
        self._instance_lock_file = None
        self._metrics_wake = threading.Event()

    def _ensure_spool(self):
        if self.spool is None:
            self.spool = ResultSpool(self.state.path)
        return self.spool

    def _acquire_instance(self):
        if self._instance_lock_file is not None:
            return
        path = ResultSpool.prepare_directory(self.state.path) / "agent.lock"
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        self._instance_lock_file = os.fdopen(fd, "r+b")
        try:
            if os.name == "posix":
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            else:
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError:
            self._instance_lock_file.close()
            self._instance_lock_file = None
            raise RuntimeError("another agent instance owns this spool") from None
        self.state.load()
        token = os.environ.get("NETAGENT_AGENT_TOKEN")
        if token:
            self.state.data["agent_token"] = token
        if os.environ.get("NETAGENT_AGENT_ID"):
            self.state.data["agent_id"] = os.environ["NETAGENT_AGENT_ID"]

    def _start_workers(self):
        if self._workers:
            return
        self._acquire_instance()
        spool = self._ensure_spool()
        spool.recover_interrupted(self.state.agent_id or "")
        for index in range(self.max_workers):
            worker = threading.Thread(target=self._task_worker, args=(self._task_queue, False),
                                      name=f"endpoint-task-{index}", daemon=True)
            self._workers.append(worker)
        self._workers.append(threading.Thread(target=self._task_worker, args=(self._control_queue, True),
                                             name="endpoint-cancellation", daemon=True))
        for lane in self._delivery_locks:
            self._workers.append(threading.Thread(target=self._delivery_worker, args=(lane,),
                                                 name=f"endpoint-{lane}", daemon=True))
        if self._periodic:
            for name, target in [
                ("heartbeat", self._heartbeat_worker),
                ("inventory", self._inventory_worker),
                ("traffic", self._traffic_worker),
            ]:
                if name != "traffic" or self.enable_traffic:
                    self._workers.append(threading.Thread(target=target, name=f"endpoint-{name}", daemon=True))
        self._workers.append(threading.Thread(target=self._metrics_collection_worker,
                                             name="endpoint-native-metrics", daemon=True))
        for worker in self._workers:
            worker.start()

    def _task_worker(self, work_queue, control):
        while not self._stop.is_set() or not work_queue.empty():
            try:
                message = work_queue.get(timeout=0.2)
            except queue.Empty:
                continue
            try:
                self._execute_task_message(message, journaled=True)
            except Exception as exc:
                # Execution is journaled. A disk failure must never trigger a
                # repeat execution, nor silently kill the worker.
                print(f"task persistence failed: {type(exc).__name__}", file=sys.stderr)
                self._stop.set()
            finally:
                if not control:
                    self._slots.release()
                    self._poll_wake.set()
                work_queue.task_done()

    def _delivery_worker(self, lane):
        while not self._stop.is_set():
            try:
                self.deliver_results(lane)
            except (sqlite3.Error, OSError) as exc:
                print(f"result spool unavailable: {type(exc).__name__}", file=sys.stderr)
            self._stop.wait(1)

    def _metrics_collection_worker(self):
        pending = None
        while not self._stop.is_set():
            requested = self._metrics_wake.wait(0.5)
            self._metrics_wake.clear()
            if self._stop.is_set() or not (self.enable_metrics and self._metrics_supported):
                continue
            if pending is None and not requested and not (self._periodic and self.telemetry.due_categories()):
                continue
            try:
                if not self._ensure_spool().has_metrics_capacity():
                    if not self._stop.wait(min(self.metrics_interval, 30)):
                        LOG.warning("metric collection paused; local spool is full")
                    continue
                if pending is None:
                    pending = self.telemetry.collect_due()
                if pending:
                    self._ensure_spool().put_metric_batches(self.state.agent_id, pending,
                                                           max_payload_bytes=self.max_metric_payload_bytes)
                pending = None
            except (OSError, ValueError, TypeError, RuntimeError, sqlite3.Error) as exc:
                # Retain one rejected snapshot in memory while its admission
                # conditions recover. The durable queue is never overwritten.
                LOG.warning("metric collection deferred category=%s error=%s", type(exc).__name__, exc)
                self._stop.wait(min(self.metrics_interval, 30))

    def deliver_results(self, lane=None):
        if lane is None:
            for name in self._delivery_locks:
                self.deliver_results(name)
            return
        if time.monotonic() < self._delivery_hold[lane]:
            return
        lock = self._delivery_locks[lane]
        if not lock.acquire(blocking=False):
            return
        try:
            spool = self._ensure_spool()
            is_metrics = lane == "metrics"
            rows = spool.due_metrics(self.state.agent_id or "") if is_metrics else spool.due(self.state.agent_id or "", limit=2, lane=lane)
            for row in rows:
                if self._stop.is_set() and self._periodic:
                    break
                path = "/api/agent/v1/metrics" if is_metrics else f"/api/agent/v1/tasks/{row['task_id']}/result"
                try:
                    response = self.api().request("POST", path, payload=json.loads(row["payload_json"]))
                    acknowledge = spool.acknowledge_metrics if is_metrics else spool.acknowledge
                    if not acknowledge(row, response):
                        raise ApiError(0, category="invalid_acknowledgment")
                    LOG.debug("delivery lane=%s queue_age_ms=%.1f retries=%s", lane,
                              (time.time() - row["created_epoch"]) * 1000, row["retry_count"])
                except (ApiError, OSError, ValueError) as exc:
                    defer = spool.failed_metrics_delivery if is_metrics else spool.failed_delivery
                    attempt, delay = defer(row["delivery_id" if is_metrics else "result_id"], exc, self.retry_max_delay)
                    LOG.warning("delivery lane=%s category=%s status=%s retry_attempt=%s retry_delay_s=%s",
                                lane, getattr(exc, "category", type(exc).__name__), getattr(exc, "status", None),
                                attempt, round(delay, 2) if delay is not None else "blocked")
                    if getattr(exc, "retry_after", 0):
                        self._delivery_hold[lane] = time.monotonic() + exc.retry_after
                        break
        finally:
            lock.release()

    def shutdown(self, timeout=30.0):
        if self.spool is None and not self._workers and self._instance_lock_file is None:
            return
        self._stop.set()
        for event in (self._metrics_wake, self._inventory_wake, self._traffic_wake, self._poll_wake):
            event.set()
        deadline = time.monotonic() + timeout
        for session_id in self.console.session_ids():
            self.console.terminate(session_id)
        for worker in self._workers:
            worker.join(timeout=max(0, deadline - time.monotonic()))
        for session_id in self.console.session_ids():
            self.console.terminate(session_id)
        if not any(worker.is_alive() for worker in self._workers):
            if self.spool:
                self.spool.close()
                self.spool = None
            self._workers.clear()
            if self._instance_lock_file:
                self._instance_lock_file.close()
                self._instance_lock_file = None

    # -- capabilities ----------------------------------------------------------

    def capabilities(self) -> list[str]:
        caps = [*DIAGNOSTIC_CAPABILITIES, "task_signing_v2"]
        if self.enable_metrics:
            caps.append("metrics")
        if self.allow_admin_exec:
            caps.append("admin_exec")
        if self.allow_admin_console:
            caps.append("console")
        if self.enable_traffic:
            caps.append("traffic")
        if self.allow_screenshot:
            caps.append("screenshot")
        return caps

    # -- http ------------------------------------------------------------------

    def api(self) -> ApiClient:
        if self.client is None:
            if self.server_url is None:
                raise SystemExit("server URL unknown; use --server-url or enroll first")
            if self.server_url.lower().startswith("http://") and not self.allow_insecure_http:
                print(
                    "توجه: آدرس سرور http:// است؛ ارتباط رمزنگاری‌شده نیست. برای "
                    "تست محلی --allow-insecure-http را صریحاً بدهید؛ در تولید از "
                    "https با گواهی معتبر استفاده کنید.",
                    file=sys.stderr,
                )
                raise SystemExit(2)
            self.client = ApiClient(self.server_url, self.state.agent_token,
                                    ca_bundle=os.environ.get("NETAGENT_CA_BUNDLE"), timeout=self.http_timeout)
        else:
            # credential may have just been granted by self-registration:
            # keep the cached connection's token in step with the state file
            self.client.agent_token = self.state.agent_token
        return self.client

    # -- enrollment ------------------------------------------------------------

    def enroll(self, enrollment_token: str) -> None:
        client = self.api()
        hostname = platform.node() or None
        response = client.request("POST", "/api/agent/v1/enroll", auth=False, payload={
            "enrollment_token": enrollment_token,
            "hostname": hostname,
            "platform": collect_platform(),
            "agent_version": AGENT_VERSION,
            "capabilities": self.capabilities(),
            "claimed_ips": self._quick_ips(),
        })
        self.state.data.update({
            "server_url": self.server_url,
            "agent_id": response["agent_id"],
            "agent_token": response["agent_token"],
            "enrolled_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "executed_task_ids": [],
            "seen_envelope_nonces": [],
        })
        self.state.save()
        print(f"ثبت‌نام موفق: agent_id={response['agent_id']}")
        print("اعتبارنامه در فایل وضعیت ذخیره شد؛ مقدار توکن دوباره نمایش داده نمی‌شود.")

    def _quick_ips(self) -> list[str]:
        ifaces, _ = collect_interfaces()
        ips = []
        for iface in ifaces:
            ips.extend((iface.get("ipv4") or []) + (iface.get("ipv6") or []))
        return ips[:20]

    # -- automatic registration with administrator approval -------------------

    def self_register(self) -> str:
        """Introduce this endpoint to the core WITHOUT any manual token.

        The server stores the request as PENDING_APPROVAL; an administrator
        must approve it from the dashboard before any credential is issued.
        The local identity key never leaves this file except through the TLS
        channel during claim polls. Returns the request_id."""
        ifaces, _ = collect_interfaces()
        mac = next((i.get("mac") for i in ifaces
                    if i.get("mac") and i.get("classification") != "loopback"), None)
        gateway = next((i.get("gateway") for i in ifaces if i.get("gateway")), None)
        request_id = self.state.data.get("auto_request_id")
        identity_key = self.state.data.get("auto_identity_key")
        if not request_id or not identity_key:
            request_id = request_id or uuid.uuid4().hex
            identity_key = identity_key or secrets.token_hex(32)
            self.state.data.update(server_url=self.server_url, auto_request_id=request_id,
                                   auto_identity_key=identity_key, auto_registered_at=None)
            self.state.save()
        identity_key_hash = hashlib.sha256(identity_key.encode("utf-8")).hexdigest()
        response = self.api().request("POST", "/api/agent/v1/register", auth=False, payload={
            "request_id": request_id,
            "identity_key_hash": identity_key_hash,
            "hostname": platform.node() or None,
            "platform": collect_platform(),
            "agent_version": AGENT_VERSION,
            "claimed_ips": [ip for iface in ifaces for ip in (iface.get("ipv4") or []) + (iface.get("ipv6") or [])][:20],
            "mac": mac,
            "gateway": gateway,
        })
        stored_id = response.get("request_id")
        if not isinstance(stored_id, str) or not re.fullmatch(r"[a-fA-F0-9]{16,64}", stored_id):
            raise ApiError(200, category="invalid_registration_response", retryable=True)
        self.state.data.update({
            "server_url": self.server_url,
            "auto_request_id": stored_id,
            "auto_identity_key": identity_key,
            "auto_registered_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        })
        self.state.save()
        return stored_id

    def poll_registration(self) -> int | None:
        """Ask the core for the registration decision.

        Returns None when still pending/unknown (keep the loop running), 0
        when enrollment is complete, 2 when the agent must stop (rejected or
        credential already consumed elsewhere)."""
        if not self.state.data.get("auto_registered_at") or not all(
            self.state.data.get(key) for key in ("auto_request_id", "auto_identity_key")
        ):
            self.self_register()
        request_id = self.state.data["auto_request_id"]
        identity_key = self.state.data["auto_identity_key"]
        prepared = self.state.data.get("auto_prepared_token")
        if not prepared:
            prepared = "agt_" + secrets.token_urlsafe(32)
            self.state.data["auto_prepared_token"] = prepared
            self.state.save()
        try:
            response = self.api().request(
                "POST", f"/api/agent/v1/register/{request_id}/claim", auth=False,
                payload={"identity_key": identity_key,
                         "credential_hash": hashlib.sha256(prepared.encode("utf-8")).hexdigest()},
            )
        except ApiError as exc:
            if exc.status == 404:
                self.state.data["auto_registered_at"] = None
                self.state.save()
                return None
            raise
        status = response.get("status")
        if status == "APPROVED" or (status == "ENROLLED" and response.get("credential_prepared") is True):
            token = prepared if response.get("credential_prepared") is True else response.get("agent_token")
            if not isinstance(token, str) or not token or not isinstance(response.get("agent_id"), str) or not response["agent_id"]:
                raise ApiError(200, category="invalid_claim_response", retryable=True)
            self.state.data.pop("auto_prepared_token", None)
            self.state.data.update({
                "agent_id": response["agent_id"],
                "agent_token": token,
                "enrolled_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "executed_task_ids": [],
                "seen_envelope_nonces": [],
                "auto_pending_notice_shown": None,
            })
            self.state.save()
            print(f"ثبت‌نام تأیید و تکمیل شد: agent_id={response['agent_id']}")
            print("اعتبارنامه در فایل وضعیت ذخیره شد؛ مقدار توکن دوباره نمایش داده نمی‌شود.")
            return 0
        if status == "PENDING_APPROVAL":
            if not self.state.data.get("auto_pending_notice_shown"):
                print("درخواست ثبت‌نام ارسال شد؛ در انتظار تأیید مدیر شبکه از داشبورد…")
                self.state.data["auto_pending_notice_shown"] = True
                self.state.save()
            return None
        if status == "REJECTED":
            print("درخواست ثبت‌نام رد شد؛ جزئیات در داشبورد مدیر.", file=sys.stderr)
            return 2
        if status == "EXPIRED":
            self.state.data["auto_registered_at"] = None
            self.state.save()
            return None
        if status == "ENROLLED":
            print("این درخواست قبلاً تکمیل شده اما اعتبارنامه محلی موجود نیست؛ ",
                  "برای ثبت‌نام مجدد، عامل قدیمی را در سرور Revoke کنید.",
                  file=sys.stderr)
            return 2
        raise ApiError(200, category="invalid_claim_status", retryable=True)

    # -- loop steps ------------------------------------------------------------

    def heartbeat(self) -> dict:
        body = {
            "claimed_ips": self._quick_ips(),
            "agent_version": AGENT_VERSION,
            "hostname": platform.node() or None,
            "platform": collect_platform(),
            "capabilities": self.capabilities(),
        }
        response = self.api().request("POST", "/api/agent/v1/heartbeat", payload=body)
        self.last_heartbeat = time.time()
        self._metrics_supported = response.get("metrics_enabled") is True
        interval = response.get("metrics_interval_seconds")
        if isinstance(interval, int) and 5 <= interval <= 86400:
            self.metrics_interval = interval
        payload_limit = response.get("max_metric_payload_bytes")
        if isinstance(payload_limit, int) and 4096 <= payload_limit <= 4 * 1024 * 1024:
            self.max_metric_payload_bytes = payload_limit
        try:
            self.telemetry.update_policy(
                metric_intervals=response.get("metric_intervals"),
                metric_items=response.get("metric_items"),
                monitored_services=response.get("monitored_services"),
                default_interval=self.metrics_interval,
            )
        except (ValueError, TypeError) as exc:
            raise ApiError(0, "invalid metric collection policy") from exc
        policy = {key: response[key] for key in ("metric_items", "metric_intervals", "monitored_services") if key in response}
        self._snapshot_receipts = response.get("snapshot_receipts") is True
        self._traffic_allowed = response.get("traffic_enabled") is not False
        persisted = {"metrics_supported": self._metrics_supported, "metric_policy": policy,
                     "snapshot_receipts": self._snapshot_receipts, "traffic_allowed": self._traffic_allowed}
        if any(self.state.data.get(key) != value for key, value in persisted.items()):
            self.state.data.update(persisted)
            self.state.save()
        limit = response.get("max_task_result_bytes")
        if isinstance(limit, int) and 4096 <= limit <= 4 * 1024 * 1024:
            self.max_task_result_bytes = min(limit, 256 * 1024)
        screenshot_limit = response.get("screenshot_max_bytes")
        if isinstance(screenshot_limit, int) and screenshot_limit >= 64 * 1024:
            self.max_screenshot_bytes = min(screenshot_limit, self._screenshot_local_limit)
        if response.get("agent_status") == "revoked":
            raise ApiError(403)
        self._signing_protocol_known = "task_signing_key_id" in response
        return response

    def _refresh_signing_key(self, heartbeat):
        if not (self.allow_admin_exec or self.allow_admin_console or self.allow_screenshot):
            return
        key_id = heartbeat.get("task_signing_key_id")
        if heartbeat.get("task_signing_protocol") != 2 or (self._signing_protocol_known and not key_id):
            self.signing_key_id, self.signing_key = None, ""
            return
        if self.signing_key and key_id == self.signing_key_id:
            return
        try:
            credential = self.api().request("GET", "/api/agent/v1/signing-key")
            key = credential.get("key", "")
            received_id = credential.get("key_id", "")
            if (credential.get("agent_id") != self.state.agent_id or credential.get("protocol_version") != 2
                    or not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{64}", key)
                    or not isinstance(received_id, str) or not re.fullmatch(r"[0-9a-f]{16}", received_id)):
                raise ApiError(200, category="invalid_signing_credential", retryable=True)
            self.signing_key_id, self.signing_key = received_id, key
            self._poll_wake.set()
        except ApiError as exc:
            if key_id != self.signing_key_id:
                self.signing_key_id, self.signing_key = None, ""
            LOG.warning("signing credential unavailable category=%s status=%s", exc.category, exc.status)

    def _heartbeat_step(self):
        heartbeat = self.heartbeat()
        interval = heartbeat.get("heartbeat_interval_seconds")
        if isinstance(interval, (int, float)) and 5 <= interval <= 3600:
            self.heartbeat_interval = float(interval)
        interval = heartbeat.get("inventory_interval_seconds")
        if isinstance(interval, (int, float)) and 30 <= interval <= 86400:
            self.inventory_interval = float(interval)
        if heartbeat.get("inventory_due") and not self.last_inventory:
            self._inventory_wake.set()
        self._refresh_signing_key(heartbeat)

    def _heartbeat_worker(self):
        self._run_activity("heartbeat", self._heartbeat_step,
                           lambda: self.heartbeat_interval * random.uniform(0.95, 1.05))

    def _inventory_worker(self):
        self._snapshot_worker("inventory", self._inventory_payload, lambda: self.inventory_interval,
                              self._inventory_wake)

    def _traffic_worker(self):
        self._snapshot_worker("traffic", self._traffic_payload,
                              lambda: self.heartbeat_interval * random.uniform(0.95, 1.05), self._traffic_wake)

    def _snapshot_worker(self, kind, collect, interval, wake):
        spool = self._ensure_spool()
        next_capture = 0.0
        pending = None
        while not self._stop.is_set():
            if kind == "traffic" and not self._traffic_allowed:
                self._stop.wait(1)
                continue
            try:
                if time.monotonic() >= next_capture:
                    next_capture = time.monotonic() + interval()
                    if spool.has_snapshot_capacity(kind):
                        if pending is None:
                            pending = collect()
                        if pending is not None:
                            spool.put_snapshot(self.state.agent_id, kind, pending)
                            pending = None
                    else:
                        LOG.warning("telemetry collection paused lane=%s reason=spool_full", kind)
                if self._snapshot_receipts is not None:
                    self._send_snapshot(kind, spool)
            except (OSError, ValueError, TypeError, RuntimeError, sqlite3.Error) as exc:
                LOG.warning("telemetry snapshot deferred lane=%s category=%s", kind, type(exc).__name__)
            wake.wait(1)
            wake.clear()

    def _send_snapshot(self, kind, spool):
        row = spool.due_snapshot(self.state.agent_id, kind)
        if row is None:
            return
        legacy = not self._snapshot_receipts
        try:
            response = self.api().request("POST", f"/api/agent/v1/{kind}", payload=json.loads(row["payload_json"]))
            if not spool.acknowledge_snapshot(row, response, legacy=legacy):
                raise ApiError(0, category="invalid_acknowledgment")
            if kind == "inventory":
                self.last_inventory = time.time()
        except ApiError as exc:
            if legacy:
                exc = ApiError(exc.status, category="legacy_snapshot_delivery_unconfirmed", retryable=False)
            attempt, delay = spool.failed_snapshot_delivery(row["delivery_id"], exc, self.retry_max_delay)
            LOG.warning("delivery lane=%s category=%s status=%s retry_attempt=%s retry_delay_s=%s",
                        kind, exc.category, exc.status, attempt, round(delay, 2) if delay is not None else "blocked")

    def _run_activity(self, name, operation, interval):
        attempt = 0
        while not self._stop.is_set():
            try:
                operation()
                attempt = 0
                delay = interval()
            except ApiError as exc:
                if name == "heartbeat" and exc.status in (401, 403):
                    LOG.error("heartbeat credential rejected status=%s", exc.status)
                    self._exit_code = 2
                    self._stop.set()
                    self._poll_wake.set()
                    return
                attempt += 1
                delay = self._delay_for(name, exc, attempt)
            except (OSError, ValueError, sqlite3.Error) as exc:
                LOG.warning("activity=%s category=%s", name, type(exc).__name__)
                delay = max(5, interval())
            self._stop.wait(delay)

    def _delay_for(self, activity, error, attempt):
        delay = (retry_delay(attempt, self.retry_max_delay, error.retry_after)
                 if error.retryable else self.retry_max_delay)
        LOG.warning("activity=%s category=%s status=%s retry_attempt=%s retry_delay_s=%.2f",
                    activity, error.category, error.status or "-", attempt, delay)
        return delay

    def _inventory_payload(self):
        payload = collect_inventory()
        payload["monitored_services"] = list(self.telemetry.local_services)
        self.last_inventory_payload = payload
        return payload

    def push_inventory(self) -> None:
        self.api().request("POST", "/api/agent/v1/inventory", payload=self._inventory_payload())
        self.last_inventory = time.time()

    @staticmethod
    def _traffic_payload():
        sample = collect_traffic()
        if sample.get("interfaces") or sample.get("connections"):
            return {"collected_at_epoch": round(time.time(), 3), "interfaces": sample["interfaces"],
                    "connections": sample["connections"]}
        return None

    def push_traffic(self) -> None:
        if self.enable_traffic and self._traffic_allowed:
            sample = self._traffic_payload()
            if sample:
                self.api().request("POST", "/api/agent/v1/traffic", payload=sample)

    def push_metrics(self, samples: list[dict] | None = None) -> dict | None:
        """Enqueue telemetry durably; the existing delivery worker retries it."""
        if not self.state.agent_id or not self.state.agent_token:
            return None
        try:
            spool = self._ensure_spool()
            if not spool.has_metrics_capacity():
                raise RuntimeError("telemetry collection paused: spool is full")
            if samples is None:
                if collect_system_metrics is not _DEFAULT_COLLECT_SYSTEM_METRICS:
                    samples = collect_system_metrics()
                else:
                    samples = self.telemetry.collect_due(force=True)
            if not samples:
                return None
            identifiers = spool.put_metric_batches(self.state.agent_id, samples, max_payload_bytes=self.max_metric_payload_bytes)
            return {"queued": len(samples), "delivery_id": identifiers[-1], "delivery_ids": identifiers}
        except (OSError, ValueError, TypeError, RuntimeError, sqlite3.Error) as exc:
            print(f"metrics collector: {exc}", file=sys.stderr)
        return None

    def _queue_due_metrics(self):
        if not (self.enable_metrics and self._metrics_supported):
            return
        if collect_system_metrics is not _DEFAULT_COLLECT_SYSTEM_METRICS:
            if time.time() - self.last_metrics >= self.metrics_interval:
                self.push_metrics()
                self.last_metrics = time.time()
            return
        if self.telemetry.due_categories():
            self._metrics_wake.set()

    def poll_and_execute_task(self) -> bool:
        spool = self._ensure_spool()
        if self._stop.is_set() or not spool.has_capacity(NORMAL_RESULT_RESERVATION_BYTES, control=True):
            return False
        normal_slot = spool.has_capacity(NORMAL_RESULT_RESERVATION_BYTES) and self._slots.acquire(blocking=False)
        self._waiting_on_tasks = not normal_slot
        if not normal_slot and self._control_queue.full():
            return False
        try:
            self._poll_id = self._poll_id or uuid.uuid4().hex
            query = ["poll_id=" + self._poll_id]
            if self._regular_claims >= 7 and normal_slot:
                query.append("prefer_diagnostic=true")
            query.append("signing_key_id=" + (self.signing_key_id or "none"))
            screenshot_space = self.allow_screenshot and normal_slot and spool.has_screenshot_capacity()
            if self.allow_screenshot and not screenshot_space:
                query.append("accept_screenshot=false")
            if not normal_slot:
                query.append("control_only=true")
            response = self.api().request("GET", "/api/agent/v1/tasks/next?" + "&".join(query))
            message = response.get("task")
            if not message:
                self._poll_id = None
                return False
            task_id = message.get("task_id") if isinstance(message, dict) else None
            if not isinstance(task_id, str) or not task_id:
                raise ApiError(200, category="invalid_task_response", retryable=True)
            control = message.get("type") == "console_terminate"
            screenshot = message.get("type") == "screen_capture"
            reserve = RESULT_RESERVATION_BYTES if screenshot and screenshot_space else NORMAL_RESULT_RESERVATION_BYTES
            if not self._journal_task(message, reserve=reserve, control=control or not normal_slot):
                self._poll_id = None
                return False
            self._poll_id = None
            if control and not self._control_queue.full():
                self._control_queue.put_nowait(message)
                return True
            if not normal_slot or (screenshot and self.allow_screenshot and not screenshot_space):
                reason = "screenshot spool is at capacity" if screenshot else "Agent control queue is full or legacy server ignored control_only"
                self._submit_result(task_id, False, None, reason)
                return True
            self._task_queue.put_nowait(message)
            self._regular_claims = (self._regular_claims + 1) % 8
            normal_slot = False
            return True
        finally:
            if normal_slot:
                self._slots.release()

    # -- task execution ---------------------------------------------------------

    @staticmethod
    def _task_expiry(message, now):
        expires = (message.get("envelope") or {}).get("expires_epoch")
        if isinstance(expires, (int, float)):
            return expires
        if message.get("expires_at"):
            try:
                return datetime.fromisoformat(message["expires_at"]).timestamp()
            except (ValueError, TypeError, OSError):
                return now - 1
        return None

    def _journal_task(self, message, *, reserve=RESULT_RESERVATION_BYTES, control=False):
        task_id = str(message.get("task_id") or "unknown")
        with self._execution_lock:
            if task_id in self.state.data.get("executed_task_ids", []):
                return False
            return self._ensure_spool().begin(task_id, self.state.agent_id or "",
                                              self._task_expiry(message, time.time()), reserve=reserve, control=control)

    def _execute_task_message(self, message: dict, *, journaled=False) -> None:
        task_id = message.get("task_id") or "unknown"
        ttype = message.get("type", "")
        started_epoch = time.time()
        expires_epoch = self._task_expiry(message, started_epoch)
        if not journaled and not self._journal_task(message):
            return
        if isinstance(expires_epoch, (int, float)) and started_epoch >= expires_epoch:
            self._submit_result(task_id, False, None, "task expired before local execution")
            return
        if ttype in ("admin_python_script", "console_session",
                     "console_command", "console_terminate", "screen_capture"):
            with self._execution_lock:
                ok, reason = verify_envelope(
                    message, self.signing_key, self.state.agent_id or "",
                    seen_nonces=self.state.data.setdefault("seen_envelope_nonces", []),
                )
            if not ok:
                self._submit_result(task_id, False, None,
                                    f"signature verification failed: {reason}")
                return
            if ttype == "admin_python_script" and not self.allow_admin_exec:
                self._submit_result(task_id, False, None,
                                    "admin execution disabled locally (--allow-admin-exec)")
                return
            if ttype.startswith("console") and not self.allow_admin_console:
                self._submit_result(task_id, False, None,
                                    "console disabled locally (--allow-admin-console)")
                return
            if ttype == "screen_capture" and not self.allow_screenshot:
                self._submit_result(task_id, False, None,
                                    "screen capture disabled locally (--allow-screenshot)")
                return

        result, ok = self._dispatch_by_type(ttype, message.get("params") or {},
                                            message.get("timeout_seconds"))
        screenshot = ttype == "screen_capture" and ok
        self._submit_result(task_id, ok, result, None if ok else (result or {}).get("error"),
                            started_epoch=started_epoch,
                            max_output_bytes=RESULT_RESERVATION_BYTES - 4096 if screenshot else self.max_task_result_bytes,
                            lane="screenshots" if screenshot else "results")
        LOG.debug("task type=%s duration_ms=%.1f ok=%s", ttype, (time.time() - started_epoch) * 1000, ok)

    def _dispatch_by_type(self, ttype: str, params: dict, timeout_seconds) -> tuple[dict, bool]:
        try:
            if ttype == "inventory_collection":
                return collect_inventory(), True
            if ttype == "network_configuration":
                ifaces, err = collect_interfaces()
                return ({"ok": bool(ifaces), "interfaces": ifaces,
                         "error": err}, bool(ifaces))
            if ttype == "service_inventory":
                result = collect_listening_ports()
                return result, bool(result.get("ok"))
            if ttype == "approved_network_diagnostic":
                result = collect_arp_cache()
                return result, bool(result.get("ok"))
            if ttype == "connectivity_diagnostic":
                result = run_connectivity_diagnostic(params)
                return result, bool(result.get("ok"))
            if ttype == "admin_python_script":
                result = run_admin_script(params, timeout_seconds, stdout_limit=self.admin_stdout_limit,
                                          stderr_limit=self.admin_stderr_limit, total_limit=self.admin_output_limit)
                return result, bool(result.get("ok"))
            if ttype == "screen_capture":
                limit = params.get("max_image_bytes")
                max_bytes = min(limit, self.max_screenshot_bytes) if isinstance(limit, int) and limit > 0 else self.max_screenshot_bytes
                result = capture_screen(params, timeout_seconds, max_bytes=max_bytes)
                return result, bool(result.get("ok"))
            if ttype == "console_session":
                try:
                    idle = float(params.get("idle_timeout_seconds") or 300.0)
                except (TypeError, ValueError):
                    idle = 300.0
                expiry = params.get("session_expiry_epoch")
                remaining = expiry - time.time() if isinstance(expiry, (int, float)) else None
                if remaining is not None and remaining <= 0:
                    return {"ok": False, "error": "console session expired before startup"}, False
                result = self.console.start(str(params.get("session_id")), idle, remaining)
                return result, bool(result.get("ok"))
            if ttype == "console_command":
                result = self.console.execute(
                    str(params.get("session_id")),
                    str(params.get("code") or ""),
                    float(params.get("timeout_seconds") or 30),
                )
                return result, bool(result.get("ok"))
            if ttype == "console_terminate":
                session_id = str(params.get("session_id"))
                if params.get("mode") == "cancel":
                    result = self.console.terminate(session_id)
                    result["cancelled_command"] = params.get("command_id")
                else:
                    result = self.console.terminate(session_id)
                return result, True
            return {"ok": False, "error": f"unsupported task type: {ttype!r}"}, False
        except Exception as exc:  # a failing task must never kill the loop
            return {"ok": False, "error": f"{exc.__class__.__name__}: {exc}"[:300]}, False

    def _submit_result(self, task_id: str, ok: bool, result: dict | None,
                       error: str | None, started_epoch: float | None = None,
                       max_output_bytes: int = 256 * 1024, lane: str = "results") -> None:
        body = {
            "ok": bool(ok),
            "result": result or {},
            "error": error,
            "duration_ms": round((time.time() - (started_epoch or time.time())) * 1000, 1),
            "started_at_epoch": started_epoch,
            "finished_at_epoch": time.time(),
        }
        self._ensure_spool().put(task_id, self.state.agent_id or "", body, max_output_bytes=max_output_bytes, lane=lane)

    # -- main loop ---------------------------------------------------------------

    def run(self, once: bool = False) -> int:
        previous_term = None
        if threading.current_thread() is threading.main_thread():
            previous_term = signal.signal(signal.SIGTERM, lambda *_: self._stop.set())
        try:
            return self._run_loop(once)
        except KeyboardInterrupt:
            return 0
        except SystemExit as exc:
            if isinstance(exc.code, str):
                LOG.error("%s", exc.code)
            return 2
        except (OSError, ValueError, RuntimeError) as exc:
            LOG.error("agent stopped category=%s", type(exc).__name__)
            return 2
        finally:
            self.shutdown()
            if previous_term is not None:
                signal.signal(signal.SIGTERM, previous_term)

    def _run_loop(self, once: bool = False) -> int:
        self._acquire_instance()
        self.api()
        attempt = 0
        if not self.state.agent_id or not self.state.agent_token:
            print("عامل ثبت‌نام نشده است؛ معرفی خودکار به مرکز انجام می‌شود…", flush=True)
        while not self._stop.is_set() and not (self.state.agent_id and self.state.agent_token):
            try:
                outcome = self.poll_registration()
                if outcome == 2:
                    return 2
                if outcome == 0:
                    break
                if once:
                    return 0
                attempt = 0
                delay = max(10.0, self.poll_interval * 4) * random.uniform(0.9, 1.1)
            except ApiError as exc:
                if once or not exc.retryable:
                    LOG.error("registration stopped category=%s status=%s", exc.category, exc.status)
                    return 2
                attempt += 1
                delay = self._delay_for("registration", exc, attempt)
            self._stop.wait(delay)
        if self._stop.is_set():
            return self._exit_code
        self._periodic = not once
        self._start_workers()
        if once:
            try:
                self._heartbeat_step()
                self.push_inventory()
                self.push_traffic()
                if self.enable_metrics and self._metrics_supported:
                    self.push_metrics()
                self.poll_and_execute_task()
                self._task_queue.join()
                self._control_queue.join()
                self.deliver_results()
            except ApiError as exc:
                LOG.error("agent request failed category=%s status=%s", exc.category, exc.status)
                return 2
            return 0
        idle = attempt = 0
        while not self._stop.is_set():
            self._poll_wake.clear()
            try:
                claimed = self.poll_and_execute_task()
                attempt = 0
                idle = 0 if claimed else min(idle + 1, 4)
                maximum = max(self.poll_interval, min(2 * self.poll_interval, 12))
                delay = min(maximum, self.poll_interval * (1 + idle / 4) if idle else 1.0)
                if self._waiting_on_tasks:
                    delay = min(delay, 2.0)
                delay *= random.uniform(0.8, 1.0)
            except ApiError as exc:
                if exc.status in (401, 403):
                    LOG.error("task polling credential rejected status=%s", exc.status)
                    return 2
                attempt += 1
                delay = self._delay_for("task_poll", exc, attempt)
                # Local work becoming available cannot bypass Retry-After.
                self._stop.wait(delay)
                continue
            self._poll_wake.wait(delay)
        return self._exit_code


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="endpoint_agent",
        description="عامل نقطه‌پایان سبک برای پایش و مدیریت مجاز (ویندوز/لینوکس)",
    )
    parser.add_argument("--server-url", default=None,
                        help="آدرس مرکز مثل https://core.example:8000")
    parser.add_argument("--state-file", default=None,
                        help=f"مسیر فایل وضعیت (پیش‌فرض {STATE_DEFAULT})")
    sub = parser.add_subparsers(dest="command")

    enroll = sub.add_parser("enroll", help="ثبت‌نام با توکن یک‌بارمصرف")
    enroll.add_argument("--enrollment-token", default=None)
    enroll.add_argument("--server-url", default=None)
    enroll.add_argument("--state-file", default=None)
    enroll.add_argument("--allow-insecure-http", action="store_true",
                        help="فقط تست محلی: اجازه‌ی http بدون رمزنگاری")

    run = sub.add_parser("run", help="اجرای دوره‌ای: ضربان + inventory + تسک‌ها")
    run.add_argument("--server-url", default=argparse.SUPPRESS)
    run.add_argument("--state-file", default=argparse.SUPPRESS)
    run.add_argument("--heartbeat-interval", type=int, default=30)
    run.add_argument("--inventory-interval", type=int, default=300)
    run.add_argument("--metrics-interval", type=int, default=60,
                     help="دوره متریک در ثانیه؛ تنظیم مرکز هنگام heartbeat اعمال می‌شود")
    run.add_argument("--disable-metrics", action="store_true",
                     help="جمع‌آوری خودکار متریک محلی را غیرفعال کن")
    run.add_argument("--services", default=None,
                     help="فهرست سرویس‌های مجاز سیستمی با کاما برای پایش وضعیت (مثلاً ssh,nginx)")
    run.add_argument("--poll-interval", type=float, default=5.0)
    run.add_argument("--http-timeout", type=float, default=15.0)
    run.add_argument("--retry-max-delay", type=float, default=300.0)
    run.add_argument("--screenshot-max-bytes", type=int, default=MAX_SCREENSHOT_BYTES)
    run.add_argument("--task-workers", type=int, default=1, choices=range(1, 5),
                     help="تعداد worker اجرای تسک؛ پیش‌فرض یک، حداکثر چهار")
    run.add_argument("--once", action="store_true", help="فقط یک دور اجرا کن")
    run.add_argument("--allow-admin-exec", action="store_true",
                     help="اجازه‌ی اجرای اسکریپت پایتون مدیریتی امضاشده (پیش‌فرض: خاموش)")
    run.add_argument("--admin-stdout-limit", type=_admin_output_limit, default=ADMIN_SCRIPT_STREAM_BYTES,
                     help="سقف بایت stdout اسکریپت مدیریتی (پیش‌فرض ۶۴ کیبی‌بایت)")
    run.add_argument("--admin-stderr-limit", type=_admin_output_limit, default=ADMIN_SCRIPT_STREAM_BYTES,
                     help="سقف بایت stderr اسکریپت مدیریتی (پیش‌فرض ۶۴ کیبی‌بایت)")
    run.add_argument("--admin-output-limit", type=_admin_output_limit, default=ADMIN_SCRIPT_TOTAL_BYTES,
                     help="سقف مجموع بایت خروجی اسکریپت مدیریتی (پیش‌فرض ۱۲۸ کیبی‌بایت)")
    run.add_argument("--allow-admin-console", action="store_true",
                     help="اجازه‌ی ترمینال پایتون تعاملی مدیریتی (پیش‌فرض: خاموش)")
    run.add_argument("--allow-insecure-http", action="store_true",
                     help="فقط تست محلی: اجازه‌ی http بدون رمزنگاری")
    run.add_argument("--enable-traffic", action="store_true",
                     help="ارسال دوره‌ای متادیتای ترافیک همین سیستم (شمارنده‌ها + اتصال‌های فعال؛ بدون payload)")
    run.add_argument("--allow-screenshot", action="store_true",
                     help="اجازه‌ی گرفتن تصویر صفحه‌ی همین سیستم فقط با درخواست امضاشده‌ی مدیر (پیش‌فرض: خاموش)")

    for name, help_text in (
        ("status", "نمایش وضعیت محلی (بدون افشای توکن)"),
        ("inventory", "جمع‌آوری inventory محلی و چاپ آن (بدون ارسال)"),
        ("version", "نمایش نسخه"),
    ):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--state-file", default=None)

    diag = sub.add_parser(
        "diagnostics",
        help="خودآزمایی محلی: وضعیت جمع‌کننده‌ها، رابط‌های شبکه و (با --ping-server) دسترسی به مرکز",
    )
    diag.add_argument("--state-file", default=None)
    diag.add_argument("--server-url", default=None)
    diag.add_argument("--ping-server", action="store_true",
                      help="همچنین یک درخواست /healthz به مرکز بفرست")

    return parser


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=os.environ.get("NETAGENT_LOG_LEVEL", "INFO").upper(),
                        format="%(asctime)s %(levelname)s %(message)s")
    parser = build_parser()
    args = parser.parse_args(argv)
    # --server-url/--state-file are top-level; subcommands may also pass them
    if not args.command:
        parser.print_help()
        return 2
    if args.command == "version":
        print(AGENT_VERSION)
        return 0
    state_path = getattr(args, "state_file", None) or args.state_file
    if args.command == "inventory":
        print(json.dumps(collect_inventory(), ensure_ascii=False, indent=2, default=str))
        return 0
    if args.command == "diagnostics":
        state = State(Path(getattr(args, "state_file", None) or STATE_DEFAULT)).load()
        report: dict[str, object] = {"agent_version": AGENT_VERSION}
        inventory = collect_inventory()
        report["platform"] = inventory.get("platform")
        report["collectors"] = inventory.get("collectors_status")
        ifaces, iface_error = collect_interfaces()
        report["interfaces"] = {
            "count": len(ifaces),
            "names": [i.get("name") for i in ifaces],
            "error": iface_error,
        }
        ports = collect_listening_ports()
        report["listening_ports"] = {
            "ok": bool(ports.get("ok")), "error": ports.get("error")}
        arp = collect_arp_cache()
        report["arp_cache"] = {"ok": bool(arp.get("ok")), "error": arp.get("error")}
        diag_telemetry = EndpointTelemetryCollector(
            services=parse_service_allowlist(os.environ.get("NETAGENT_MONITORED_SERVICES", ""))
        )
        diag_samples = diag_telemetry.collect_due(force=True)
        report["telemetry_probe"] = {
            "sample_count": len(diag_samples),
            "collector_statuses": {
                s["resource_name"]: {
                    "status": s.get("value_text"),
                    "reason": (s.get("metadata") or {}).get("reason"),
                }
                for s in diag_samples
                if s.get("metric_key") == "system.collector.status"
            },
        }
        state_file = state.path
        report["state_file"] = {
            "path": str(state_file),
            "exists": state_file.exists(),
            "credential_present": bool(state.agent_token),
        }
        server_url = getattr(args, "server_url", None) or state.data.get("server_url")
        report["server"] = {"url": server_url, "reachable": None}
        if args.ping_server and server_url:
            try:
                client = ApiClient(
                    server_url, None, ca_bundle=os.environ.get("NETAGENT_CA_BUNDLE"))
                client.request("GET", "/healthz", auth=False)
                report["server"]["reachable"] = True
            except ApiError as exc:
                report["server"] = {"url": server_url, "reachable": False,
                                    "error": str(exc)[:200]}
        print(json.dumps(report, ensure_ascii=False, indent=2, default=str))
        return 0
    if args.command == "status":
        state = State(Path(state_path or STATE_DEFAULT)).load()
        print(json.dumps({
            "server_url": state.data.get("server_url"),
            "agent_id": state.data.get("agent_id"),
            "enrolled_at": state.data.get("enrolled_at"),
            "state_file": str(state.path),
            "credential_present": bool(state.agent_token),
            "executed_tasks_remembered": len(state.data.get("executed_task_ids", [])),
            "platform": collect_platform(),
        }, ensure_ascii=False, indent=2))
        return 0

    agent = EndpointAgent(args)
    if args.command == "enroll":
        if not args.server_url:
            print("--server-url لازم است.", file=sys.stderr)
            return 2
        if not args.enrollment_token:
            print("برای ثبت‌نام بدون توکن، زیرفرمان run را اجرا کنید؛ عامل خودش را "
                  "معرفی می‌کند و مدیر شبکه از داشبورد تأیید می‌کند.", file=sys.stderr)
            return 2
        try:
            agent.enroll(args.enrollment_token)
        except ApiError as exc:
            print(f"ثبت‌نام رد شد: {exc}", file=sys.stderr)
            return 1
        return 0
    if args.command == "run":
        try:
            return agent.run(once=args.once)
        except KeyboardInterrupt:
            print("\nمتوقف شد.")
            return 0
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
