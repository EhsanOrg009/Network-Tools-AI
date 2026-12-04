"""Generic Monitoring Scheduler.

Coordinates periodic metric collection and server-side checks. Designed for
the single-process deployment model with bounded execution, overlapping job
prevention, durable scheduling state in SQLite, and injectable clock for
deterministic testing.
"""

from __future__ import annotations

import json
import ipaddress
import logging
import sqlite3
import threading
import time
import uuid
from typing import Any, Callable

from netagent.config import Settings
from netagent.database import Database
from netagent.services.metric_store import MetricStore
from netagent.services.job_control import JobCancelled, checkpoint
from netagent.services.jobs import JobManager, JobQueueFull
from netagent.scope import ToolScope

log = logging.getLogger("netagent.scheduler")


class MonitoringScheduler:
    """Interval-based scheduler for metric collection tasks and probes."""

    def __init__(
        self,
        db: Database,
        metric_store: MetricStore,
        settings: Settings,
        time_fn: Callable[[], float] | None = None,
        max_concurrent_jobs: int | None = None,
        jobs: JobManager | None = None,
    ):
        self.db = db
        self.metric_store = metric_store
        self.settings = settings
        self.time_fn = time_fn or time.time
        self.max_concurrent_jobs = max(1, int(max_concurrent_jobs or settings.monitoring_scheduler_max_jobs))
        self.jobs = jobs

        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._in_flight: set[str] = set()
        self._run_tokens: dict[str, str] = {}
        self._job_ids: dict[str, tuple[str, str]] = {}
        self._idle = threading.Event()
        self._idle.set()
        self._recovered = False
        self._handlers: dict[str, Callable[[dict[str, Any]], list[dict[str, Any]] | None]] = {}

        # Register default internal handlers
        self.register_handler("server_icmp", self._handle_icmp_probe)
        self.register_handler("synthetic", self._handle_synthetic_check)

    def register_handler(
        self, target_type: str, handler: Callable[[dict[str, Any]], list[dict[str, Any]] | None]
    ) -> None:
        """Register a collection handler for a target_type."""
        with self._lock:
            self._handlers[target_type] = handler

    def endpoint_policy(self, agent_id: str | None = None) -> dict[str, Any]:
        """Project existing Metric Item configuration into the agent's due loop.

        Native push observations need no server probe job or second schedule
        table. One OS snapshot serves related due items, while each item keeps
        its configured cadence and disabled items are excluded.
        """
        from netagent.services.endpoint_catalog import ENDPOINT_ITEMS, configured_services

        operating_system = None
        if agent_id:
            agent = self.db.get_agent(agent_id)
            family = str((agent or {}).get("platform") or "").lower()
            if "linux" in family:
                operating_system = "linux"
            elif "win" in family:
                operating_system = "windows"
        items, intervals = [], {}
        for item in self.metric_store.list_items(enabled_only=True):
            definition = ENDPOINT_ITEMS.get(item.key)
            if definition is None or item.collection_source != "agent_push":
                continue
            if operating_system and operating_system not in definition["metadata"]["os"]:
                continue
            interval = max(5, min(86400, item.interval_seconds))
            items.append({"key": item.key, "interval_seconds": interval})
            category = definition["metadata"]["category"]
            if category != "collector":
                intervals[category] = min(intervals.get(category, interval), interval)
        return {"metric_items": items, "metric_intervals": intervals,
                "monitored_services": configured_services(getattr(self.settings, "agent_monitored_services", ""))}

    # -- CRUD for durable schedules --------------------------------------------

    def _validate_schedule(self, target_type: str, target_id: str, metric_keys: list[str], interval: int) -> None:
        if target_type not in self._handlers:
            raise ValueError(f"no collector handler registered for target_type '{target_type}'")
        if not isinstance(target_id, str) or not 1 <= len(target_id) <= 100:
            raise ValueError("target_id must contain 1..100 characters")
        if not 5 <= interval <= 86400:
            raise ValueError("schedule interval must be between 5 and 86400 seconds")
        if not isinstance(metric_keys, list) or not 1 <= len(metric_keys) <= 50:
            raise ValueError("a schedule needs 1..50 metric keys")
        for key in metric_keys:
            item = self.metric_store.get_item(key)
            if item is None or not item.enabled:
                raise ValueError(f"unknown or disabled metric item: {key}")
        if target_type == "server_icmp":
            ipaddress.ip_address(target_id)
            ToolScope(self.settings, []).authorize(target_id, host_only=True)
            if not set(metric_keys) <= {"network.icmp.latency_ms", "network.icmp.packet_loss_percent"}:
                raise ValueError("the ICMP collector supports latency and packet loss only")

    def create_schedule(
        self,
        name: str,
        target_type: str,
        target_id: str,
        metric_keys: list[str],
        interval_seconds: int = 60,
        enabled: bool = True,
        schedule_id: str | None = None,
    ) -> dict[str, Any]:
        sid = schedule_id or uuid.uuid4().hex
        now = self.time_fn()
        interval = int(interval_seconds)
        self._validate_schedule(target_type, target_id, metric_keys, interval)
        if not isinstance(name, str) or not 1 <= len(name) <= 100:
            raise ValueError("schedule name must contain 1..100 characters")
        keys_json = json.dumps(list(dict.fromkeys(metric_keys)), ensure_ascii=False)
        created_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))

        with self.db.transaction():
            self.db._conn.execute(
                """
                INSERT INTO metric_schedules(
                    id, name, target_type, target_id, metric_keys_json,
                    interval_seconds, enabled, next_run_epoch, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sid, name, target_type, target_id, keys_json,
                    interval, 1 if enabled else 0, now, created_at,
                ),
            )
        return self.get_schedule(sid)  # type: ignore[return-value]

    def get_schedule(self, schedule_id: str) -> dict[str, Any] | None:
        with self.db._lock:
            row = self.db._conn.execute(
                "SELECT * FROM metric_schedules WHERE id = ?", (schedule_id,)
            ).fetchone()
        if not row:
            return None
        return self._row_to_schedule(row)

    def list_schedules(self, enabled_only: bool = False) -> list[dict[str, Any]]:
        query = "SELECT * FROM metric_schedules WHERE 1=1"
        params: list[Any] = []
        if enabled_only:
            query += " AND enabled = 1"
        query += " ORDER BY next_run_epoch ASC"
        with self.db._lock:
            rows = self.db._conn.execute(query, params).fetchall()
        return [self._row_to_schedule(r) for r in rows]

    def update_schedule(self, schedule_id: str, **kwargs) -> dict[str, Any] | None:
        sched = self.get_schedule(schedule_id)
        if not sched:
            return None
        if sched["in_flight"]:
            raise ValueError("cannot update a schedule while its collector is active")
        merged = {**sched, **kwargs}
        self._validate_schedule(merged["target_type"], merged["target_id"], merged["metric_keys"], int(merged["interval_seconds"]))
        allowed = {"name", "target_type", "target_id", "interval_seconds", "enabled", "metric_keys"}
        sets: list[str] = []
        params: list[Any] = []
        for k, v in kwargs.items():
            if k in allowed:
                if k == "metric_keys":
                    sets.append("metric_keys_json = ?")
                    params.append(json.dumps(v, ensure_ascii=False))
                elif k == "enabled":
                    sets.append("enabled = ?")
                    params.append(1 if v else 0)
                elif k == "interval_seconds":
                    sets.append("interval_seconds = ?")
                    params.append(int(v))
                else:
                    sets.append(f"{k} = ?")
                    params.append(v)
        if not sets:
            return sched
        params.append(schedule_id)
        with self.db.transaction():
            self.db._conn.execute(
                f"UPDATE metric_schedules SET {', '.join(sets)} WHERE id = ?", params
            )
        return self.get_schedule(schedule_id)

    def delete_schedule(self, schedule_id: str) -> bool:
        with self.db.transaction():
            cur = self.db._conn.execute(
                "DELETE FROM metric_schedules WHERE id = ?", (schedule_id,)
            )
        return cur.rowcount > 0

    def _row_to_schedule(self, row: sqlite3.Row) -> dict[str, Any]:
        keys = []
        if row["metric_keys_json"]:
            try:
                keys = json.loads(row["metric_keys_json"])
            except (ValueError, TypeError):
                keys = []
        return {
            "id": row["id"],
            "name": row["name"],
            "target_type": row["target_type"],
            "target_id": row["target_id"],
            "metric_keys": keys,
            "interval_seconds": int(row["interval_seconds"]),
            "enabled": bool(row["enabled"]),
            "next_run_epoch": float(row["next_run_epoch"]),
            "last_run_epoch": float(row["last_run_epoch"]) if row["last_run_epoch"] is not None else None,
            "last_run_status": row["last_run_status"],
            "last_error": row["last_error"],
            "last_job_id": row["last_job_id"],
            "retry_count": int(row["retry_count"]),
            "created_at": row["created_at"],
            "in_flight": row["id"] in self._in_flight,
        }

    # -- Execution engine ------------------------------------------------------

    def run_due_schedules(self, max_runs: int | None = None) -> int:
        """Finds and executes all schedules that are currently due.

        Returns the number of schedules dispatched/executed.
        Bounded by max_concurrent_jobs and prevents overlapping execution.
        """
        if self._stop.is_set():
            return 0
        self._reap_jobs()
        now = self.time_fn()
        limit = self.max_concurrent_jobs if max_runs is None else max(0, min(int(max_runs), self.max_concurrent_jobs))

        with self.db._lock:
            rows = self.db._conn.execute(
                """
                SELECT * FROM metric_schedules
                WHERE enabled = 1 AND next_run_epoch <= ? AND run_token IS NULL
                ORDER BY next_run_epoch ASC
                LIMIT ?
                """,
                (now, limit),
            ).fetchall()

        return sum(self._dispatch(row["id"], force=False) for row in rows)

    def run_schedule_now(self, schedule_id: str) -> bool:
        """Use the same atomic claim and capacity bound as the periodic loop."""
        if self._stop.is_set():
            return False
        self._reap_jobs()
        return self._dispatch(schedule_id, force=True)

    def _release(self, schedule_id: str, token: str) -> None:
        with self._lock:
            if self._run_tokens.get(schedule_id) != token:
                return
            self._run_tokens.pop(schedule_id, None)
            self._in_flight.discard(schedule_id)
            self._job_ids.pop(schedule_id, None)
            if not self._in_flight:
                self._idle.set()

    def _dispatch(self, schedule_id: str, *, force: bool) -> bool:
        now = self.time_fn()
        token = uuid.uuid4().hex
        with self._lock:
            if self._stop.is_set() or schedule_id in self._in_flight or len(self._in_flight) >= self.max_concurrent_jobs:
                return False
            with self.db.transaction():
                claimed = self.db._conn.execute(
                    "UPDATE metric_schedules SET run_token=?, last_run_status='queued' "
                    "WHERE id=? AND enabled=1 AND run_token IS NULL AND (? OR next_run_epoch<=?)",
                    (token, schedule_id, force, now),
                )
                if not claimed.rowcount:
                    return False
                sched = self.get_schedule(schedule_id)
            self._in_flight.add(schedule_id)
            self._run_tokens[schedule_id] = token
            self._idle.clear()
        if self.jobs is None:
            self._execute_single_schedule(sched, now, token)
            return True

        ready = threading.Event()
        registered = False
        job_id = None
        def run():
            while not ready.wait(0.02):
                checkpoint()
            if not registered:
                return None
            outcome = self._execute_single_schedule(sched, self.time_fn(), token)
            if outcome["status"] == "interrupted":
                raise JobCancelled(outcome["error"] or "collection interrupted")
            if outcome["status"] != "ok":
                raise RuntimeError(outcome["error"] or "collection failed")
            return outcome
        try:
            with self._lock:
                job_id = self.jobs.submit("monitoring", run)
                with self.db.transaction():
                    self.db._conn.execute(
                        "UPDATE metric_schedules SET last_job_id=? WHERE id=? AND run_token=?",
                        (job_id, schedule_id, token),
                    )
                self._job_ids[schedule_id] = (job_id, token)
                registered = True
            return True
        except JobQueueFull as exc:
            self._finish_schedule(sched, token, "error", str(exc), started_at=None)
            self._release(schedule_id, token)
            return False
        except Exception:
            if job_id is not None:
                self.jobs.cancel(job_id)
            self._finish_schedule(sched, token, "error", "job submission could not be persisted", started_at=None)
            self._release(schedule_id, token)
            raise
        finally:
            ready.set()

    def _execute_single_schedule(self, sched: dict[str, Any], current_time: float, token: str) -> dict[str, Any]:
        sid = sched["id"]
        handler = self._handlers.get(sched["target_type"])

        error: str | None = None
        status = "ok"
        samples: list[dict[str, Any]] | None = None

        stored = 0
        try:
            checkpoint()
            if self._stop.is_set():
                raise JobCancelled("scheduler is shutting down")
            self._validate_schedule(sched["target_type"], sched["target_id"], sched["metric_keys"], sched["interval_seconds"])
            with self.db.transaction():
                self.db._conn.execute(
                    "UPDATE metric_schedules SET last_run_status='running', last_run_epoch=? "
                    "WHERE id=? AND run_token=?", (current_time, sid, token),
                )
            samples = handler(sched)
            if samples:
                if self._stop.is_set():
                    raise JobCancelled("scheduler is shutting down")
                if len(samples) > 500:
                    raise ValueError("collector returned more than 500 samples")
                with self.db.transaction():
                    checkpoint()
                    result = self.metric_store.ingest_samples(
                        samples,
                        default_agent_id=sched["target_id"] if sched["target_type"] == "agent" else None,
                        default_host_ip=sched["target_id"] if sched["target_type"] in {"host", "server_icmp"} else None,
                        default_source=sched["target_type"],
                    )
                    if result.errors:
                        raise ValueError("metric ingestion failed: " + "; ".join(result.errors))
                    checkpoint()
                    stored = result.stored
            checkpoint()
        except JobCancelled as exc:
            status, error = "interrupted", str(exc)
        except Exception as exc:
            status, error = "error", f"{type(exc).__name__}: {exc}"[:500]
            log.warning("failure executing schedule %s: %s", sid, error)
        finally:
            try:
                self._finish_schedule(sched, token, status, error, started_at=current_time)
            finally:
                self._release(sid, token)
        return {"schedule_id": sid, "status": status, "stored": stored, "error": error}

    def _finish_schedule(self, sched: dict[str, Any], token: str, status: str,
                         error: str | None, *, started_at: float | None) -> None:
        with self.db.transaction():
            row = self.db._conn.execute(
                "SELECT interval_seconds, retry_count FROM metric_schedules WHERE id=? AND run_token=?",
                (sched["id"], token),
            ).fetchone()
            if row is None:
                return
            interval = int(row["interval_seconds"])
            retries = 0 if status == "ok" else int(row["retry_count"]) + 1
            delay = interval if status == "ok" else min(interval, 300, 30 * 2 ** min(retries - 1, 4))
            # Long/missed jobs advance from completion, never replay every
            # elapsed interval. A cached token is released only by its owner.
            next_run = self.time_fn() + delay
            self.db._conn.execute(
                """
                UPDATE metric_schedules
                SET last_run_epoch = COALESCE(?, last_run_epoch), last_run_status = ?,
                    last_error = ?, next_run_epoch = ?, retry_count = ?, run_token = NULL
                WHERE id = ? AND run_token = ?
                """,
                (started_at, status, error, next_run, retries, sched["id"], token),
            )

    def _reap_jobs(self) -> None:
        if self.jobs is None:
            return
        with self._lock:
            pending = list(self._job_ids.items())
        for sid, (job_id, token) in pending:
            # A timeout marks a job failed while an uncooperative callable
            # can still be alive. Never release its overlap guard early.
            if self.jobs.is_active(job_id):
                continue
            job = self.jobs.get(job_id)
            sched = self.get_schedule(sid)
            if sched is not None:
                self._finish_schedule(sched, token, "interrupted" if job and job["status"] in {"cancelled", "interrupted"} else "error",
                                      (job or {}).get("error") or "collector job ended before execution", started_at=None)
            self._release(sid, token)

    # -- Built-in probes -------------------------------------------------------

    def _handle_icmp_probe(self, sched: dict[str, Any]) -> list[dict[str, Any]]:
        """ICMP check producing standardized latency and loss samples."""
        from netagent.collectors.connectivity import ping
        target_ip = ToolScope(self.settings, []).authorize(sched["target_id"], host_only=True)
        result = ping(self.settings, target_ip)
        if result.get("latency_ms") is None and result.get("packet_loss_pct") is None:
            raise RuntimeError(result.get("error") or "ICMP collector unavailable")
        now = self.time_fn()
        values = {"network.icmp.latency_ms": result.get("latency_ms"),
                  "network.icmp.packet_loss_percent": result.get("packet_loss_pct")}
        return [{"metric_key": key, "resource_type": "host", "resource_name": "",
                 "value_numeric": values[key], "ts_epoch": now, "source": "server_icmp",
                 "host_ip": target_ip, "metadata": {"error": result.get("error"),
                 "attempts": result.get("attempts"), "responses": result.get("responses")}}
                for key in sched["metric_keys"]]

    def _handle_synthetic_check(self, sched: dict[str, Any]) -> list[dict[str, Any]]:
        """Synthetic diagnostic sample generator for monitoring verification."""
        now = self.time_fn()
        samples = []
        for key in sched.get("metric_keys", []):
            samples.append({
                "metric_key": key,
                "resource_type": "synthetic",
                "resource_name": sched["target_id"],
                "value_numeric": 1.0,
                "ts_epoch": now,
                "source": "synthetic",
            })
        return samples

    # -- Background loop lifecycle ---------------------------------------------

    def _loop(self) -> None:
        next_endpoint_sweep = next_schedules = next_metrics = 0.0
        while not self._stop.is_set():
            if time.monotonic() >= next_endpoint_sweep:
                try:
                    started = time.perf_counter()
                    expired = self.db.expire_due_tasks()
                    from netagent.services.console import sweep
                    sessions = sweep(self.db)
                    log.debug("endpoint housekeeping expired_tasks=%s expired_sessions=%s duration_ms=%.2f",
                              expired, sessions, (time.perf_counter() - started) * 1000)
                except Exception:
                    log.exception("endpoint housekeeping failed")
                next_endpoint_sweep = time.monotonic() + 5
            if self.settings.monitoring_scheduler_enabled and time.monotonic() >= next_schedules:
                try:
                    self.run_due_schedules()
                except Exception:
                    log.exception("unexpected scheduler error in background loop")
                next_schedules = time.monotonic() + self.settings.monitoring_scheduler_poll_seconds
            if time.monotonic() >= next_metrics:
                try:
                    from netagent.services.endpoint_history import housekeeping, materialize
                    now = self.time_fn()
                    processed = materialize(self.db, self.settings, now)
                    housekeeping(self.db, self.settings, now)
                except Exception:
                    log.exception("endpoint intelligence batch failed")
                    processed = 0
                next_metrics = time.monotonic() + (0.25 if processed >= self.settings.endpoint_history_batch else 5)
            deadline = min(next_endpoint_sweep, next_metrics)
            if self.settings.monitoring_scheduler_enabled:
                deadline = min(deadline, next_schedules)
            self._stop.wait(max(0, deadline - time.monotonic()))

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            if self._in_flight:
                raise RuntimeError("previous collectors have not stopped")
            if self.settings.monitoring_scheduler_enabled and not self._recovered:
                with self.db.transaction():
                    self.db._conn.execute(
                        "UPDATE metric_schedules SET run_token=NULL, last_run_status='interrupted', "
                        "last_error='server restarted during collection', "
                        "next_run_epoch=? + interval_seconds WHERE run_token IS NOT NULL",
                        (self.time_fn(),),
                    )
                self._recovered = True
            self._stop.clear()
            self._thread = threading.Thread(
                target=self._loop, name="netagent-monitoring-scheduler", daemon=True
            )
            self._thread.start()

    def stop(self, timeout: float = 5.0) -> bool:
        self._stop.set()
        deadline = time.monotonic() + timeout
        with self._lock:
            thread = self._thread
            owned_jobs = [job for job, _ in self._job_ids.values()]
        if self.jobs is not None:
            for job_id in owned_jobs:
                self.jobs.request_cancel(job_id)
        # Never join while holding the lock needed by collector finalizers.
        if thread is not None:
            thread.join(timeout=max(0, deadline - time.monotonic()))
        while not self._idle.is_set() and time.monotonic() < deadline:
            self._reap_jobs()
            self._idle.wait(timeout=min(0.02, max(0, deadline - time.monotonic())))
        self._reap_jobs()
        stopped = (thread is None or not thread.is_alive()) and self._idle.is_set()
        if stopped:
            with self._lock:
                self._thread = None
        return stopped
