"""SQLite persistence layer.

Uses the standard library ``sqlite3`` with WAL mode. A single connection is
shared and guarded by a re-entrant lock because FastAPI runs sync endpoints
in a thread pool.
"""

from __future__ import annotations

import json
import queue
from contextlib import contextmanager
import sqlite3
import time
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence


from netagent.api.performance import MeasuredConnection


class AnalysisQueueFull(RuntimeError):
    pass

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hosts (
    ip TEXT PRIMARY KEY,
    hostname TEXT,
    mac TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT,
    ts_epoch REAL,
    event_type TEXT,
    flow_id INTEGER,
    src_ip TEXT,
    src_port INTEGER,
    dest_ip TEXT,
    dest_port INTEGER,
    proto TEXT,
    app_proto TEXT,
    ingress TEXT,
    raw_json TEXT NOT NULL,
    dedupe_key TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts_epoch);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
CREATE INDEX IF NOT EXISTS idx_events_src ON events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_dest ON events(dest_ip);
CREATE INDEX IF NOT EXISTS idx_events_flow ON events(flow_id);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER NOT NULL UNIQUE REFERENCES events(id),
    ts TEXT,
    ts_epoch REAL,
    flow_id INTEGER,
    src_ip TEXT,
    src_port INTEGER,
    dest_ip TEXT,
    dest_port INTEGER,
    proto TEXT,
    app_proto TEXT,
    signature TEXT,
    signature_id INTEGER,
    signature_rev INTEGER,
    category TEXT,
    severity INTEGER,
    action TEXT,
    metadata_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts_epoch);
CREATE INDEX IF NOT EXISTS idx_alerts_sev ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_sig ON alerts(signature_id);
CREATE INDEX IF NOT EXISTS idx_alerts_src ON alerts(src_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_dest ON alerts(dest_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_flow ON alerts(flow_id);

CREATE TABLE IF NOT EXISTS observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_ip TEXT NOT NULL,
    ts TEXT NOT NULL,
    ts_epoch REAL,
    kind TEXT NOT NULL,
    success INTEGER NOT NULL,
    detail_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_obs_host ON observations(host_ip, ts_epoch);

CREATE TABLE IF NOT EXISTS diagnostics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    tool TEXT NOT NULL,
    target TEXT,
    args_json TEXT,
    ok INTEGER NOT NULL,
    result_json TEXT,
    error TEXT
);

CREATE TABLE IF NOT EXISTS investigations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    finished_at TEXT,
    trigger TEXT NOT NULL,
    target_ip TEXT,
    question TEXT,
    status TEXT NOT NULL,
    evidence_json TEXT,
    report_json TEXT,
    report_text TEXT,
    confidence TEXT,
    iterations INTEGER,
    error TEXT
);

CREATE TABLE IF NOT EXISTS fingerprints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    created_at TEXT NOT NULL,
    os_family TEXT,
    os_version TEXT,
    device_type TEXT,
    hostname TEXT,
    hostname_source TEXT,
    mac TEXT,
    mac_vendor TEXT,
    mac_randomized INTEGER,
    open_ports_json TEXT,
    services_json TEXT,
    protocols_json TEXT,
    availability TEXT,
    methods_json TEXT,
    evidence_json TEXT,
    confidence TEXT,
    confidence_explanation TEXT,
    source TEXT
);
CREATE INDEX IF NOT EXISTS idx_fp_ip ON fingerprints(ip, id);

-- ---------------------------------------------------------------------------
-- Endpoint agents, network discovery, task queue, admin audit, console (v3)
-- All statements are IF NOT EXISTS: opening an existing v2 database adds the
-- new tables without touching existing rows (additive migration only).
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS endpoint_agents (
    id TEXT PRIMARY KEY,
    hostname TEXT,
    platform TEXT,
    agent_version TEXT,
    status TEXT NOT NULL DEFAULT 'enrolled',
    token_hash TEXT NOT NULL UNIQUE,
    enrolled_at TEXT NOT NULL,
    enrolled_origin TEXT,
    revoked_at TEXT,
    last_heartbeat_at TEXT,
    last_heartbeat_epoch REAL,
    heartbeat_interval INTEGER,
    capabilities_json TEXT,
    claimed_ips_json TEXT,
    latest_inventory_json TEXT,
    latest_inventory_at TEXT,
    notes TEXT
);
CREATE INDEX IF NOT EXISTS idx_agents_hb ON endpoint_agents(last_heartbeat_epoch);

CREATE TABLE IF NOT EXISTS agent_inventories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_inv ON agent_inventories(agent_id, id);

CREATE TABLE IF NOT EXISTS network_observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    interface TEXT NOT NULL,
    cidr TEXT NOT NULL,
    classification TEXT,
    connected INTEGER NOT NULL DEFAULT 1,
    source TEXT NOT NULL DEFAULT 'agent',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    last_epoch REAL NOT NULL,
    UNIQUE(agent_id, interface, cidr)
);
CREATE INDEX IF NOT EXISTS idx_netobs_cidr ON network_observations(cidr);
CREATE INDEX IF NOT EXISTS idx_netobs_epoch ON network_observations(last_epoch);

CREATE TABLE IF NOT EXISTS agent_tasks (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    type TEXT NOT NULL,
    params_json TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    priority INTEGER NOT NULL DEFAULT 5,
    origin TEXT NOT NULL DEFAULT 'admin',
    created_by TEXT,
    created_at TEXT NOT NULL,
    created_epoch REAL NOT NULL,
    expires_at TEXT,
    expiry_epoch REAL,
    timeout_seconds INTEGER,
    dispatched_at TEXT,
    finished_at TEXT,
    result_json TEXT,
    result_truncated INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    attempt INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_tasks_agent ON agent_tasks(agent_id, status);
CREATE INDEX IF NOT EXISTS idx_tasks_status ON agent_tasks(status, created_epoch);

CREATE TABLE IF NOT EXISTS admin_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    outcome TEXT NOT NULL DEFAULT 'ok',
    detail_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_at ON admin_audit(at);

CREATE TABLE IF NOT EXISTS console_sessions (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    created_at TEXT NOT NULL,
    created_epoch REAL NOT NULL,
    expires_at TEXT,
    expiry_epoch REAL,
    idle_timeout_seconds INTEGER,
    status TEXT NOT NULL DEFAULT 'creating',
    policy_json TEXT,
    last_active_at TEXT,
    closed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_consolesess_agent ON console_sessions(agent_id, status);

CREATE TABLE IF NOT EXISTS console_commands (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    code TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    submitted_at TEXT NOT NULL,
    submitted_epoch REAL NOT NULL,
    finished_at TEXT,
    stdout TEXT,
    stderr TEXT,
    result_repr TEXT,
    error TEXT,
    duration_ms REAL,
    truncated INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_consolecmd_sess ON console_commands(session_id, seq);

CREATE TABLE IF NOT EXISTS enrollment_tokens (
    token_hash TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    created_by TEXT,
    expires_at TEXT NOT NULL,
    expiry_epoch REAL NOT NULL,
    used_by TEXT,
    used_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_enrolltokens_exp ON enrollment_tokens(expiry_epoch);

CREATE TABLE IF NOT EXISTS enrollment_requests (
    id TEXT PRIMARY KEY,
    identity_key_hash TEXT NOT NULL UNIQUE,
    hostname TEXT,
    platform_json TEXT,
    agent_version TEXT,
    claimed_ips_json TEXT,
    mac TEXT,
    gateway TEXT,
    status TEXT NOT NULL DEFAULT 'PENDING_APPROVAL',
    requested_at TEXT NOT NULL,
    requested_epoch REAL NOT NULL,
    updated_at TEXT,
    expires_at TEXT,
    expiry_epoch REAL,
    reviewed_by TEXT,
    reviewed_at TEXT,
    reject_reason TEXT,
    enrolled_agent_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_enrollreq_status ON enrollment_requests(status, requested_epoch);

CREATE TABLE IF NOT EXISTS alert_analyses (
    alert_id INTEGER PRIMARY KEY REFERENCES alerts(id),
    fingerprint TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'PENDING',
    summary TEXT,
    importance TEXT,
    evidence_json TEXT,
    anomaly_likelihood TEXT,
    confidence TEXT,
    recommendation TEXT,
    model TEXT,
    prompt_version TEXT,
    error TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    analyzed_at TEXT,
    priority INTEGER NOT NULL DEFAULT 5,
    batch_id TEXT,
    started_at TEXT,
    duration_ms REAL,
    memories_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_alertanal_status ON alert_analyses(status, alert_id);
CREATE INDEX IF NOT EXISTS idx_alertanal_prio ON alert_analyses(status, priority, alert_id);

CREATE TABLE IF NOT EXISTS agent_traffic_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    epoch REAL NOT NULL,
    interface TEXT NOT NULL,
    rx_bytes INTEGER NOT NULL,
    tx_bytes INTEGER NOT NULL,
    rx_rate REAL,
    tx_rate REAL,
    active_connections INTEGER,
    connections_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_traffic_agent ON agent_traffic_samples(agent_id, epoch);

CREATE TABLE IF NOT EXISTS ai_activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL UNIQUE,
    task_type TEXT NOT NULL,
    ref_json TEXT,
    model TEXT,
    prompt_version TEXT,
    status TEXT NOT NULL DEFAULT 'RUNNING',
    context_summary TEXT,
    timeline_json TEXT,
    tool_calls_json TEXT,
    outcome_summary TEXT,
    error TEXT,
    created_at TEXT NOT NULL,
    created_epoch REAL NOT NULL,
    sent_at TEXT,
    first_token_at TEXT,
    first_token_ms REAL,
    final_at TEXT,
    duration_ms REAL,
    streaming INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_aiactivity_epoch ON ai_activity(created_epoch);
CREATE INDEX IF NOT EXISTS idx_aiactivity_status ON ai_activity(status, created_epoch);

CREATE TABLE IF NOT EXISTS ai_memories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    memory_id TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    description TEXT,
    category TEXT NOT NULL,
    agent_id TEXT,
    host TEXT,
    process TEXT,
    service TEXT,
    network TEXT,
    evidence_json TEXT,
    source TEXT NOT NULL,
    created_by TEXT,
    status TEXT NOT NULL DEFAULT 'PENDING_APPROVAL',
    confidence TEXT,
    scope TEXT NOT NULL DEFAULT 'event',
    created_at TEXT NOT NULL,
    created_epoch REAL NOT NULL,
    updated_at TEXT,
    expires_at TEXT,
    expiry_epoch REAL,
    approved_by TEXT,
    approved_at TEXT,
    revoked_by TEXT,
    revoke_reason TEXT,
    question_id TEXT,
    alert_id INTEGER,
    hit_count INTEGER NOT NULL DEFAULT 0,
    last_hit_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_memories_status ON ai_memories(status, category);
CREATE INDEX IF NOT EXISTS idx_memories_agent ON ai_memories(agent_id, host);

CREATE TABLE IF NOT EXISTS ai_questions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    question_id TEXT NOT NULL UNIQUE,
    question TEXT NOT NULL,
    context_json TEXT,
    agent_id TEXT,
    status TEXT NOT NULL DEFAULT 'PENDING',
    answer TEXT,
    answer_meta_json TEXT,
    memory_proposal_ids TEXT,
    asked_by TEXT,
    asked_at TEXT NOT NULL,
    asked_epoch REAL NOT NULL,
    answered_at TEXT,
    duration_ms REAL,
    model TEXT,
    prompt_version TEXT,
    error TEXT
);
CREATE INDEX IF NOT EXISTS idx_aiquestions_epoch ON ai_questions(asked_epoch);
CREATE INDEX IF NOT EXISTS idx_aiquestions_status ON ai_questions(status, asked_epoch);

CREATE TABLE IF NOT EXISTS ai_action_proposals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action_id TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    rationale TEXT,
    target_json TEXT,
    source TEXT NOT NULL DEFAULT 'ai-analysis',
    status TEXT NOT NULL DEFAULT 'OBSERVED',
    created_at TEXT NOT NULL,
    created_epoch REAL NOT NULL,
    decided_by TEXT,
    decided_at TEXT,
    result_json TEXT,
    dedupe_key TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_aiactions_status ON ai_action_proposals(status, created_epoch);

-- ---------------------------------------------------------------------------
-- Monitoring Foundation & Event Observability (v12)
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS metric_items (
    key TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT,
    data_type TEXT NOT NULL,
    unit TEXT,
    collection_source TEXT NOT NULL DEFAULT 'agent_push',
    interval_seconds INTEGER NOT NULL DEFAULT 60,
    enabled INTEGER NOT NULL DEFAULT 1,
    resource_type TEXT NOT NULL DEFAULT 'host',
    metadata_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS metric_series (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    metric_key TEXT NOT NULL REFERENCES metric_items(key),
    agent_id TEXT REFERENCES endpoint_agents(id),
    host_ip TEXT,
    resource_type TEXT NOT NULL DEFAULT 'host',
    resource_name TEXT NOT NULL DEFAULT '',
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    last_epoch REAL,
    last_value_numeric REAL,
    last_value_text TEXT
);
CREATE INDEX IF NOT EXISTS idx_metric_series_key ON metric_series(metric_key);
CREATE INDEX IF NOT EXISTS idx_metric_series_agent ON metric_series(agent_id, last_epoch);

CREATE TABLE IF NOT EXISTS metric_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    series_id INTEGER NOT NULL REFERENCES metric_series(id),
    ts TEXT NOT NULL,
    ts_epoch REAL NOT NULL,
    value_numeric REAL,
    value_text TEXT,
    source TEXT NOT NULL DEFAULT 'agent',
    metadata_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_metric_samples_series ON metric_samples(series_id, ts_epoch);
CREATE INDEX IF NOT EXISTS idx_metric_samples_epoch ON metric_samples(ts_epoch);

CREATE TABLE IF NOT EXISTS metric_delivery_receipts (
    agent_id TEXT NOT NULL REFERENCES endpoint_agents(id),
    delivery_id TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_epoch REAL NOT NULL,
    PRIMARY KEY(agent_id, delivery_id)
);

CREATE TABLE IF NOT EXISTS event_ingestion_stats (
    bucket_hour TEXT PRIMARY KEY,
    events_ingested INTEGER NOT NULL DEFAULT 0,
    duplicates_skipped INTEGER NOT NULL DEFAULT 0,
    malformed_skipped INTEGER NOT NULL DEFAULT 0,
    alerts_created INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_observability_stats (
    bucket_hour TEXT NOT NULL,
    mode TEXT NOT NULL CHECK(mode IN ('single', 'batch', 'other')),
    attempts INTEGER NOT NULL DEFAULT 0,
    successes INTEGER NOT NULL DEFAULT 0,
    failures INTEGER NOT NULL DEFAULT 0,
    deferrals INTEGER NOT NULL DEFAULT 0,
    model_calls INTEGER NOT NULL DEFAULT 0,
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    calls_with_prompt_tokens INTEGER NOT NULL DEFAULT 0,
    calls_with_completion_tokens INTEGER NOT NULL DEFAULT 0,
    calls_with_token_data INTEGER NOT NULL DEFAULT 0,
    calls_with_complete_usage INTEGER NOT NULL DEFAULT 0,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    duration_ms REAL NOT NULL DEFAULT 0,
    duration_count INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(bucket_hour, mode)
);

CREATE TABLE IF NOT EXISTS metric_schedules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    metric_keys_json TEXT NOT NULL,
    interval_seconds INTEGER NOT NULL DEFAULT 60,
    enabled INTEGER NOT NULL DEFAULT 1,
    next_run_epoch REAL NOT NULL,
    last_run_epoch REAL,
    last_run_status TEXT,
    last_error TEXT,
    run_token TEXT,
    last_job_id TEXT,
    retry_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_metric_sched_run ON metric_schedules(enabled, next_run_epoch);
"""


# Additive, non-destructive migrations for databases created by older
# versions. Each statement is an ALTER TABLE ... ADD COLUMN; duplicate-column
# errors ("no such: ... duplicate") are expected and ignored. No existing
# row or schema object is ever rewritten or deleted.
_ADDITIVE_MIGRATIONS = (
    # v7: prioritized / batched AI alert-analysis queue
    "ALTER TABLE alert_analyses ADD COLUMN priority INTEGER NOT NULL DEFAULT 5",
    "ALTER TABLE alert_analyses ADD COLUMN batch_id TEXT",
    "ALTER TABLE alert_analyses ADD COLUMN started_at TEXT",
    "ALTER TABLE alert_analyses ADD COLUMN duration_ms REAL",
    "ALTER TABLE alert_analyses ADD COLUMN memories_json TEXT",
    "CREATE INDEX IF NOT EXISTS idx_alertanal_prio ON alert_analyses(status, priority, alert_id)",
    # v11+: real completion metadata in the AI Activity Monitor
    "ALTER TABLE ai_activity ADD COLUMN provider TEXT",
    "ALTER TABLE ai_activity ADD COLUMN finish_reason TEXT",
    "ALTER TABLE ai_activity ADD COLUMN prompt_tokens INTEGER",
    "ALTER TABLE ai_activity ADD COLUMN completion_tokens INTEGER",
)


# Legacy orphan tables left by an interrupted development session (all empty
# in this deployment). Their shapes collide with the current v9+ design, so
# the *names* are archived to ``legacy_<name>`` (rows — if any — are kept and
# renamed with the table; nothing is deleted) and the current-shape tables are
# created by the schema script.
_LEGACY_ORPHAN_TABLES = (
    "ai_memories", "ai_memory_history", "action_proposals", "knowledge_questions",
    "llm_activity_events", "llm_requests", "monitoring_events",
    "monitoring_schedules", "screen_sessions", "traffic_baselines",
)


def _now_iso(timespec: str = "seconds") -> str:
    return datetime.now(timezone.utc).isoformat(timespec=timespec)


_TASK_SUMMARY_COLUMNS = (
    "id, agent_id, type, status, priority, origin, created_by, created_at, created_epoch, "
    "expires_at, expiry_epoch, timeout_seconds, dispatched_at, finished_at, duration_ms, "
    "result_truncated, result_metadata_json, error, attempt"
)
_AGENT_SUMMARY_COLUMNS = (
    "id, hostname, platform, agent_version, status, enrolled_at, enrolled_origin, revoked_at, "
    "last_heartbeat_at, last_heartbeat_epoch, heartbeat_interval, capabilities_json, "
    "claimed_ips_json, latest_inventory_at, notes"
)


class Database:
    def __init__(self, path: str | Path, *, analysis_intake_limit: int = 1000,
                 observability_bucket_hours: int = 90 * 24, intel_queue_capacity: int = 200):
        self.analysis_intake_limit = analysis_intake_limit
        self.observability_bucket_hours = max(24, min(int(observability_bucket_hours), 365 * 24))
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._transaction_depth = 0
        self._closed = False
        self._read_pool: queue.LifoQueue[sqlite3.Connection] = queue.LifoQueue(maxsize=4)
        self._conn = sqlite3.connect(
            str(self.path), check_same_thread=False, factory=MeasuredConnection
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._archive_legacy_tables()
            self._conn.executescript(_SCHEMA)
            self._apply_additive_migrations()
            self._commit()
            from netagent.migrations import apply_migrations
            try:
                apply_migrations(self._conn)
            except BaseException:
                self._conn.close()
                raise

        from netagent.services.intelligence.store import IntelligenceStore
        self.intel = IntelligenceStore(self, intel_queue_capacity)

    def _archive_legacy_tables(self) -> None:
        for name in _LEGACY_ORPHAN_TABLES:
            exists = self._conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
                (name,),
            ).fetchone()
            legacy_name = f"legacy_{name}"
            already = self._conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
                (legacy_name,),
            ).fetchone()
            if not exists or already:
                continue
            # Never hide a current knowledge table on restart.
            if name == "ai_memories":
                columns = {r[1] for r in self._conn.execute("PRAGMA table_info(ai_memories)")}
                if {"memory_id", "category", "status", "created_epoch"} <= columns:
                    continue
            self._conn.execute(f"ALTER TABLE {name} RENAME TO {legacy_name}")

    def _apply_additive_migrations(self) -> None:
        for statement in _ADDITIVE_MIGRATIONS:
            try:
                self._conn.execute(statement)
            except sqlite3.OperationalError as exc:
                # a repeated migration (column/index already present) is fine;
                # anything else must be loud, not silently swallowed
                if "duplicate column" in str(exc).lower() or "already exists" in str(exc).lower():
                    continue
                raise

    def _commit(self) -> None:
        if self._transaction_depth == 0:
            self._conn.commit()

    @contextmanager
    def transaction(self):
        """Coordinate existing helpers under one commit, with nested savepoints."""
        with self._lock:
            depth = self._transaction_depth
            savepoint = f"netagent_tx_{depth}"
            # Reserve the WAL writer before reading state that will be
            # updated. This prevents a read-snapshot upgrade from failing
            # immediately when another connection commits an audit/write.
            self._conn.execute("BEGIN IMMEDIATE" if depth == 0 else f"SAVEPOINT {savepoint}")
            self._transaction_depth += 1
            try:
                yield
                if depth == 0:
                    self._conn.commit()
                else:
                    self._conn.execute(f"RELEASE SAVEPOINT {savepoint}")
            except BaseException:
                if depth == 0:
                    self._conn.rollback()
                else:
                    self._conn.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
                    self._conn.execute(f"RELEASE SAVEPOINT {savepoint}")
                raise
            finally:
                self._transaction_depth -= 1

    def close(self) -> None:
        self._closed = True
        while True:
            try:
                self._read_pool.get_nowait().close()
            except queue.Empty:
                break
        with self._lock:
            self._conn.close()

    @contextmanager
    def read_connection(self):
        """A short WAL snapshot for bounded analytical reads."""
        if str(self.path) == ":memory:":
            with self._lock:
                yield self._conn
            return
        try:
            connection = self._read_pool.get_nowait()
        except queue.Empty:
            connection = sqlite3.connect(
                self.path, timeout=2, check_same_thread=False, factory=MeasuredConnection
            )
            connection.row_factory = sqlite3.Row
            sqlite3.Connection.execute(connection, "PRAGMA query_only=ON")
        reusable = False
        try:
            sqlite3.Connection.execute(connection, "BEGIN")
            yield connection
            reusable = True
        finally:
            try:
                if connection.in_transaction:
                    sqlite3.Connection.execute(connection, "ROLLBACK")
            except sqlite3.Error:
                reusable = False
            if reusable and not self._closed:
                try:
                    self._read_pool.put_nowait(connection)
                except queue.Full:
                    connection.close()
            else:
                connection.close()

    # -- meta ---------------------------------------------------------------

    def get_meta(self, key: str) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM meta WHERE key = ?", (key,)
            ).fetchone()
        return row["value"] if row else None

    def create_background_job(self, job_id: str, kind: str, timeout: float):
        with self.transaction():
            self._conn.execute("INSERT INTO background_jobs(id, kind, status, created_at, timeout_seconds) VALUES(?,?,'queued',?,?)",
                               (job_id, kind, datetime.now(timezone.utc).timestamp(), timeout))
            self._commit()

    def update_background_job(self, job_id: str, status: str, *, result=None, error=None):
        now = datetime.now(timezone.utc).timestamp()
        with self.transaction():
            self._conn.execute(
                "UPDATE background_jobs SET status=?, started_at=CASE WHEN ?='running' THEN ? ELSE started_at END, "
                "finished_at=CASE WHEN ?='running' THEN NULL ELSE ? END, result_json=?, error=? "
                "WHERE id=? AND status IN ('queued','running')",
                (status, status, now, status, now, json.dumps(result, ensure_ascii=False, default=str) if result is not None else None, error, job_id),
            )
            self._commit()

    def get_background_job(self, job_id: str):
        with self._lock:
            row = self._conn.execute("SELECT * FROM background_jobs WHERE id=?", (job_id,)).fetchone()
        if row is None:
            return None
        job = dict(row)
        blob = job.pop("result_json")
        job["result"] = json.loads(blob) if blob else None
        return job

    def interrupt_background_jobs(self):
        with self.transaction():
            self._conn.execute("UPDATE background_jobs SET status='interrupted', finished_at=?, error='server stopped before job completion; not rerun' WHERE status IN ('queued','running')",
                               (datetime.now(timezone.utc).timestamp(),))
            self._commit()

    def set_meta(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO meta(key, value) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )
            self._commit()

    # -- hosts --------------------------------------------------------------

    def upsert_host(self, ip: str, hostname: str | None = None, mac: str | None = None) -> None:
        now = _now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO hosts(ip, hostname, mac, first_seen, last_seen)
                VALUES(?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    last_seen = excluded.last_seen,
                    hostname = COALESCE(excluded.hostname, hosts.hostname),
                    mac = COALESCE(excluded.mac, hosts.mac)
                """,
                (ip, hostname, mac, now, now),
            )
            self._commit()

    def list_hosts(self, limit: int = 200, offset: int = 0) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM hosts ORDER BY last_seen DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_host(self, ip: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM hosts WHERE ip = ?", (ip,)
            ).fetchone()
        return dict(row) if row else None

    # -- events / alerts ----------------------------------------------------

    def insert_event(self, ev: dict[str, Any], raw_json: str, dedupe_key: str) -> int | None:
        """Insert a normalized event. Returns the row id, or None on duplicate."""
        now = _now_iso()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO events(
                    ts, ts_epoch, event_type, flow_id,
                    src_ip, src_port, dest_ip, dest_port,
                    proto, app_proto, ingress, raw_json, dedupe_key, created_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(dedupe_key) DO NOTHING
                """,
                (
                    ev.get("ts"),
                    ev.get("ts_epoch"),
                    ev.get("event_type"),
                    ev.get("flow_id"),
                    ev.get("src_ip"),
                    ev.get("src_port"),
                    ev.get("dest_ip"),
                    ev.get("dest_port"),
                    ev.get("proto"),
                    ev.get("app_proto"),
                    ev.get("ingress"),
                    raw_json,
                    dedupe_key,
                    now,
                ),
            )
            self._commit()
            return int(cur.lastrowid) if cur.rowcount else None

    def insert_alert(self, event_id: int, alert: dict[str, Any]) -> None:
        with self.transaction():
            cur = self._conn.execute(
                """
                INSERT INTO alerts(
                    event_id, ts, ts_epoch, flow_id,
                    src_ip, src_port, dest_ip, dest_port, proto, app_proto,
                    signature, signature_id, signature_rev,
                    category, severity, action, metadata_json
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    event_id,
                    alert.get("ts"),
                    alert.get("ts_epoch"),
                    alert.get("flow_id"),
                    alert.get("src_ip"),
                    alert.get("src_port"),
                    alert.get("dest_ip"),
                    alert.get("dest_port"),
                    alert.get("proto"),
                    alert.get("app_proto"),
                    alert.get("signature"),
                    alert.get("signature_id"),
                    alert.get("signature_rev"),
                    alert.get("category"),
                    alert.get("severity"),
                    alert.get("action"),
                    json.dumps(alert.get("metadata"), ensure_ascii=False, default=str)
                    if alert.get("metadata") is not None
                    else None,
                ),
            )
            mode = self.intel.mode()
            if mode != "disabled":
                self.intel.observe(int(cur.lastrowid), alert, mode)
            if mode != "enforced" and self.security_ai_auto_enabled() and self._conn.execute(
                "SELECT COUNT(*) FROM ai_analysis_intake"
            ).fetchone()[0] < self.analysis_intake_limit:
                from netagent.services.ai_analysis import analysis_priority
                self._conn.execute(
                    "INSERT INTO ai_analysis_intake(alert_id, job_id, created_at, priority) VALUES(?,?,?,?)",
                    (cur.lastrowid, uuid.uuid4().hex, _now_iso("microseconds"), analysis_priority(alert)),
                )
            self._commit()

    def query_events(
        self,
        *,
        event_type: str | None = None,
        ip: str | None = None,
        since_epoch: float | None = None,
        until_epoch: float | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        where: list[str] = []
        params: list[Any] = []
        if event_type:
            where.append("event_type = ?")
            params.append(event_type)
        if ip:
            where.append("(src_ip = ? OR dest_ip = ?)")
            params.extend([ip, ip])
        if since_epoch is not None:
            where.append("ts_epoch >= ?")
            params.append(since_epoch)
        if until_epoch is not None:
            where.append("ts_epoch <= ?")
            params.append(until_epoch)
        cond = ("WHERE " + " AND ".join(where)) if where else ""
        with self._lock:
            total = self._conn.execute(
                f"SELECT COUNT(*) AS c FROM events {cond}", params
            ).fetchone()["c"]
            rows = self._conn.execute(
                f"""
                SELECT id, ts, ts_epoch, event_type, flow_id, src_ip, src_port,
                       dest_ip, dest_port, proto, app_proto, ingress, created_at
                FROM events {cond}
                ORDER BY ts_epoch DESC, id DESC LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
        return [dict(r) for r in rows], int(total)

    @staticmethod
    def _alert_filters(
        *, ip=None, severity=None, signature_id=None, since_epoch=None,
        until_epoch=None, q=None, analysis_status=None,
    ) -> tuple[str, list[Any]]:
        where: list[str] = []
        params: list[Any] = []
        if ip:
            where.append("(src_ip = ? OR dest_ip = ?)")
            params.extend([ip, ip])
        for column, value, operator in (("severity", severity, "="), ("signature_id", signature_id, "="),
                                         ("ts_epoch", since_epoch, ">="), ("ts_epoch", until_epoch, "<=")):
            if value is not None:
                where.append(f"{column} {operator} ?")
                params.append(value)
        if q and q.strip():
            # Literal substring search: %, _ and SQL-looking text remain data.
            where.append("(instr(lower(COALESCE(signature,'')),lower(?)) > 0 "
                         "OR instr(COALESCE(src_ip,''),?) > 0 OR instr(COALESCE(dest_ip,''),?) > 0)")
            params.extend([q.strip()] * 3)
        if analysis_status == "none":
            where.append("NOT EXISTS(SELECT 1 FROM alert_analyses a WHERE a.alert_id=alerts.id) "
                         "AND NOT EXISTS(SELECT 1 FROM ai_analysis_intake i WHERE i.alert_id=alerts.id)")
        elif analysis_status is not None:
            if analysis_status not in {"PENDING", "PROCESSING", "COMPLETED", "FAILED"}:
                raise ValueError("invalid analysis status filter")
            clause = "EXISTS(SELECT 1 FROM alert_analyses a WHERE a.alert_id=alerts.id AND a.status=?)"
            if analysis_status == "PENDING":
                clause = f"({clause} OR EXISTS(SELECT 1 FROM ai_analysis_intake i WHERE i.alert_id=alerts.id))"
            where.append(clause)
            params.append(analysis_status)
        return ("WHERE " + " AND ".join(where) if where else ""), params

    def query_alerts(self, **options) -> tuple[list[dict[str, Any]], int]:
        rows, total, _ = self.query_alert_page(**options)
        return rows, total

    def query_alert_page(
        self,
        *,
        ip: str | None = None,
        severity: int | None = None,
        signature_id: int | None = None,
        since_epoch: float | None = None,
        until_epoch: float | None = None,
        q: str | None = None,
        analysis_status: str | None = None,
        limit: int = 100,
        offset: int = 0,
        include_summary: bool = False,
        compact: bool = False,
    ) -> tuple[list[dict[str, Any]], int, list[dict[str, Any]]]:
        cond, params = self._alert_filters(ip=ip, severity=severity, signature_id=signature_id,
                                          since_epoch=since_epoch, until_epoch=until_epoch,
                                          q=q, analysis_status=analysis_status)
        columns = (
            "id,event_id,ts,ts_epoch,flow_id,src_ip,src_port,dest_ip,dest_port,proto,app_proto,"
            "signature,signature_id,signature_rev,category,severity,action" if compact else "*"
        )
        severity_counts = []
        with self._lock:
            if include_summary:
                severity_counts = [dict(row) for row in self._conn.execute(
                    f"SELECT severity,COUNT(*) AS count FROM alerts {cond} GROUP BY severity ORDER BY severity",
                    params,
                )]
                total = sum(row["count"] for row in severity_counts)
            else:
                total = self._conn.execute(f"SELECT COUNT(*) FROM alerts {cond}", params).fetchone()[0]
            rows = self._conn.execute(
                f"""
                SELECT {columns} FROM alerts {cond}
                ORDER BY ts_epoch DESC, id DESC LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
        return [dict(r) for r in rows], int(total), severity_counts

    def get_alert(self, alert_id: int, *, include_raw: bool = True) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT a.*,
                       e.src_ip AS event_src_ip, e.dest_ip AS event_dest_ip,
                       e.proto AS event_proto, e.app_proto AS event_app_proto
                       {", e.raw_json" if include_raw else ""}
                FROM alerts a JOIN events e ON e.id = a.event_id
                WHERE a.id = ?
                """,
                (alert_id,),
            ).fetchone()
        return dict(row) if row else None

    def alert_flow_summary(
        self,
        *,
        ip: str | None = None,
        since_epoch: float | None = None,
        until_epoch: float | None = None,
        severity: int | None = None,
        signature_id: int | None = None,
        q: str | None = None,
        analysis_status: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Group alerts by (flow_id, signature_id) so repeated rule matches on
        the same flow are reported once with a count, not as separate attacks."""
        cond, params = self._alert_filters(ip=ip, severity=severity, signature_id=signature_id,
                                          since_epoch=since_epoch, until_epoch=until_epoch,
                                          q=q, analysis_status=analysis_status)
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT flow_id, signature_id, signature, category, severity,
                       MAX(action) AS action, COUNT(*) AS hit_count,
                       MIN(ts) AS first_seen, MAX(ts) AS last_seen,
                       src_ip, dest_ip, dest_port
                FROM alerts {cond}
                GROUP BY flow_id, signature_id
                ORDER BY MAX(ts_epoch) DESC LIMIT ?
                """,
                [*params, limit],
            ).fetchall()
        return [dict(r) for r in rows]

    # -- observations / diagnostics ------------------------------------------

    def record_observation(
        self, host_ip: str, kind: str, success: bool, detail: dict[str, Any]
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO observations(host_ip, ts, ts_epoch, kind, success, detail_json)
                VALUES(?, ?, ?, ?, ?, ?)
                """,
                (
                    host_ip,
                    _now_iso(),
                    datetime.now(timezone.utc).timestamp(),
                    kind,
                    int(success),
                    json.dumps(detail, ensure_ascii=False, default=str),
                ),
            )
            self._commit()

    def host_observations(self, ip: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, host_ip, ts, ts_epoch, kind, success, detail_json
                FROM observations WHERE host_ip = ?
                ORDER BY ts_epoch DESC LIMIT ?
                """,
                (ip, limit),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            if d.get("detail_json"):
                try:
                    d["detail"] = json.loads(d["detail_json"])
                except (TypeError, ValueError):
                    d["detail"] = None
                d.pop("detail_json", None)
            out.append(d)
        return out

    def host_event_summary(self, ip: str, limit: int = 500) -> dict[str, Any]:
        since = datetime.now(timezone.utc).timestamp() - 24 * 3600
        with self._lock:
            counts = {
                r["event_type"]: r["c"]
                for r in self._conn.execute(
                    """
                    SELECT event_type, COUNT(*) AS c FROM events
                    WHERE (src_ip = ? OR dest_ip = ?) AND ts_epoch >= ?
                    GROUP BY event_type
                    """,
                    (ip, ip, since),
                ).fetchall()
            }
            recent = [
                dict(r)
                for r in self._conn.execute(
                    """
                    SELECT ts, event_type, flow_id, src_ip, src_port,
                           dest_ip, dest_port, proto, app_proto
                    FROM events
                    WHERE (src_ip = ? OR dest_ip = ?) AND ts_epoch >= ?
                    ORDER BY ts_epoch DESC LIMIT ?
                    """,
                    (ip, ip, since, min(limit, 50)),
                ).fetchall()
            ]
        return {"event_counts_24h": counts, "recent_events": recent}

    def record_diagnostic(
        self, tool: str, target: str | None, args: dict[str, Any],
        ok: bool, result: dict[str, Any], error: str | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO diagnostics(created_at, tool, target, args_json,
                                        ok, result_json, error)
                VALUES(?,?,?,?,?,?,?)
                """,
                (
                    _now_iso(), tool, target,
                    json.dumps(args, ensure_ascii=False, default=str),
                    int(ok), json.dumps(result, ensure_ascii=False, default=str), error,
                ),
            )
            self._commit()

    # -- investigations -------------------------------------------------------

    def create_investigation(
        self, trigger: str, target_ip: str | None, question: str | None, evidence: dict[str, Any]
    ) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO investigations(created_at, trigger, target_ip,
                                           question, status, evidence_json)
                VALUES(?,?,?,?, 'running', ?)
                """,
                (
                    _now_iso(), trigger, target_ip, question,
                    json.dumps(evidence, ensure_ascii=False, default=str),
                ),
            )
            self._commit()
            return int(cur.lastrowid)

    def finish_investigation(
        self,
        inv_id: int,
        *,
        status: str,
        report: dict[str, Any] | None,
        report_text: str | None,
        confidence: str | None,
        iterations: int,
        error: str | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                UPDATE investigations
                SET status = ?, report_json = ?, report_text = ?,
                    confidence = ?, iterations = ?, error = ?,
                    finished_at = ?
                WHERE id = ?
                """,
                (
                    status,
                    json.dumps(report, ensure_ascii=False, default=str) if report else None,
                    report_text,
                    confidence,
                    iterations,
                    error,
                    _now_iso(),
                    inv_id,
                ),
            )
            self._commit()

    def list_investigations(self, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, created_at, finished_at, trigger, target_ip, question,
                       status, confidence, iterations, error
                FROM investigations ORDER BY id DESC LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_investigation(self, inv_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM investigations WHERE id = ?", (inv_id,)
            ).fetchone()
        if not row:
            return None
        d = dict(row)
        for key in ("evidence_json", "report_json"):
            if d.get(key):
                try:
                    d[key.replace("_json", "")] = json.loads(d[key])
                except (TypeError, ValueError):
                    pass
        return d

    # -- fingerprints ----------------------------------------------------------

    def save_fingerprint(self, fp: dict[str, Any]) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO fingerprints(
                    ip, created_at, os_family, os_version, device_type,
                    hostname, hostname_source, mac, mac_vendor, mac_randomized,
                    open_ports_json, services_json, protocols_json,
                    availability, methods_json, evidence_json,
                    confidence, confidence_explanation, source
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    fp.get("ip"),
                    _now_iso(),
                    fp.get("os_family"),
                    fp.get("os_version"),
                    fp.get("device_type"),
                    fp.get("hostname"),
                    fp.get("hostname_source"),
                    fp.get("mac"),
                    fp.get("mac_vendor"),
                    1 if fp.get("mac_randomized") else 0,
                    json.dumps(fp.get("open_ports") or [], ensure_ascii=False),
                    json.dumps(fp.get("services") or [], ensure_ascii=False, default=str),
                    json.dumps(fp.get("protocols") or [], ensure_ascii=False),
                    fp.get("availability"),
                    json.dumps(fp.get("methods") or [], ensure_ascii=False),
                    json.dumps(fp.get("evidence") or [], ensure_ascii=False, default=str),
                    fp.get("confidence"),
                    fp.get("confidence_explanation"),
                    fp.get("source"),
                ),
            )
            self._commit()
            return int(cur.lastrowid)

    @staticmethod
    def _fingerprint_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        for col, key in (
            ("open_ports_json", "open_ports"),
            ("services_json", "services"),
            ("protocols_json", "protocols"),
            ("methods_json", "methods"),
            ("evidence_json", "evidence"),
        ):
            if d.get(col):
                try:
                    d[key] = json.loads(d[col])
                except (TypeError, ValueError):
                    d[key] = None
            d.pop(col, None)
        return d

    def latest_fingerprint(self, ip: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM fingerprints WHERE ip = ? ORDER BY id DESC LIMIT 1",
                (ip,),
            ).fetchone()
        return self._fingerprint_row_to_dict(row) if row else None

    def fingerprint_history(self, ip: str, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM fingerprints WHERE ip = ? ORDER BY id DESC LIMIT ?",
                (ip, limit),
            ).fetchall()
        return [self._fingerprint_row_to_dict(r) for r in rows]

    def fingerprint_changes(self, ip: str) -> dict[str, Any]:
        """Diff between the two most recent fingerprints (changes over time)."""
        history = self.fingerprint_history(ip, limit=2)
        if len(history) < 2:
            return {"changes": [], "comparisons_available": len(history) >= 2}
        older, newer = history[1], history[0]
        tracked = ("os_family", "os_version", "device_type", "hostname",
                   "mac", "mac_vendor", "availability", "confidence")
        changes = []
        for key in tracked:
            if older.get(key) != newer.get(key):
                changes.append({
                    "field": key, "old": older.get(key), "new": newer.get(key),
                })
        old_ports = set(older.get("open_ports") or [])
        new_ports = set(newer.get("open_ports") or [])
        if old_ports != new_ports:
            changes.append({
                "field": "open_ports",
                "old": sorted(old_ports), "new": sorted(new_ports),
            })
        return {"changes": changes, "comparisons_available": True}

    # -- host timeline ---------------------------------------------------------

    def host_timeline(self, ip: str, limit: int = 100) -> dict[str, Any]:
        """Unified timeline: events, observations, and fingerprints."""
        with self._lock:
            events = [
                dict(r)
                for r in self._conn.execute(
                    """
                    SELECT ts, event_type, flow_id, src_ip, src_port,
                           dest_ip, dest_port, proto, app_proto
                    FROM events
                    WHERE src_ip = ? OR dest_ip = ?
                    ORDER BY ts_epoch DESC LIMIT ?
                    """,
                    (ip, ip, limit),
                ).fetchall()
            ]
            observations = [
                dict(r)
                for r in self._conn.execute(
                    """
                    SELECT ts, kind, success, detail_json
                    FROM observations WHERE host_ip = ?
                    ORDER BY ts_epoch DESC LIMIT ?
                    """,
                    (ip, limit),
                ).fetchall()
            ]
            fingerprints = [
                dict(r)
                for r in self._conn.execute(
                    """
                    SELECT created_at, os_family, os_version, device_type,
                           hostname, mac, confidence
                    FROM fingerprints WHERE ip = ?
                    ORDER BY id DESC LIMIT ?
                    """,
                    (ip, limit),
                ).fetchall()
            ]
        for o in observations:
            if o.get("detail_json"):
                try:
                    o["detail"] = json.loads(o.pop("detail_json"))
                except (TypeError, ValueError):
                    o.pop("detail_json", None)
        return {
            "ip": ip,
            "events": events,
            "observations": observations,
            "fingerprints": fingerprints,
        }

    # -- diagnostics listing ----------------------------------------------------

    def host_diagnostics(self, ip: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT created_at, tool, target, ok, result_json, error
                FROM diagnostics
                WHERE target = ?
                ORDER BY id DESC LIMIT ?
                """,
                (ip, limit),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            if d.get("result_json"):
                try:
                    d["result"] = json.loads(d.pop("result_json"))
                except (TypeError, ValueError):
                    d.pop("result_json", None)
            out.append(d)
        return out

    # -- stats ----------------------------------------------------------------

    def stats(self) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT (SELECT COUNT(*) FROM events) AS events,
                       (SELECT COUNT(*) FROM alerts) AS alerts,
                       (SELECT COUNT(*) FROM hosts) AS hosts,
                       (SELECT COUNT(*) FROM investigations) AS investigations,
                       (SELECT COUNT(*) FROM endpoint_agents WHERE status != 'revoked') AS agents,
                       (SELECT COUNT(*) FROM agent_tasks WHERE status = 'pending') AS pending_tasks
                """
            ).fetchone()
        return {k: int(row[k]) for k in row.keys()}

    # -- dashboard aggregates (read-only) ------------------------------------

    def dashboard_counts(self, since: float):
        with self._lock:
            return dict(self._conn.execute("""
                SELECT (SELECT count(*) FROM events) AS events,
                       (SELECT count(*) FROM events WHERE ts_epoch>=?) AS events_24h,
                       (SELECT count(*) FROM alerts) AS alerts,
                       (SELECT count(*) FROM alerts WHERE ts_epoch>=?) AS alerts_24h,
                       (SELECT count(*) FROM hosts) AS hosts,
                       (SELECT count(*) FROM agent_tasks WHERE status='pending') AS pending_tasks
                """, (since, since)).fetchone())

    def agent_status_counts(self, *, stale_before_epoch: float) -> dict[str, int]:
        """Count every endpoint without loading credentials or paginated rows."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT CASE
                    WHEN status = 'revoked' THEN 'revoked'
                    WHEN last_heartbeat_epoch IS NULL OR last_heartbeat_epoch = 0
                         OR last_heartbeat_epoch < ? THEN 'stale'
                    ELSE 'active' END AS state, COUNT(*) AS c
                FROM endpoint_agents GROUP BY state
                """, (stale_before_epoch,),
            ).fetchall()
        counts = {"active": 0, "stale": 0, "revoked": 0}
        counts.update({r["state"]: int(r["c"]) for r in rows})
        return {"total": sum(counts.values()), **counts}

    def investigation_status_counts(self) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT COALESCE(status, 'unknown') AS state, COUNT(*) AS c "
                "FROM investigations GROUP BY state"
            ).fetchall()
        counts = {r["state"]: int(r["c"]) for r in rows}
        return {"total": sum(counts.values()), **counts}

    def alert_severity_counts(self, since_epoch: float | None = None) -> list[dict[str, Any]]:
        """Alerts grouped by Suricata severity (1=fundamental … 4=low)."""
        cond, params = "", []
        if since_epoch is not None:
            cond = "WHERE ts_epoch >= ?"
            params = [since_epoch]
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT severity, COUNT(*) AS c FROM alerts {cond}
                GROUP BY severity ORDER BY severity
                """,
                params,
            ).fetchall()
        return [{"severity": int(r["severity"]), "count": int(r["c"])} for r in rows]

    def daily_activity_counts(self, days: int = 7) -> list[dict[str, Any]]:
        """Per-day counts of raw events, alerts and audit actions for the
        last ``days`` days (UTC) — the raw material for dashboard trends."""
        with self._lock:
            epoch_now = datetime.now(timezone.utc).timestamp()
            day_start = int(epoch_now // 86400) * 86400 - (days - 1) * 86400
            # Each day is an index range. Avoid sorting all seven days of raw events into groups.
            buckets = self._conn.execute("""
                WITH RECURSIVE days(start) AS (
                    SELECT ? UNION ALL SELECT start+86400 FROM days WHERE start+86400<=?
                )
                SELECT start,
                    (SELECT count(*) FROM events WHERE ts_epoch>=start AND ts_epoch<start+86400) AS events,
                    (SELECT count(*) FROM alerts WHERE ts_epoch>=start AND ts_epoch<start+86400) AS alerts
                FROM days""", (day_start, epoch_now))
            merged = {datetime.fromtimestamp(row["start"], timezone.utc).date().isoformat():
                      {"events": row["events"], "alerts": row["alerts"], "audit": 0} for row in buckets}
            audit_floor_iso = datetime.fromtimestamp(day_start - 86400, timezone.utc).date().isoformat()
            rows = self._conn.execute(
                """
                SELECT CAST((at_epoch / 86400.0) AS INTEGER) * 86400 AS day_epoch,
                       COUNT(*) AS c FROM (
                    SELECT CAST(strftime('%s', at) AS INTEGER) AS at_epoch
                    FROM admin_audit WHERE at >= ? AND at != ''
                ) WHERE at_epoch >= ?
                GROUP BY day_epoch
                """,
                (audit_floor_iso, day_start),
            ).fetchall()
            for r in rows:
                bucket = merged.setdefault(
                    datetime.fromtimestamp(r["day_epoch"], timezone.utc)
                    .date().isoformat(), {"events": 0, "alerts": 0, "audit": 0},
                )
                bucket["audit"] = int(r["c"])
        out = []
        for i in range(days):
            day = datetime.fromtimestamp(day_start + i * 86400, timezone.utc).date().isoformat()
            out.append({"date": day, **merged.get(day, {"events": 0, "alerts": 0, "audit": 0})})
        return out

    # =========================================================================
    # Endpoint agents (v3): identity, heartbeat, inventory
    # =========================================================================

    def create_agent(
        self,
        *,
        agent_id: str,
        token_hash: str,
        hostname: str | None,
        platform: str | None,
        agent_version: str | None,
        origin: str | None,
        heartbeat_interval: int,
        capabilities: list[str],
    ) -> dict[str, Any]:
        now = _now_iso()
        with self._lock:
            self._insert_agent_row(
                agent_id=agent_id, token_hash=token_hash, hostname=hostname,
                platform=platform, agent_version=agent_version, origin=origin,
                heartbeat_interval=heartbeat_interval, capabilities=capabilities,
                now=now,
            )
            self._commit()
        return self.get_agent(agent_id)  # type: ignore[return-value]

    def _insert_agent_row(
        self, *, agent_id: str, token_hash: str, hostname: str | None,
        platform: str | None, agent_version: str | None, origin: str | None,
        heartbeat_interval: int, capabilities: list[str], now: str,
    ) -> None:
        """Plain INSERT (must be called while ``self._lock`` is held)."""
        self._conn.execute(
            """
            INSERT INTO endpoint_agents(
                id, hostname, platform, agent_version, status, token_hash,
                enrolled_at, enrolled_origin, heartbeat_interval,
                capabilities_json, last_heartbeat_at, last_heartbeat_epoch
            ) VALUES(?,?,?,?, 'enrolled', ?,?,?,?,?,?,?)
            """,
            (
                agent_id, hostname, platform, agent_version, token_hash, now,
                origin, heartbeat_interval,
                json.dumps(capabilities, ensure_ascii=False), now,
                datetime.now(timezone.utc).timestamp(),
            ),
        )

    @staticmethod
    def _agent_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        for col, key in (
            ("capabilities_json", "capabilities"),
            ("claimed_ips_json", "claimed_ips"),
        ):
            if d.get(col):
                try:
                    d[key] = json.loads(d[col])
                except (TypeError, ValueError):
                    d[key] = None
            d.pop(col, None)
        return d

    def get_agent(self, agent_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                f"SELECT {_AGENT_SUMMARY_COLUMNS}, token_hash FROM endpoint_agents WHERE id = ?", (agent_id,)
            ).fetchone()
        return self._agent_row_to_dict(row) if row else None

    def get_agent_id_by_token_hash(self, token_hash: str) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT id FROM endpoint_agents WHERE token_hash = ?", (token_hash,)
            ).fetchone()
        return row["id"] if row else None

    def list_agents(
        self, *, limit: int = 200, offset: int = 0, include_revoked: bool = False
    ) -> list[dict[str, Any]]:
        cond = "" if include_revoked else "WHERE status != 'revoked'"
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT id, hostname, platform, agent_version, status, enrolled_at,
                       revoked_at, last_heartbeat_at, last_heartbeat_epoch,
                       heartbeat_interval, capabilities_json, claimed_ips_json,
                       latest_inventory_at
                FROM endpoint_agents {cond}
                ORDER BY last_heartbeat_epoch DESC LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()
        return [self._agent_row_to_dict(r) for r in rows]

    def agent_directory(self, *, stale_before, include_revoked, search, state, platform,
                        sort, descending, limit, offset):
        # Match the public directory states. Column and direction come from closed sets.
        state_expr = ("CASE WHEN status='revoked' THEN 'revoked' WHEN COALESCE(last_heartbeat_epoch,0)<? "
                      "THEN 'stale' ELSE 'active' END")
        fields = ("id,hostname,platform,agent_version,status,enrolled_at,revoked_at,last_heartbeat_at,"
                  "last_heartbeat_epoch,heartbeat_interval,capabilities_json,claimed_ips_json,latest_inventory_at")
        order = {"status": "CASE state WHEN 'active' THEN 0 WHEN 'stale' THEN 1 ELSE 2 END",
                 "platform": "platform COLLATE NOCASE", "hostname": "hostname COLLATE NOCASE",
                 "enrolled_at": "enrolled_at", "last_heartbeat_at": "last_heartbeat_epoch"}[sort]
        where, params = ["1=1"], [stale_before]
        if not include_revoked:
            where.append("status != 'revoked'")
        if state:
            where.append("state=?")
            params.append(state)
        if platform:
            where.append("instr(lower(platform),lower(?))>0")
            params.append(platform)
        if search:
            where.append("(instr(lower(hostname),lower(?))>0 OR instr(lower(id),lower(?))>0 "
                         "OR instr(lower(claimed_ips_json),lower(?))>0)")
            params.extend([search] * 3)
        source = f" FROM (SELECT {fields},{state_expr} AS state FROM endpoint_agents) WHERE " + " AND ".join(where)
        with self._lock:
            counts = self.agent_status_counts(stale_before_epoch=stale_before)
            total = self._conn.execute("SELECT count(*)" + source, params).fetchone()[0]
            rows = self._conn.execute("SELECT *" + source + f" ORDER BY {order} {'DESC' if descending else 'ASC'},"
                                      " id LIMIT ? OFFSET ?", [*params, limit, offset]).fetchall()
        return [self._agent_row_to_dict(row) for row in rows], total, counts

    def agent_heartbeat(
        self,
        agent_id: str,
        *,
        claimed_ips: list[str] | None = None,
        heartbeat_interval: int | None = None,
        agent_version: str | None = None,
        hostname: str | None = None,
        platform: str | None = None,
        capabilities: list[str] | None = None,
        stale_after: int | None = None,
    ) -> bool:
        now = _now_iso()
        now_epoch = datetime.now(timezone.utc).timestamp()
        with self.transaction():
            if stale_after is not None:
                self._conn.execute("""INSERT OR IGNORE INTO endpoint_heartbeat_gaps
                    SELECT id,last_heartbeat_epoch,last_heartbeat_epoch+?,?
                    FROM endpoint_agents WHERE id=? AND status='active'
                      AND last_heartbeat_epoch>0 AND last_heartbeat_epoch<?""",
                    (stale_after, now_epoch, agent_id, now_epoch - stale_after))
            cur = self._conn.execute(
                """
                UPDATE endpoint_agents SET
                    last_heartbeat_at = ?, last_heartbeat_epoch = ?,
                    status = CASE WHEN status IN ('enrolled', 'stale', 'active')
                                  THEN 'active' ELSE status END,
                    claimed_ips_json = COALESCE(?, claimed_ips_json),
                    heartbeat_interval = COALESCE(?, heartbeat_interval),
                    agent_version = COALESCE(?, agent_version),
                    hostname = COALESCE(?, hostname),
                    platform = COALESCE(?, platform),
                    capabilities_json = COALESCE(?, capabilities_json)
                WHERE id = ? AND status != 'revoked'
                  AND (last_heartbeat_epoch IS NULL OR last_heartbeat_epoch <= ?)
                """,
                (
                    now, now_epoch,
                    json.dumps(claimed_ips, ensure_ascii=False) if claimed_ips is not None else None,
                    heartbeat_interval, agent_version, hostname, platform,
                    json.dumps([c for c in capabilities if isinstance(c, str)][:20],
                               ensure_ascii=False) if capabilities is not None else None,
                    agent_id, now_epoch,
                ),
            )
            # A concurrent heartbeat can already have recorded a newer time.
            return bool(cur.rowcount) or self._conn.execute(
                "SELECT 1 FROM endpoint_agents WHERE id=? AND status!='revoked'", (agent_id,)
            ).fetchone() is not None

    def revoke_agent(self, agent_id: str, notes: str | None = None) -> bool:
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE endpoint_agents
                SET status = 'revoked', revoked_at = ?,
                    notes = COALESCE(?, notes),
                    token_hash = 'revoked:' || id
                WHERE id = ? AND status != 'revoked'
                """,
                (_now_iso(), notes, agent_id),
            )
            self._commit()
        return cur.rowcount > 0

    def store_inventory(
        self, agent_id: str, payload: dict[str, Any], max_history: int = 20, *, collected_epoch: float | None = None,
    ) -> None:
        now = (_now_iso() if collected_epoch is None else
               datetime.fromtimestamp(collected_epoch, timezone.utc).isoformat(timespec="milliseconds"))
        blob = json.dumps(payload, ensure_ascii=False, default=str)
        with self._lock:
            self._conn.execute(
                "INSERT INTO agent_inventories(agent_id, collected_at, payload_json)"
                " VALUES(?,?,?)",
                (agent_id, now, blob),
            )
            self._conn.execute(
                """
                UPDATE endpoint_agents SET
                    latest_inventory_json = ?, latest_inventory_at = ?
                WHERE id=? AND (? IS NULL OR latest_inventory_at IS NULL OR julianday(latest_inventory_at)<=julianday(?))
                """,
                (blob, now, agent_id, collected_epoch, now),
            )
            # bounded history per agent
            self._conn.execute(
                """
                DELETE FROM agent_inventories WHERE agent_id = ? AND id NOT IN (
                    SELECT id FROM agent_inventories WHERE agent_id = ?
                    ORDER BY id DESC LIMIT ?
                )
                """,
                (agent_id, agent_id, max_history),
            )
            self._commit()

    def get_latest_inventory(self, agent_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT latest_inventory_json, latest_inventory_at FROM endpoint_agents"
                " WHERE id = ?",
                (agent_id,),
            ).fetchone()
        if not row or not row["latest_inventory_json"]:
            return None
        try:
            payload = json.loads(row["latest_inventory_json"])
        except (TypeError, ValueError):
            return None
        return {"collected_at": row["latest_inventory_at"], "inventory": payload}

    def list_inventory_history(self, agent_id: str, limit: int = 10, *, compact: bool = False) -> list[dict[str, Any]]:
        projection = "id, collected_at" if compact else "id, collected_at, payload_json"
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {projection} FROM agent_inventories"
                " WHERE agent_id = ? ORDER BY id DESC LIMIT ?",
                (agent_id, limit),
            ).fetchall()
        if compact:
            return [dict(row) for row in rows]
        out = []
        for r in rows:
            try:
                payload = json.loads(r["payload_json"])
            except (TypeError, ValueError):
                payload = None
            out.append({"id": r["id"], "collected_at": r["collected_at"], "inventory": payload})
        return out

    # -- network observations ---------------------------------------------------

    def record_network_observations(self, agent_id: str, observations: list[dict[str, Any]], *, observed_epoch: float | None = None) -> None:
        """Upsert one row per (agent, interface, cidr); refreshes last_seen."""
        now_epoch = time.time() if observed_epoch is None else observed_epoch
        now = datetime.fromtimestamp(now_epoch, timezone.utc).isoformat(timespec="milliseconds")
        with self._lock:
            for o in observations:
                cidr = str(o.get("cidr") or "").strip()
                iface = str(o.get("interface") or "").strip()
                if not cidr or not iface:
                    continue
                self._conn.execute(
                    """
                    INSERT INTO network_observations(
                        agent_id, interface, cidr, classification, connected,
                        source, first_seen, last_seen, last_epoch
                    ) VALUES(?,?,?,?,?,?,?, ?, ?)
                    ON CONFLICT(agent_id, interface, cidr) DO UPDATE SET
                        classification = excluded.classification,
                        connected = excluded.connected,
                        last_seen = excluded.last_seen,
                        last_epoch = excluded.last_epoch
                    WHERE excluded.last_epoch >= network_observations.last_epoch
                    """,
                    (
                        agent_id, iface, cidr,
                        o.get("classification"),
                        1 if o.get("connected", True) else 0,
                        o.get("source", "agent"),
                        now, now, now_epoch,
                    ),
                )
            self._commit()

    def list_network_observations(
        self, *, agent_id: str | None = None, limit: int = 500, offset: int = 0
    ) -> list[dict[str, Any]]:
        cond, params = "", []
        if agent_id:
            cond = "WHERE agent_id = ?"
            params.append(agent_id)
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT id, agent_id, interface, cidr, classification, connected,
                       source, first_seen, last_seen, last_epoch
                FROM network_observations {cond}
                ORDER BY last_epoch DESC LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
        return [dict(r) for r in rows]

    # =========================================================================
    # Task queue (v3): signed administration tasks + diagnostic tasks
    # =========================================================================

    def create_task(
        self,
        *,
        task_id: str,
        agent_id: str,
        type: str,
        params: dict[str, Any] | None = None,
        origin: str = "admin",
        created_by: str | None = None,
        timeout_seconds: int = 60,
        ttl_seconds: int = 300,
        priority: int = 5,
    ) -> dict[str, Any]:
        now = _now_iso()
        now_epoch = datetime.now(timezone.utc).timestamp()
        expiry_epoch = now_epoch + max(1, int(ttl_seconds))
        expiry_iso = datetime.fromtimestamp(expiry_epoch, timezone.utc).isoformat(timespec="seconds")
        session_id = command_id = None
        if type in {"console_session", "console_command", "console_terminate"}:
            session_id = (params or {}).get("session_id")
            command_id = (params or {}).get("command_id")
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO agent_tasks(
                    id, agent_id, type, params_json, status, priority, origin,
                    created_by, created_at, created_epoch, expires_at,
                    expiry_epoch, timeout_seconds, console_session_id, console_command_id
                ) VALUES(?,?,?,?, 'pending', ?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    task_id, agent_id, type,
                    json.dumps(params or {}, ensure_ascii=False, default=str),
                    priority, origin, created_by, now, now_epoch,
                    expiry_iso, expiry_epoch, timeout_seconds, session_id, command_id,
                ),
            )
            self._commit()
        return self.get_task(task_id)  # type: ignore[return-value]

    def expire_due_tasks(self, now_epoch: float | None = None, *, limit: int = 64) -> int:
        """Expire one bounded batch without touching terminal task history."""
        now_epoch = time.time() if now_epoch is None else now_epoch
        now = _now_iso()
        params = (now, now_epoch, max(1, min(500, int(limit))))
        with self._lock:
            if not self._conn.execute(
                "SELECT 1 FROM agent_tasks INDEXED BY idx_endpoint_task_due WHERE status IN ('pending','dispatched') "
                "AND expiry_epoch IS NOT NULL AND expiry_epoch<=? LIMIT 1", (now_epoch,),
            ).fetchone():
                return 0
        with self.transaction():
            rows = self._conn.execute(
                """
                UPDATE agent_tasks SET status='expired', finished_at=?,
                    error=COALESCE(error, 'task expired before completion')
                WHERE id IN (
                    SELECT id FROM agent_tasks INDEXED BY idx_endpoint_task_due WHERE status IN ('pending', 'dispatched')
                        AND expiry_epoch IS NOT NULL AND expiry_epoch <= ?
                    ORDER BY expiry_epoch, id LIMIT ?
                )
                RETURNING type, console_session_id, console_command_id
                """,
                params,
            ).fetchall()
            for row in rows:
                self._expire_console_task(row, now)
        return len(rows)

    def _expire_console_task(self, row, now):
        if row["type"] == "console_session" and row["console_session_id"]:
            self._conn.execute(
                "UPDATE console_sessions SET status='failed', closed_at=?, error='session start task expired' WHERE id=? AND status='creating'",
                (now, row["console_session_id"]),
            )
        elif row["type"] == "console_command" and row["console_command_id"]:
            self._conn.execute(
                "UPDATE console_commands SET status='failed', finished_at=?, error='command task expired' "
                "WHERE id=? AND status IN ('queued', 'dispatched', 'running', 'cancelling')",
                (now, row["console_command_id"]),
            )
        elif row["type"] == "console_terminate" and row["console_session_id"]:
            self.update_console_session(row["console_session_id"], status="lost",
                                        expected=("terminating",), error="console termination task expired")
            if row["console_command_id"]:
                self.cancel_console_tasks(row["console_session_id"], "console cancellation timed out",
                                          command_id=row["console_command_id"])

    def expire_task_if_due(self, task_id: str, now_epoch: float) -> bool:
        with self._lock:
            now = _now_iso()
            row = self._conn.execute(
                "UPDATE agent_tasks SET status='expired', finished_at=?, "
                "error=COALESCE(error, 'task expired before completion') "
                "WHERE id=? AND status IN ('pending', 'dispatched') AND expiry_epoch<=? "
                "RETURNING type, console_session_id, console_command_id",
                (now, task_id, now_epoch),
            ).fetchall()
            if row:
                self._expire_console_task(row[0], now)
            self._commit()
        return bool(row)

    def claim_next_task(
        self, agent_id: str, *, allowed_types: list[str], now_epoch: float | None = None,
        poll_id: str | None = None,
    ) -> dict[str, Any] | None:
        """Claim an eligible task with a conditional write. Empty polls take no write lock."""
        if not allowed_types:
            return None
        live_time = now_epoch is None
        now_epoch = time.time() if live_time else now_epoch
        placeholders = ",".join("?" for _ in allowed_types)
        select = f"""
            SELECT t.id FROM agent_tasks AS t
            WHERE t.agent_id=? AND t.status='pending' AND t.type IN ({placeholders})
                AND (t.expiry_epoch IS NULL OR t.expiry_epoch > ?)
                AND (t.type!='console_command' OR t.console_session_id IS NULL OR NOT EXISTS (
                    SELECT 1 FROM agent_tasks AS running
                    WHERE running.console_session_id=t.console_session_id AND running.type='console_command'
                        AND running.status='dispatched'
                        AND (running.expiry_epoch IS NULL OR running.expiry_epoch > ?)
                ))
            ORDER BY t.priority, t.created_epoch, t.id LIMIT 1
        """
        params = (agent_id, *allowed_types, now_epoch, now_epoch)

        def previous_claim():
            if poll_id:
                return self._conn.execute(
                    f"SELECT {_TASK_SUMMARY_COLUMNS}, params_json FROM agent_tasks "
                    "WHERE agent_id=? AND dispatch_poll_id=?",
                    (agent_id, poll_id),
                ).fetchone()
            return None

        def wire_row(row):
            if (row["status"] != "dispatched" or row["type"] not in allowed_types
                    or (row["expiry_epoch"] is not None and row["expiry_epoch"] <= now_epoch)):
                return None
            return self._task_row_to_dict(row)

        with self._lock:
            previous = previous_claim()
            if previous:
                return wire_row(previous)
            if self._conn.execute(select, params).fetchone() is None:
                return None
        with self.transaction():
            if live_time:
                now_epoch = time.time()
                params = (agent_id, *allowed_types, now_epoch, now_epoch)
            # Re-select under the writer lock so concurrent claimers can each
            # take a different task. A timed-out replay gets the same task.
            previous = previous_claim()
            if previous:
                row = previous
            else:
                row = self._conn.execute(
                    f"UPDATE agent_tasks SET status='dispatched', dispatched_at=?, "
                    f"attempt=attempt+1, dispatch_poll_id=? WHERE id=({select}) "
                    f"RETURNING {_TASK_SUMMARY_COLUMNS}, params_json, console_session_id, console_command_id",
                    (_now_iso(), poll_id, *params),
                ).fetchone()
                if row and row["type"] == "console_command" and row["console_command_id"]:
                    self._conn.execute(
                        "UPDATE console_commands SET status='dispatched' WHERE id=? AND status='queued'",
                        (row["console_command_id"],),
                    )
                    if row["console_session_id"]:
                        self.update_console_session(row["console_session_id"], touch=True)
        return wire_row(row) if row else None

    def get_task(self, task_id: str, *, compact: bool = False, include_params: bool = False,
                 include_receipt: bool = True) -> dict[str, Any] | None:
        columns = (_TASK_SUMMARY_COLUMNS + (", params_json" if include_params else "")
                   if compact else _TASK_SUMMARY_COLUMNS + ", params_json, result_json")
        with self._lock:
            row = self._conn.execute(
                f"SELECT {columns} FROM agent_tasks WHERE id = ?", (task_id,)
            ).fetchone()
        if row is None:
            return None
        task = self._task_row_to_dict(row)
        if include_receipt and task["status"] in {"succeeded", "failed", "expired", "cancelled"}:
            receipt = self.get_task_result_receipt(task_id, include_late=not compact)
            if receipt:
                task["result_delivery"] = {k: receipt[k] for k in ("result_id", "received_at", "disposition")}
                if receipt.get("late_result_json"):
                    task["late_result"] = json.loads(receipt["late_result_json"])
        return task

    @staticmethod
    def _task_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        metadata = d.pop("result_metadata_json", None)
        if metadata:
            d["result_metadata"] = json.loads(metadata)
        d.pop("console_command_id", None)
        d.pop("console_session_id", None)
        if d.get("params_json"):
            try:
                d["params"] = json.loads(d.pop("params_json"))
            except (TypeError, ValueError):
                d["params"] = None
        else:
            d.pop("params_json", None)
        if d.get("result_json"):
            try:
                d["result"] = json.loads(d.pop("result_json"))
            except (TypeError, ValueError):
                d["result"] = None
        else:
            d.pop("result_json", None)
        return d

    def complete_task(
        self,
        task_id: str,
        *,
        ok: bool,
        result: dict[str, Any] | None,
        error: str | None = None,
        max_result_bytes: int = 256 * 1024,
        duration_ms: float | None = None,
        result_metadata: dict | None = None,
        compact: bool = False,
    ) -> dict[str, Any]:
        """Record a task result exactly once.

        Returns the updated task; the result is stored only when the task was
        in 'dispatched' state (replay/duplicate submissions are rejected by
        the caller via ``task['accepted']``)."""
        blob = json.dumps(result or {}, ensure_ascii=False, default=str)
        truncated = len(blob.encode("utf-8")) > max_result_bytes
        if truncated:
            blob = json.dumps(
                {"truncated": True, "excerpt": blob[: max_result_bytes // 8]},
                ensure_ascii=False,
            )
        now = _now_iso()
        status = "succeeded" if ok else "failed"
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE agent_tasks SET status = ?, finished_at = ?,
                       result_json = ?, result_truncated = ?, error = ?, duration_ms = ?, result_metadata_json = ?
                WHERE id = ? AND status = 'dispatched'
                """,
                (status, now, blob, int(truncated or bool((result or {}).get("truncated"))), error,
                 duration_ms, json.dumps(result_metadata) if result_metadata else None, task_id),
            )
            self._commit()
            accepted = cur.rowcount == 1
        task = self.get_task(task_id, compact=compact, include_params=compact, include_receipt=False) or {}
        task["accepted"] = accepted
        if not accepted:
            task["rejection_reason"] = (
                f"task status is '{task.get('status')}', not 'dispatched'; "
                "result was not stored"
            )
        return task

    def get_result_receipt(self, result_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT result_id, task_id, agent_id, payload_sha256, received_at, disposition "
                "FROM agent_result_receipts WHERE result_id=?", (result_id,),
            ).fetchone()
        return dict(row) if row else None

    def get_task_result_receipt(self, task_id: str, *, include_late: bool = True) -> dict[str, Any] | None:
        columns = "result_id, task_id, agent_id, payload_sha256, received_at, disposition"
        if include_late:
            columns += ", late_result_json"
        with self._lock:
            row = self._conn.execute(f"SELECT {columns} FROM agent_result_receipts WHERE task_id=?", (task_id,)).fetchone()
        return dict(row) if row else None

    def get_snapshot_receipt(self, agent_id: str, kind: str, delivery_id: str):
        with self._lock:
            return self._conn.execute(
                "SELECT digest, summary_json FROM agent_snapshot_receipts WHERE agent_id=? AND kind=? AND delivery_id=?",
                (agent_id, kind, delivery_id),
            ).fetchone()

    def record_snapshot_receipt(self, agent_id: str, kind: str, delivery_id: str, digest: str, summary: dict):
        with self._lock:
            self._conn.execute(
                "INSERT INTO agent_snapshot_receipts(agent_id, kind, delivery_id, digest, summary_json) VALUES (?,?,?,?,?)",
                (agent_id, kind, delivery_id, digest, json.dumps(summary)),
            )
            # Retain more receipts than the Agent can have queued in one lane.
            self._conn.execute(
                "DELETE FROM agent_snapshot_receipts WHERE agent_id=? AND kind=? AND id < ("
                "SELECT id FROM agent_snapshot_receipts WHERE agent_id=? AND kind=? ORDER BY id DESC LIMIT 1 OFFSET 127)",
                (agent_id, kind, agent_id, kind),
            )
            self._commit()

    def store_screenshot(self, task_id: str, png: bytes, *, byte_budget: int) -> bool:
        """Caller commits the artifact with its task result and receipt."""
        with self._lock:
            count, size = self._conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM agent_screenshot_artifacts"
            ).fetchone()
            if count >= 4096 or size + len(png) > byte_budget:
                return False
            self._conn.execute(
                "INSERT INTO agent_screenshot_artifacts(task_id, png, size_bytes, created_epoch) VALUES (?,?,?,?)",
                (task_id, png, len(png), time.time()),
            )
            self._commit()
        return True

    def read_screenshot(self, task_id: str) -> bytes | None:
        with self._lock:
            row = self._conn.execute("SELECT png FROM agent_screenshot_artifacts WHERE task_id=?", (task_id,)).fetchone()
        return row["png"] if row else None

    def count_expired_screenshots(self, expires_before: float) -> int:
        with self._lock:
            return self._conn.execute(
                "SELECT COUNT(*) FROM agent_screenshot_artifacts WHERE created_epoch<?", (expires_before,),
            ).fetchone()[0]

    def purge_expired_screenshots(self, expires_before: float, limit: int) -> int:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM agent_screenshot_artifacts WHERE task_id IN (SELECT task_id "
                "FROM agent_screenshot_artifacts WHERE created_epoch<? ORDER BY created_epoch LIMIT ?)",
                (expires_before, limit),
            )
            self._commit()
        return cur.rowcount

    def record_result_receipt(self, *, result_id: str, task_id: str, agent_id: str,
                              digest: str, disposition: str, late_result: dict | None = None) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO agent_result_receipts VALUES(?,?,?,?,?,?,?)",
                (result_id, task_id, agent_id, digest, _now_iso(), disposition,
                 json.dumps(late_result, ensure_ascii=False) if late_result is not None else None),
            )
            self._commit()

    def list_tasks(
        self,
        *,
        agent_id: str | None = None,
        status: str | None = None,
        task_type: str | None = None,
        limit: int = 100,
        offset: int = 0,
        compact: bool = True,
    ) -> tuple[list[dict[str, Any]], int]:
        where: list[str] = []
        params: list[Any] = []
        if agent_id:
            where.append("agent_id = ?")
            params.append(agent_id)
        if status:
            where.append("status = ?")
            params.append(status)
        if task_type:
            where.append("type = ?")
            params.append(task_type)
        cond = ("WHERE " + " AND ".join(where)) if where else ""
        columns = _TASK_SUMMARY_COLUMNS if compact else _TASK_SUMMARY_COLUMNS + ", params_json, result_json"
        with self._lock:
            total = self._conn.execute(
                f"SELECT COUNT(*) AS c FROM agent_tasks {cond}", params
            ).fetchone()["c"]
            rows = self._conn.execute(
                f"""
                SELECT {columns} FROM agent_tasks {cond}
                ORDER BY created_epoch DESC, id DESC LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
        return [self._task_row_to_dict(r) for r in rows], int(total)

    def cancel_task(self, task_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE agent_tasks SET status = 'cancelled', finished_at = ?, "
                "error = COALESCE(error, 'cancelled by administrator') "
                "WHERE id = ? AND status IN ('pending', 'dispatched')",
                (_now_iso(), task_id),
            )
            self._commit()
        return cur.rowcount > 0

    def pending_task_count(self, agent_id: str) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS c FROM agent_tasks WHERE agent_id=? AND status='pending' "
                "AND (expiry_epoch IS NULL OR expiry_epoch > ?)",
                (agent_id, time.time()),
            ).fetchone()
        return int(row["c"])

    # -- admin audit ---------------------------------------------------------------

    def record_audit(
        self,
        *,
        actor: str,
        action: str,
        target: str | None = None,
        outcome: str = "ok",
        detail: dict[str, Any] | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO admin_audit(at, actor, action, target, outcome, detail_json)
                VALUES(?,?,?,?,?,?)
                """,
                (
                    _now_iso(), actor, action, target, outcome,
                    json.dumps(detail, ensure_ascii=False, default=str) if detail else None,
                ),
            )
            self._commit()

    # -- enrollment tokens -----------------------------------------------------

    def create_enrollment_token(
        self, *, token_hash: str, ttl_seconds: int, created_by: str | None
    ) -> dict[str, Any]:
        now_epoch = datetime.now(timezone.utc).timestamp()
        expiry_epoch = now_epoch + max(60, int(ttl_seconds))
        now = _now_iso()
        expiry_iso = datetime.fromtimestamp(expiry_epoch, timezone.utc).isoformat(timespec="seconds")
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO enrollment_tokens(
                    token_hash, created_at, created_by, expires_at, expiry_epoch
                ) VALUES(?,?,?,?,?)
                """,
                (token_hash, now, created_by, expiry_iso, expiry_epoch),
            )
            self._commit()
        return {"created_at": now, "expires_at": expiry_iso, "expiry_epoch": expiry_epoch}

    def consume_enrollment_token(self, token_hash: str, agent_id: str) -> bool:
        """Atomically mark a valid, unused, unexpired token as consumed."""
        now_epoch = datetime.now(timezone.utc).timestamp()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE enrollment_tokens SET used_by = ?, used_at = ?
                WHERE token_hash = ? AND used_by IS NULL AND expiry_epoch >= ?
                """,
                (agent_id, _now_iso(), token_hash, now_epoch),
            )
            self._commit()
        return cur.rowcount > 0

    def list_enrollment_tokens(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT token_hash, created_at, created_by, expires_at, used_by, used_at
                FROM enrollment_tokens ORDER BY created_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {**dict(r), "token_hash": r["token_hash"][:12] + "…"} for r in rows
        ]

    def purge_expired_enrollment_tokens(self) -> int:
        now_epoch = datetime.now(timezone.utc).timestamp()
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM enrollment_tokens WHERE expiry_epoch < ? - 7 * 86400",
                (now_epoch,),
            )
            self._commit()
        return cur.rowcount

    # -- enrollment requests (auto-registration with admin approval) -----------

    @staticmethod
    def _enrollment_request_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        for col, key in (("platform_json", "platform"), ("claimed_ips_json", "claimed_ips")):
            if d.get(col):
                try:
                    d[key] = json.loads(d[col])
                except (TypeError, ValueError):
                    d[key] = None
            d.pop(col, None)
        return d

    def create_enrollment_request(
        self,
        *,
        request_id: str,
        identity_key_hash: str,
        hostname: str | None,
        platform: dict[str, Any],
        agent_version: str | None,
        claimed_ips: list[str],
        mac: str | None,
        gateway: str | None,
        ttl_seconds: int,
    ) -> dict[str, Any]:
        now = _now_iso()
        now_epoch = datetime.now(timezone.utc).timestamp()
        expiry_epoch = now_epoch + max(60, int(ttl_seconds))
        expiry_iso = datetime.fromtimestamp(expiry_epoch, timezone.utc).isoformat(timespec="seconds")
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO enrollment_requests(
                    id, identity_key_hash, hostname, platform_json, agent_version,
                    claimed_ips_json, mac, gateway, status,
                    requested_at, requested_epoch, updated_at, expires_at, expiry_epoch
                ) VALUES(?,?,?,?,?,?,?,?, 'PENDING_APPROVAL', ?,?,?,?,?)
                """,
                (
                    request_id, identity_key_hash, hostname,
                    json.dumps(platform, ensure_ascii=False, default=str),
                    agent_version,
                    json.dumps(claimed_ips, ensure_ascii=False) if claimed_ips else None,
                    mac, gateway, now, now_epoch, now, expiry_iso, expiry_epoch,
                ),
            )
            self._commit()
        return self.get_enrollment_request(request_id)  # type: ignore[return-value]

    def get_enrollment_request(self, request_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM enrollment_requests WHERE id = ?", (request_id,)
            ).fetchone()
        return self._enrollment_request_row_to_dict(row) if row else None

    def get_enrollment_request_by_identity_hash(self, identity_key_hash: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM enrollment_requests WHERE identity_key_hash = ?",
                (identity_key_hash,),
            ).fetchone()
        return self._enrollment_request_row_to_dict(row) if row else None

    def refresh_enrollment_request(
        self,
        request_id: str,
        *,
        hostname: str | None,
        platform: dict[str, Any],
        agent_version: str | None,
        claimed_ips: list[str],
        mac: str | None,
        gateway: str | None,
        expiry_epoch: float,
        identity_key_hash: str | None = None,
    ) -> None:
        """A re-introducing agent refreshes its pending request in place.

        ``identity_key_hash`` re-binds the proof key (used when the agent kept
        its ``request_id`` but regenerated the identity key); it never changes
        the request row's id, so re-announces cannot create extra rows."""
        now = _now_iso()
        now_epoch = datetime.now(timezone.utc).timestamp()
        expiry_iso = datetime.fromtimestamp(expiry_epoch, timezone.utc).isoformat(timespec="seconds")
        with self._lock:
            self._conn.execute(
                """
                UPDATE enrollment_requests SET
                    hostname = ?, platform_json = ?, agent_version = ?,
                    claimed_ips_json = ?, mac = ?, gateway = ?,
                    identity_key_hash = COALESCE(?, identity_key_hash),
                    requested_at = ?, requested_epoch = ?,
                    expires_at = ?, expiry_epoch = ?, updated_at = ?
                WHERE id = ? AND status = 'PENDING_APPROVAL'
                """,
                (
                    hostname, json.dumps(platform, ensure_ascii=False, default=str),
                    agent_version,
                    json.dumps(claimed_ips, ensure_ascii=False) if claimed_ips else None,
                    mac, gateway, identity_key_hash, now, now_epoch,
                    expiry_iso, expiry_epoch, now,
                    request_id,
                ),
            )
            self._commit()

    def review_enrollment_request(
        self, request_id: str, *, approve: bool, reviewed_by: str, reason: str | None = None
    ) -> dict[str, Any] | None:
        now = _now_iso()
        status = "APPROVED" if approve else "REJECTED"
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE enrollment_requests SET status = ?, reviewed_by = ?,
                       reviewed_at = ?, reject_reason = ?, updated_at = ?
                WHERE id = ? AND status = 'PENDING_APPROVAL' AND expiry_epoch >= ?
                """,
                (status, reviewed_by, now, None if approve else (reason or None), now, request_id,
                 datetime.now(timezone.utc).timestamp()),
            )
            self._commit()
        if cur.rowcount != 1:
            return None
        return self.get_enrollment_request(request_id)

    def mark_enrollment_request_enrolled(self, request_id: str, *, agent_id: str) -> None:
        with self._lock:
            self._conn.execute(
                """
                UPDATE enrollment_requests SET status = 'ENROLLED',
                       enrolled_agent_id = ?, updated_at = ?
                WHERE id = ? AND status = 'APPROVED'
                """,
                (agent_id, _now_iso(), request_id),
            )
            self._commit()

    def revive_enrollment_request(
        self, request_id: str, *, identity_key_hash: str, hostname: str | None,
        platform: dict[str, Any],
        agent_version: str | None, claimed_ips: list[str], mac: str | None,
        gateway: str | None, expiry_epoch: float,
    ) -> None:
        """Re-open an existing request row (REJECTED, or ENROLLED whose agent
        was revoked): back to PENDING_APPROVAL with fresh declared data. The
        previous decision/audit rows are preserved in admin_audit."""
        expiry_iso = datetime.fromtimestamp(expiry_epoch, timezone.utc).isoformat(
            timespec="seconds")
        with self._lock:
            self._conn.execute(
                """
                UPDATE enrollment_requests SET
                    status = 'PENDING_APPROVAL', hostname = ?, platform_json = ?,
                    agent_version = ?, claimed_ips_json = ?, mac = ?, gateway = ?,
                    identity_key_hash = ?,
                    requested_at = ?, requested_epoch = ?, updated_at = ?,
                    expires_at = ?, expiry_epoch = ?,
                    reviewed_by = NULL, reviewed_at = NULL,
                    reject_reason = NULL
                WHERE id = ?
                """,
                (
                    hostname,
                    json.dumps(platform, ensure_ascii=False, default=str),
                    agent_version,
                    json.dumps(claimed_ips, ensure_ascii=False) if claimed_ips else None,
                    mac, gateway,
                    identity_key_hash,
                    _now_iso(), datetime.now(timezone.utc).timestamp(), _now_iso(),
                    expiry_iso, expiry_epoch, request_id,
                ),
            )
            self._commit()

    def complete_enrollment_request(
        self,
        request_id: str,
        *,
        agent_id: str,
        token_hash: str,
        hostname: str | None,
        platform_os_family: str | None,
        agent_version: str | None,
        heartbeat_interval: int,
        capabilities: list[str],
    ) -> tuple[str, str | None]:
        """Atomically turn an APPROVED request into a permanent agent.

        The APPROVED→ENROLLED transition, the agent INSERT and the assignment
        happen inside one locked block, so two concurrent claim pollers can
        never produce two agents from one approval. Returns
        (outcome, existing_agent_id): outcome is ``created`` (this call did
        the work), ``already_enrolled`` (another claim got there first —
        existing_agent_id is set), or ``unavailable`` (request no longer
        APPROVED, e.g. reviewed/expired between calls)."""
        now = _now_iso()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM enrollment_requests WHERE id = ?", (request_id,)
            ).fetchone()
            if row is None:
                return ("unavailable", None)
            status = row["status"]
            if status == "ENROLLED":
                return ("already_enrolled", row["enrolled_agent_id"])
            if status != "APPROVED":
                return ("unavailable", None)
            self._insert_agent_row(
                agent_id=agent_id, token_hash=token_hash, hostname=hostname,
                platform=platform_os_family, agent_version=agent_version,
                origin="auto-registration", heartbeat_interval=heartbeat_interval,
                capabilities=capabilities, now=now,
            )
            self._conn.execute(
                """
                UPDATE enrollment_requests SET status = 'ENROLLED',
                       enrolled_agent_id = ?, updated_at = ? WHERE id = ?
                """,
                (agent_id, now, request_id),
            )
            self._commit()
        return ("created", None)

    def expire_due_enrollment_requests(self) -> int:
        now_epoch = datetime.now(timezone.utc).timestamp()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE enrollment_requests SET status = 'EXPIRED', updated_at = ?
                WHERE status = 'PENDING_APPROVAL' AND expiry_epoch < ?
                """,
                (_now_iso(), now_epoch),
            )
            self._commit()
        return cur.rowcount

    def count_enrollment_requests(self, *, status: str | None = None) -> int:
        cond, params = "", []
        if status:
            cond = "WHERE status = ?"
            params.append(status)
        with self._lock:
            row = self._conn.execute(
                f"SELECT COUNT(*) AS c FROM enrollment_requests {cond}", params
            ).fetchone()
        return int(row["c"])

    def list_enrollment_requests(
        self, *, status: str | None = None, limit: int = 100, offset: int = 0
    ) -> tuple[list[dict[str, Any]], int]:
        where: list[str] = []
        params: list[Any] = []
        if status:
            where.append("status = ?")
            params.append(status)
        cond = ("WHERE " + " AND ".join(where)) if where else ""
        with self._lock:
            total = self._conn.execute(
                f"SELECT COUNT(*) AS c FROM enrollment_requests {cond}", params
            ).fetchone()["c"]
            rows = self._conn.execute(
                f"""
                SELECT * FROM enrollment_requests {cond}
                ORDER BY requested_epoch DESC LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
        return [self._enrollment_request_row_to_dict(r) for r in rows], int(total)

    def prune_enrollment_requests(self, keep: int = 500) -> int:
        """Bounded history: drop oldest terminal requests beyond ``keep``."""
        with self._lock:
            cur = self._conn.execute(
                """
                DELETE FROM enrollment_requests
                WHERE status IN ('REJECTED', 'EXPIRED', 'ENROLLED') AND id NOT IN (
                    SELECT id FROM enrollment_requests
                    WHERE status IN ('REJECTED', 'EXPIRED', 'ENROLLED')
                    ORDER BY requested_epoch DESC LIMIT ?
                )
                """,
                (keep,),
            )
            self._commit()
        return cur.rowcount

    # -- enrollment tokens end ---------------------------------------------------

    # =========================================================================
    # AI alert analyses (v5): background LLM analysis of security alerts
    # =========================================================================

    def security_ai_auto_enabled(self) -> bool:
        return self.get_meta("security_ai_auto_enabled") == "true"

    def set_security_ai_auto(self, enabled: bool, *, actor: str,
                             backlog_policy: str | None = None, backlog_limit: int | None = None) -> bool:
        with self.transaction():
            old = self.security_ai_auto_enabled()
            old_policy = self.get_meta("security_ai_backlog_policy") or "future_only"
            policy = backlog_policy if backlog_policy is not None else old_policy
            limit = backlog_limit if backlog_limit is not None else int(self.get_meta("security_ai_backlog_limit") or "50")
            if policy not in {"future_only", "recent_unprocessed"} or not 1 <= limit <= 200:
                raise ValueError("invalid automatic backlog policy")
            changed = old != enabled or policy != old_policy or limit != int(self.get_meta("security_ai_backlog_limit") or "50")
            if changed:
                self.set_meta("security_ai_auto_enabled", "true" if enabled else "false")
                self.set_meta("security_ai_backlog_policy", policy)
                self.set_meta("security_ai_backlog_limit", str(limit))
                admitted = 0
                if enabled and not old and policy == "recent_unprocessed" and self.intel.mode() != "enforced":
                    from netagent.services.ai_analysis import analysis_priority
                    room = max(0, self.analysis_intake_limit - self._conn.execute("SELECT COUNT(*) FROM ai_analysis_intake").fetchone()[0])
                    rows = self._conn.execute(
                        "SELECT al.* FROM alerts al LEFT JOIN alert_analyses a ON a.alert_id=al.id "
                        "LEFT JOIN ai_analysis_intake i ON i.alert_id=al.id "
                        "WHERE a.alert_id IS NULL AND i.alert_id IS NULL ORDER BY al.id DESC LIMIT ?",
                        (min(room, limit),),
                    ).fetchall()
                    for row in rows:
                        self._conn.execute("INSERT INTO ai_analysis_intake(alert_id,job_id,created_at,priority) VALUES(?,?,?,?)",
                                           (row["id"], uuid.uuid4().hex, _now_iso("microseconds"), analysis_priority(dict(row))))
                    admitted = len(rows)
                self.record_audit(actor=actor, action="ai_analysis.auto_mode", target="security",
                                  detail={"previous": old, "enabled": enabled, "backlog_policy": policy,
                                          "backlog_limit": limit, "admitted": admitted})
            return enabled

    def promote_analysis_intake(self, capacity: int) -> int:
        """A bounded work window; durable intake retains overflow without loss."""
        from netagent.services.ai_analysis import alert_fingerprint
        with self.transaction():
            if not self.security_ai_auto_enabled():
                return 0
            active = self._conn.execute(
                "SELECT COUNT(*) FROM alert_analyses WHERE status IN ('PENDING','PROCESSING')"
            ).fetchone()[0]
            rows = self._conn.execute(
                "SELECT * FROM ai_analysis_intake ORDER BY alert_id LIMIT ?", (max(0, capacity - active),)
            ).fetchall()
            for row in rows:
                self.enqueue_alert_analysis(alert_id=row["alert_id"],
                    fingerprint=alert_fingerprint(self.get_alert(row["alert_id"], include_raw=False)),
                    priority=row["priority"], job_id=row["job_id"], origin="automatic",
                    created_at=row["created_at"])
                self._conn.execute("DELETE FROM ai_analysis_intake WHERE alert_id=?", (row["alert_id"],))
            return len(rows)

    def request_alert_analysis(self, alert_id: int, *, actor: str, capacity: int,
                               reanalyze: bool = False) -> dict[str, Any] | None:
        from netagent.services.ai_analysis import alert_fingerprint, analysis_priority
        with self.transaction():
            alert = self.get_alert(alert_id, include_raw=False)
            if alert is None:
                return None
            row = self.get_alert_analysis(alert_id)
            # Explicitly release ONLY the selected paused automatic job as
            # manual. Preserve its ID and audit the administrator's intent.
            if row and row["status"] == "PENDING" and row["origin"] != "manual" and not self.security_ai_auto_enabled():
                if self.analysis_admission_count() >= capacity:
                    raise AnalysisQueueFull("ظرفیت صف تحلیل پر است؛ بعداً دوباره تلاش کنید.")
                if self._conn.execute("SELECT 1 FROM ai_analysis_intake WHERE alert_id=?", (alert_id,)).fetchone():
                    self._conn.execute("DELETE FROM ai_analysis_intake WHERE alert_id=?", (alert_id,))
                    self.enqueue_alert_analysis(alert_id=alert_id, fingerprint=alert_fingerprint(alert),
                                                priority=analysis_priority(alert), origin="manual", job_id=row["job_id"])
                else:
                    self._conn.execute("UPDATE alert_analyses SET origin='manual' WHERE alert_id=?", (alert_id,))
                self.record_audit(actor=actor, action="ai_analysis.analyze", target=str(alert_id),
                                  detail={"job_id": row["job_id"], "previous_origin": row["origin"]})
                return self.get_alert_analysis(alert_id)
            if row and (row["status"] in {"PENDING", "PROCESSING"} or
                        (row["status"] == "COMPLETED" and not reanalyze)):
                return row
            if self.analysis_admission_count() >= capacity:
                raise AnalysisQueueFull("ظرفیت صف تحلیل پر است؛ بعداً دوباره تلاش کنید.")
            if row:
                self.reset_alert_analysis(alert_id)
            else:
                self.enqueue_alert_analysis(alert_id=alert_id, fingerprint=alert_fingerprint(alert),
                                            priority=analysis_priority(alert), origin="manual")
            action = "reanalyze" if reanalyze else "retry" if row else "analyze"
            result = self.get_alert_analysis(alert_id)
            self.record_audit(actor=actor, action=f"ai_analysis.{action}", target=str(alert_id),
                              detail={"job_id": result["job_id"]})
            return result

    def analysis_admission_count(self) -> int:
        """Paused automatic work cannot consume the manual admission budget."""
        with self._lock:
            automatic = self.security_ai_auto_enabled()
            count = self._conn.execute(
                "SELECT COUNT(*) FROM alert_analyses WHERE status='PROCESSING' "
                "OR (status='PENDING' AND (origin='manual' OR ?))", (automatic,),
            ).fetchone()[0]
            if automatic:
                count += self._conn.execute("SELECT COUNT(*) FROM ai_analysis_intake").fetchone()[0]
            return count

    def analysis_summary(self) -> dict[str, Any]:
        with self._lock:
            counts = {status: 0 for status in ("PENDING", "PROCESSING", "COMPLETED", "FAILED")}
            counts.update({r[0]: r[1] for r in self._conn.execute(
                "SELECT status,COUNT(*) FROM alert_analyses GROUP BY status")})
            intake_count = self._conn.execute("SELECT COUNT(*) FROM ai_analysis_intake").fetchone()[0]
            counts["PENDING"] += intake_count
            last = self._conn.execute("SELECT MAX(analyzed_at) FROM alert_analyses").fetchone()[0]
            error = self._conn.execute(
                "SELECT error FROM alert_analyses WHERE error IS NOT NULL ORDER BY analyzed_at DESC LIMIT 1"
            ).fetchone()
            automatic = self.security_ai_auto_enabled()
            paused = 0 if automatic else intake_count + self._conn.execute(
                "SELECT COUNT(*) FROM alert_analyses WHERE origin!='manual' AND status='PENDING'"
            ).fetchone()[0]
            return {"auto_enabled": automatic, "counts": counts, "paused_automatic": paused,
                    "backlog_policy": self.get_meta("security_ai_backlog_policy") or "future_only",
                    "backlog_limit": int(self.get_meta("security_ai_backlog_limit") or "50"),
                    "intake_capacity": self.analysis_intake_limit,
                    "intake_count": intake_count,
                    "unprocessed": self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] - sum(counts.values()),
                    "last_processed_at": last, "last_error": error[0] if error else None}

    def recover_processing_analyses(self, *, delay_seconds: float) -> None:
        with self.transaction():
            self._conn.execute(
                """UPDATE alert_analyses SET status='FAILED', retry_blocked=1, claim=NULL, analyzed_at=?,
                       error='Interrupted after dispatch: provider outcome unknown; manual retry available'
                   WHERE status='PROCESSING' AND dispatched=1""", (_now_iso(),))
            self._conn.execute(
                "UPDATE alert_analyses SET status='PENDING', started_at=NULL, claim=NULL, "
                "error='Interrupted: server restarted before persistence', next_retry_epoch=? "
                "WHERE status='PROCESSING'",
                (datetime.now(timezone.utc).timestamp() + delay_seconds,),
            )

    def defer_alert_analysis(self, alert_id: int, *, error: str, delay_seconds: float,
                             count_failure: bool = True, max_attempts: int = 3, claim: str | None = None) -> None:
        with self.transaction():
            cur = self._conn.execute(
                "UPDATE alert_analyses SET status='PENDING', error=?, provider_failures=provider_failures+?, "
                "claim=NULL, next_retry_epoch=?, analyzed_at=? WHERE alert_id=? AND (? IS NULL OR claim=?)",
                (error[:500], int(count_failure), time.time() + delay_seconds, _now_iso(), alert_id, claim, claim),
            )
            if not cur.rowcount:
                return
            self._conn.execute(
                "UPDATE alert_analyses SET status='FAILED', attempts=? WHERE alert_id=? AND provider_failures>=?",
                (max_attempts, alert_id, max_attempts),
            )

    def retry_provider_analyses(self, *, max_attempts: int, capacity: int = 200) -> None:
        """Rearm connection failures after a successful provider probe."""
        with self.transaction():
            active = self._conn.execute(
                "SELECT COUNT(*) FROM alert_analyses WHERE status IN ('PENDING','PROCESSING')"
            ).fetchone()[0]
            self._conn.execute(
                "UPDATE alert_analyses SET recovery_used=1, provider_failures=0, status='PENDING', attempts=0 WHERE alert_id IN ("
                "SELECT alert_id FROM alert_analyses WHERE status='FAILED' AND provider_failures>=? "
                "AND recovery_used=0 AND retry_blocked=0 AND next_retry_epoch<=? AND error LIKE 'LLMUnavailable:%' AND (origin='manual' OR ?) ORDER BY created_at,alert_id LIMIT ?)",
                (max_attempts, datetime.now(timezone.utc).timestamp(), self.security_ai_auto_enabled(), max(0, capacity - active)),
            )

    def alert_analysis_history(self, alert_id: int, *, limit: int | None = None,
                               offset: int = 0) -> list[dict[str, Any]]:
        with self._lock:
            return [json.loads(r[0]) for r in self._conn.execute(
                "SELECT result_json FROM ai_analysis_history WHERE alert_id=? "
                "ORDER BY archived_at DESC, job_id DESC LIMIT ? OFFSET ?",
                (alert_id, limit if limit is not None else -1, offset))]

    def alert_analysis_history_count(self, alert_id: int) -> int:
        with self._lock:
            return self._conn.execute(
                "SELECT COUNT(*) FROM ai_analysis_history WHERE alert_id=?", (alert_id,)
            ).fetchone()[0]

    def enqueue_alert_analysis(
        self, *, alert_id: int, fingerprint: str, priority: int = 5,
        job_id: str | None = None, origin: str = "legacy", created_at: str | None = None,
    ) -> bool:
        """Insert a PENDING analysis row; False when it already exists."""
        with self.transaction():
            if origin != "manual" and not self.security_ai_auto_enabled():
                return False
            intake = self._conn.execute("SELECT * FROM ai_analysis_intake WHERE alert_id=?", (alert_id,)).fetchone()
            if self.intel.mode() == "enforced" and origin != "manual" and intake is None:
                # Existing intake is already admitted. New automatic work must
                # pass the subject gate even when a legacy caller races rollout.
                return False
            if intake:
                job_id, created_at = intake["job_id"], intake["created_at"]
            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO alert_analyses(
                    alert_id, fingerprint, status, priority, created_at, job_id, origin
                ) VALUES(?, ?, 'PENDING', ?, ?, ?, ?)
                """,
                (alert_id, fingerprint, priority, created_at or _now_iso("microseconds"), job_id or uuid.uuid4().hex, origin),
            )
            self._conn.execute("DELETE FROM ai_analysis_intake WHERE alert_id=?", (alert_id,))
            self._commit()
        return cur.rowcount > 0

    def _analysis_candidates(
        self, max_attempts: int, steal_limit: int = 50, *, now_epoch: float,
        starvation_minutes: float,
    ) -> list[sqlite3.Row]:
        """Fairly-ordered claimable analysis rows (call without the lock)."""
        rows = self._conn.execute(
            """
            SELECT a.*,
                   al.src_ip AS _src_ip,
                   al.signature_id AS _signature_id,
                   al.severity AS _severity
            FROM alert_analyses a LEFT JOIN alerts al ON al.id = a.alert_id
            WHERE (a.status = 'PENDING' OR (a.status = 'FAILED' AND a.attempts < ?))
              AND a.next_retry_epoch <= ? AND a.retry_blocked=0
              AND a.provider_failures < ?
              AND (a.origin = 'manual' OR ?)
            ORDER BY (a.priority - CAST(MAX(0, (? - unixepoch(a.created_at)) / ?) AS INTEGER)),
                     a.created_at, a.alert_id LIMIT ?
            """,
            (max_attempts, now_epoch, max_attempts, self.security_ai_auto_enabled(), now_epoch, max(1, starvation_minutes) * 60, steal_limit),
        ).fetchall()
        return rows

    def claim_next_alert_analysis(
        self, *, max_attempts: int = 3, now_epoch: float | None = None,
        starvation_minutes: float = 20.0,
    ) -> dict[str, Any] | None:
        """Atomically claim one retryable row as PROCESSING.

        Claim order is priority-aware with anti-starvation aging, so low
        priority events are not starved by a continuous stream of new
        critical alerts. FAILED rows are retryable until ``max_attempts``.
        """
        rows = self.claim_next_alert_analysis_batch(max_batch=1, max_attempts=max_attempts,
                        now_epoch=now_epoch, starvation_minutes=starvation_minutes)
        return rows[0] if rows else None

    def claim_next_alert_analysis_batch(
        self, *, max_batch: int = 5, max_attempts: int = 3,
        now_epoch: float | None = None, starvation_minutes: float = 20.0,
    ) -> list[dict[str, Any]]:
        """Claim one *coherent group* of queued analyses as a single batch.

        Grouping key: ``(src_ip, signature_id)`` — repeated matches of the
        same rule on the same source (e.g. a scanning tool producing dozens
        of identical alerts) are analyzed in one shared model request. Each
        row keeps its own alert_id, evidence and result; nothing is merged
        away. Empty/partial groups degrade gracefully: a group of 1 uses the
        exact single-alert path.
        """
        now_epoch = now_epoch if now_epoch is not None else datetime.now(timezone.utc).timestamp()
        with self.transaction():
            rows = self._analysis_candidates(max_attempts, now_epoch=now_epoch,
                        starvation_minutes=starvation_minutes, steal_limit=1 if max_batch <= 1 else 50)
            if not rows:
                return []
            lead = rows[0]
            peers = [row for row in rows[1:]
                     if row["_src_ip"] == lead["_src_ip"] and row["_signature_id"] == lead["_signature_id"]
                     and row["_severity"] == lead["_severity"] and row["origin"] != "manual"
                     and not row["batch_id"] and not lead["batch_id"]
                     and lead["origin"] != "manual" and not row["provider_failures"] and not lead["provider_failures"]]
            ids = [lead["alert_id"], *(row["alert_id"] for row in peers[:max(0, max_batch - 1)])]
            marks = ",".join("?" for _ in ids)
            claim = uuid.uuid4().hex
            self._conn.execute(
                f"UPDATE alert_analyses SET status='PROCESSING', dispatched=0, started_at=?, claim=?, batch_id=? "
                f"WHERE alert_id IN ({marks})",
                (_now_iso("microseconds"), claim, claim if len(ids) > 1 else None, *ids),
            )
            return [self._alert_analysis_row_to_dict(row, with_claim=True) for row in self._conn.execute(
                f"SELECT * FROM alert_analyses WHERE alert_id IN ({marks}) ORDER BY alert_id", ids)]

    def mark_alert_dispatch(self, ids: list[int], claim: str) -> None:
        """Durably distinguish an untouched claim from an uncertain provider outcome on restart."""
        marks = ",".join("?" for _ in ids)
        with self.transaction():
            updated = self._conn.execute(
                f"UPDATE alert_analyses SET dispatched=1 WHERE status='PROCESSING' AND claim=? "
                f"AND alert_id IN ({marks})", [claim, *ids])
            if updated.rowcount != len(ids):
                raise RuntimeError("analysis claim superseded before dispatch")

    def analyses_for_alerts(self, ids: list[int]) -> list[dict[str, Any]]:
        if not ids:
            return []
        marks = ",".join("?" for _ in ids)
        with self._lock:
            found = {row["alert_id"]: self._alert_analysis_row_to_dict(row) for row in self._conn.execute(
                f"SELECT * FROM alert_analyses WHERE alert_id IN ({marks})", ids)}
            missing = [aid for aid in ids if aid not in found]
            if missing:
                pending = self._conn.execute(
                    f"SELECT * FROM ai_analysis_intake WHERE alert_id IN ({','.join('?' for _ in missing)})", missing)
                found.update((row["alert_id"], {**dict(row), "status": "PENDING", "origin": "automatic",
                                                "attempts": 0}) for row in pending)
        return [found[aid] for aid in ids if aid in found]

    def get_alert_analysis(self, alert_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM alert_analyses WHERE alert_id = ?", (alert_id,)
            ).fetchone()
            if row:
                return self._alert_analysis_row_to_dict(row)
            pending = self._conn.execute("SELECT * FROM ai_analysis_intake WHERE alert_id=?", (alert_id,)).fetchone()
            return {**dict(pending), "status": "PENDING", "origin": "automatic", "attempts": 0} if pending else None

    @staticmethod
    def _alert_analysis_row_to_dict(row: sqlite3.Row, *, with_claim: bool = False) -> dict[str, Any]:
        d = dict(row)
        if not with_claim:
            d.pop("claim", None)
        d.pop("recovery_used", None)
        d.pop("retry_blocked", None)
        d.pop("dispatched", None)
        if d.get("evidence_json"):
            try:
                d["evidence"] = json.loads(d.pop("evidence_json"))
            except (TypeError, ValueError):
                d.pop("evidence_json", None)
        else:
            d.pop("evidence_json", None)
        if d.get("memories_json"):
            try:
                d["memories_used"] = json.loads(d.pop("memories_json"))
            except (TypeError, ValueError):
                d.pop("memories_json", None)
        else:
            d.pop("memories_json", None)
        return d

    def start_alert_analysis(self, alert_id: int) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE alert_analyses SET status = 'PROCESSING' WHERE alert_id = ? AND (origin='manual' OR ?)",
                (alert_id, self.security_ai_auto_enabled()),
            )
            self._commit()

    def complete_alert_analysis(
        self, alert_id: int, *, analysis: dict[str, Any], model: str,
        prompt_version: str, duration_ms: float | None = None,
        memories_used: list[str] | None = None,
        claim: str | None = None,
    ) -> bool:
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE alert_analyses SET status = 'COMPLETED', claim=NULL,
                       summary = ?, importance = ?, evidence_json = ?,
                       anomaly_likelihood = ?, confidence = ?, recommendation = ?,
                       model = ?, prompt_version = ?, error = NULL, next_retry_epoch=0, provider_failures=0,
                       attempts = attempts + 1,
                       duration_ms = ?,
                       memories_json = ?,
                       analyzed_at = ?
                WHERE alert_id = ? AND (? IS NULL OR claim=?)
                """,
                (
                    analysis.get("summary"),
                    analysis.get("importance"),
                    json.dumps(analysis.get("evidence") or [], ensure_ascii=False),
                    analysis.get("anomaly_likelihood"),
                    analysis.get("confidence"),
                    analysis.get("recommendation"),
                    model, prompt_version,
                    duration_ms,
                    json.dumps((memories_used or []), ensure_ascii=False),
                    _now_iso(), alert_id, claim, claim,
                ),
            )
            self._commit()
            return bool(cur.rowcount)

    def fail_alert_analysis(self, alert_id: int, *, error: str, claim: str | None = None,
                            terminal: bool = False, delay_seconds: float = 0) -> None:
        with self._lock:
            self._conn.execute(
                """
                UPDATE alert_analyses SET status = 'FAILED', error = ?, claim=NULL, retry_blocked=?, next_retry_epoch=?,
                       attempts = attempts + 1, analyzed_at = ?
                WHERE alert_id = ? AND (? IS NULL OR claim=?)
                """,
                (error[:500], int(terminal), time.time()+delay_seconds, _now_iso(), alert_id, claim, claim),
            )
            self._commit()

    def reset_alert_analysis(self, alert_id: int) -> bool:
        """Administrator re-analyze: back to PENDING, retry budget restored."""
        with self.transaction():
            previous = self.get_alert_analysis(alert_id)
            if not previous or previous["status"] in {"PENDING", "PROCESSING"}:
                return False
            self._conn.execute(
                "INSERT OR IGNORE INTO ai_analysis_history(job_id,alert_id,archived_at,result_json) VALUES(?,?,?,?)",
                (previous["job_id"], alert_id, _now_iso(), json.dumps(previous, ensure_ascii=False)),
            )
            cur = self._conn.execute(
                """
                UPDATE alert_analyses SET status = 'PENDING', error = NULL,
                       attempts = 0, started_at = NULL, batch_id = NULL, origin='manual',
                       summary = NULL, importance = NULL, evidence_json = NULL,
                       anomaly_likelihood = NULL, confidence = NULL, recommendation = NULL,
                       model = NULL, prompt_version = NULL, duration_ms = NULL,
                       analyzed_at = NULL, memories_json = '[]',
                       job_id=?, claim=NULL, retry_blocked=0, recovery_used=0, next_retry_epoch=0, provider_failures=0, created_at=?
                WHERE alert_id = ?
                """,
                (uuid.uuid4().hex, _now_iso("microseconds"), alert_id),
            )
            self._commit()
        return cur.rowcount > 0

    def list_alert_analyses(
        self, *, status: str | None = None, limit: int = 300, offset: int = 0
    ) -> list[dict[str, Any]]:
        where: list[str] = []
        params: list[Any] = []
        if status:
            where.append("status = ?")
            params.append(status)
        cond = ("WHERE " + " AND ".join(where)) if where else ""
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT * FROM alert_analyses {cond}
                ORDER BY alert_id DESC LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
        return [self._alert_analysis_row_to_dict(r) for r in rows]

    def pending_alert_analysis_count(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT (SELECT COUNT(*) FROM alert_analyses WHERE status IN ('PENDING', 'PROCESSING')) "
                "+ (SELECT COUNT(*) FROM ai_analysis_intake) AS c"
            ).fetchone()
        return int(row["c"])

    # =========================================================================
    # AI activity trace (v8): observable lifecycle of every LLM request
    # =========================================================================

    AI_ACTIVITY_STAGES = (
        "REQUEST_CREATED", "QUEUED", "CONTEXT_PREPARED", "SENT_TO_LLM",
        "MODEL_CALL_STARTED", "ANALYSIS_DEFERRED",
        "FIRST_TOKEN_RECEIVED", "GENERATING", "TOOL_REQUESTED",
        "TOOL_COMPLETED", "RESPONSE_RECEIVED", "PERSISTED", "STREAM_FINISHED",
    )

    def create_ai_activity(
        self, *, request_id: str, task_type: str, refs: list[dict[str, Any]] | None,
        model: str | None, prompt_version: str | None,
        context_summary: str | None = None,
    ) -> str:
        """Create an activity row in RUNNING state. Only *real* milestones are
        ever added to the timeline — nothing is pre-filled."""
        now = _now_iso()
        with self.transaction():
            self._conn.execute(
                """
                INSERT INTO ai_activity(
                    request_id, task_type, ref_json, model, prompt_version,
                    status, context_summary, timeline_json, created_at, created_epoch
                ) VALUES(?,?,?,?,?, 'RUNNING', ?, ?, ?, ?)
                """,
                (
                    request_id, task_type,
                    json.dumps(refs or [], ensure_ascii=False, default=str),
                    model, prompt_version,
                    (context_summary or None),
                    json.dumps(
                        [{"stage": "REQUEST_CREATED", "at": now}],
                        ensure_ascii=False,
                    ),
                    now,
                    datetime.now(timezone.utc).timestamp(),
                ),
            )
            self._record_ai_observability(task_type, attempts=1)
            self._commit()
        self.prune_ai_activity()
        return request_id

    def stage_ai_activity(
        self, request_id: str, stage: str, *,
        context_summary: str | None = None,
        first_token_ms: float | None = None,
        streaming: bool | None = None,
        provider: str | None = None,
        model: str | None = None,
        finish_reason: str | None = None,
        prompt_tokens: int | None = None,
        completion_tokens: int | None = None,
        call_id: str | None = None,
    ) -> None:
        """Append a *real* milestone to the timeline (idempotent-safe).
        Extra real metadata (provider/model, finish reason, token usage) is
        stored both in the timeline entry and in dedicated columns."""
        if stage not in self.AI_ACTIVITY_STAGES:
            raise ValueError(f"unknown activity stage: {stage}")
        now = _now_iso()
        with self.transaction():
            row = self._conn.execute(
                "SELECT timeline_json, task_type FROM ai_activity WHERE request_id = ?",
                (request_id,),
            ).fetchone()
            if row is None:
                return
            try:
                timeline = json.loads(row["timeline_json"] or "[]")
            except (TypeError, ValueError):
                timeline = []
            if stage == "STREAM_FINISHED" and call_id and any(
                entry.get("stage") == stage and entry.get("call_id") == call_id for entry in timeline
            ):
                return
            entry: dict[str, Any] = {"stage": stage, "at": now}
            if call_id:
                entry["call_id"] = call_id
            if provider:
                entry["provider"] = provider
            if model:
                entry["model"] = model
            if finish_reason:
                entry["finish_reason"] = finish_reason
            if prompt_tokens is not None:
                entry["prompt_tokens"] = prompt_tokens
            if completion_tokens is not None:
                entry["completion_tokens"] = completion_tokens
            if first_token_ms is not None:
                entry["first_token_ms"] = first_token_ms
            if streaming is not None:
                entry["streaming"] = streaming
            if stage == "SENT_TO_LLM" and (provider or model):
                self._conn.execute(
                    "UPDATE ai_activity SET provider = COALESCE(?, provider), "
                    "model = COALESCE(?, model) WHERE request_id = ?",
                    (provider, model, request_id),
                )
            if stage == "MODEL_CALL_STARTED":
                self._record_ai_observability(row["task_type"], model_calls=1)
            if stage == "STREAM_FINISHED":
                usage = {}
                for name, value in (("prompt_tokens", prompt_tokens), ("completion_tokens", completion_tokens)):
                    if value is not None:
                        if not isinstance(value, int) or value < 0:
                            raise ValueError("provider token counts must be nonnegative integers")
                        usage[name] = value
                        usage[f"calls_with_{name}"] = 1
                if usage:
                    usage["calls_with_token_data"] = 1
                    if prompt_tokens is not None and completion_tokens is not None:
                        usage["calls_with_complete_usage"] = 1
                        usage["total_tokens"] = prompt_tokens + completion_tokens
                    self._record_ai_observability(row["task_type"], **usage)
            if stage in ("STREAM_FINISHED", "RESPONSE_RECEIVED") and (
                finish_reason or prompt_tokens is not None or completion_tokens is not None
            ):
                self._conn.execute(
                    """
                    UPDATE ai_activity SET
                        finish_reason = COALESCE(?, finish_reason),
                        prompt_tokens = COALESCE(?, prompt_tokens),
                        completion_tokens = COALESCE(?, completion_tokens)
                    WHERE request_id = ?
                    """,
                    (finish_reason, prompt_tokens, completion_tokens, request_id),
                )
            if stage == "SENT_TO_LLM":
                self._conn.execute(
                    "UPDATE ai_activity SET sent_at = ?, streaming = COALESCE(?, streaming) WHERE request_id = ?",
                    (now, None if streaming is None else int(streaming), request_id),
                )
            elif stage == "FIRST_TOKEN_RECEIVED":
                self._conn.execute(
                    """
                    UPDATE ai_activity SET
                        first_token_at = ?,
                        first_token_ms = COALESCE(?, first_token_ms),
                        streaming = COALESCE(?, streaming)
                    WHERE request_id = ?
                    """,
                    (now, first_token_ms,
                     None if streaming is None else int(streaming), request_id),
                )
            if context_summary:
                self._conn.execute(
                    "UPDATE ai_activity SET context_summary = ? WHERE request_id = ?",
                    (context_summary[:2000], request_id),
                )
            timeline.append(entry)
            self._conn.execute(
                "UPDATE ai_activity SET timeline_json = ? WHERE request_id = ?",
                (json.dumps(timeline, ensure_ascii=False), request_id),
            )
            self._commit()

    def finish_ai_activity(
        self, request_id: str, *, outcome_summary: str | None = None,
        error: str | None = None, status: str = "COMPLETED",
    ) -> None:
        """Close an activity row. ``status`` is COMPLETED / FAILED / TIMEOUT.

        Total duration is measured between created_at and final_at. On
        completion RESPONSE_RECEIVED + PERSISTED are recorded; a FAILED row
        keeps precisely the stages that actually happened.
        """
        now = _now_iso()
        with self.transaction():
            row = self._conn.execute(
                "SELECT created_epoch, timeline_json, task_type, final_at FROM ai_activity WHERE request_id = ?",
                (request_id,),
            ).fetchone()
            if row is None:
                return
            duration_ms = max(
                0.0,
                (datetime.now(timezone.utc).timestamp() - float(row["created_epoch"])) * 1000.0,
            )
            try:
                timeline = json.loads(row["timeline_json"] or "[]")
            except (TypeError, ValueError):
                timeline = []
            if row["final_at"] is None:
                deferred = any(entry.get("stage") == "ANALYSIS_DEFERRED" for entry in timeline)
                outcome = "deferrals" if deferred else "successes" if status == "COMPLETED" else "failures"
                self._record_ai_observability(row["task_type"], **{
                    outcome: 1, "duration_ms": duration_ms, "duration_count": 1,
                })
            if status == "COMPLETED":
                stages = {e.get("stage") for e in timeline if isinstance(e, dict)}
                for stage in ("RESPONSE_RECEIVED", "PERSISTED"):
                    if stage not in stages:
                        timeline.append({"stage": stage, "at": now})
            self._conn.execute(
                """
                UPDATE ai_activity SET status = ?, final_at = ?, error = ?,
                       duration_ms = ?, outcome_summary = ?, timeline_json = ?
                WHERE request_id = ?
                """,
                (
                    status, now, (error[:500] if error else None), duration_ms,
                    (outcome_summary[:4000] if outcome_summary else None),
                    json.dumps(timeline, ensure_ascii=False),
                    request_id,
                ),
            )
            self._commit()
        self.prune_ai_activity()

    def interrupt_ai_activity(self) -> None:
        """Reconcile open traces on process startup. The actual time of interruption is unknown."""
        error = "Interrupted: server restarted before completion"
        now = _now_iso()
        with self.transaction():
            counts = self._conn.execute(
                "SELECT task_type,count(*) FROM ai_activity WHERE status='RUNNING' GROUP BY task_type"
            ).fetchall()
            for task_type, count in counts:
                self._record_ai_observability(task_type, failures=count)
            self._conn.execute(
                "UPDATE ai_activity SET status='FAILED', error=?, final_at=? WHERE status='RUNNING'", (error, now))
            self._conn.execute(
                "UPDATE ai_questions SET status='FAILED', error=?, answered_at=? WHERE status='PENDING'", (error, now))
            # Intelligence-owned investigations are reconciled with their durable job and its claim.
            self._conn.execute(
                """UPDATE investigations SET status='failed', error=?, finished_at=? WHERE status='running'
                AND NOT EXISTS (SELECT 1 FROM intel_analyses WHERE investigation_id=investigations.id)""",
                (error, now))

    @staticmethod
    def _activity_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        for col, key in ("ref_json", "refs"), ("timeline_json", "timeline"), (
            "tool_calls_json", "tool_calls"
        ):
            if d.get(col):
                try:
                    d[key] = json.loads(d[col])
                except (TypeError, ValueError):
                    pass
            d.pop(col, None)
        return d

    def get_ai_activity(self, request_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM ai_activity WHERE request_id = ?", (request_id,)
            ).fetchone()
        return self._activity_row_to_dict(row) if row else None

    def list_ai_activity(
        self, *, compact: bool = False, task_type: str | None = None, status: str | None = None,
        limit: int = 100, offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        where: list[str] = []
        params: list[Any] = []
        if task_type:
            where.append("task_type = ?")
            params.append(task_type)
        if status:
            where.append("status = ?")
            params.append(status)
        cond = ("WHERE " + " AND ".join(where)) if where else ""
        fields = ("request_id,task_type,ref_json,model,prompt_version,status,created_at,duration_ms,"
                  "outcome_summary,error" if compact else "*")
        with self._lock:
            total = self._conn.execute(
                f"SELECT COUNT(*) AS c FROM ai_activity {cond}", params
            ).fetchone()["c"]
            rows = self._conn.execute(
                f"""
                SELECT {fields} FROM ai_activity {cond}
                ORDER BY created_epoch DESC, id DESC LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
        return [self._activity_row_to_dict(r) for r in rows], int(total)

    def ai_activity_summary(self, *, running_ids: list[str] | None = None) -> dict[str, Any]:
        """Aggregated real activity (no synthetic counters anywhere)."""
        with self._lock:
            counts = {
                r["status"]: r["c"] for r in self._conn.execute(
                    "SELECT status, COUNT(*) AS c FROM ai_activity GROUP BY status"
                )
            }
            avg = self._conn.execute(
                """
                SELECT AVG(duration_ms) AS a, MAX(final_at) AS last_final_at,
                       MAX(created_at) AS last_created_at
                FROM ai_activity WHERE status IN ('COMPLETED', 'TIMEOUT')
                """
            ).fetchone()
            last_error = self._conn.execute(
                """
                SELECT error, final_at FROM ai_activity
                WHERE status IN ('FAILED', 'TIMEOUT')
                ORDER BY created_epoch DESC LIMIT 1
                """
            ).fetchone()
            recent_errors = [
                {"error": r["error"], "final_at": r["final_at"]}
                for r in self._conn.execute(
                    """
                    SELECT error, final_at FROM ai_activity
                    WHERE status IN ('FAILED', 'TIMEOUT')
                    ORDER BY created_epoch DESC LIMIT 5
                    """
                ).fetchall()
            ]
        return {
            "counts": counts,
            "running": running_ids or [],
            "avg_duration_ms": round(float(avg["a"]), 1) if avg["a"] is not None else None,
            "last_final_at": avg["last_final_at"],
            "last_created_at": avg["last_created_at"],
            "last_error": dict(last_error) if last_error else None,
            "recent_errors": recent_errors,
        }

    def queue_metrics(self):
        """Current durable depths and timings from at most 100 existing trace rows."""
        with self._lock:
            rows = self._conn.execute("""
                SELECT 'alerts' AS queue, status, count(*) AS n FROM alert_analyses GROUP BY status
                UNION ALL SELECT 'alerts','PENDING',count(*) FROM ai_analysis_intake
                UNION ALL SELECT 'intelligence',status,count(*) FROM intel_analyses GROUP BY status
                UNION ALL SELECT 'jobs',status,count(*) FROM background_jobs GROUP BY status""")
            states = {"alerts": {}, "intelligence": {}, "jobs": {}}
            for queue, status, n in rows:
                states[queue][status] = states[queue].get(status, 0) + n
            timing = self._conn.execute("""
                WITH recent AS (SELECT ref_json,duration_ms FROM ai_activity
                                WHERE task_type IN ('alert_analysis','alert_analysis_batch','event_intelligence')
                                ORDER BY id DESC LIMIT 100),
                waits AS (SELECT json_extract(r.value,'$.queue_wait_ms') AS ms FROM recent,
                          json_each(CASE WHEN json_valid(ref_json) THEN ref_json ELSE '[]' END) r
                          WHERE r.type='object'),
                recent_jobs AS (SELECT created_at,started_at,finished_at FROM background_jobs ORDER BY rowid DESC LIMIT 100)
                SELECT (SELECT avg(ms) FROM waits), (SELECT count(ms) FROM waits), avg(duration_ms),
                       (SELECT avg(started_at-created_at)*1000 FROM recent_jobs),
                       (SELECT avg(finished_at-started_at)*1000 FROM recent_jobs)
                FROM recent""").fetchone()
        return {"alert_analysis_pending_and_running": sum(states["alerts"].get(s, 0) for s in ("PENDING","PROCESSING")),
                "states": states, "avg_queue_wait_ms": timing[0], "queue_wait_samples": timing[1],
                "avg_execution_ms": timing[2],
                "jobs_avg_queue_wait_ms": timing[3], "jobs_avg_execution_ms": timing[4]}

    def prune_ai_activity(self, keep: int = 1000, *, batch_size: int = 500, max_batches: int = 1) -> int:
        """Bound operational trace history; live/referenced/security traces survive."""
        if keep < 0:
            raise ValueError("keep must be nonnegative")
        return self._purge_retention_batch(
            "ai_activity", f"{self._AI_RETENTION_ELIGIBLE} AND id NOT IN (SELECT id FROM ai_activity "
            f"WHERE {self._AI_RETENTION_ELIGIBLE} ORDER BY id DESC LIMIT ?)",
            (keep,), batch_size, max_batches,
        )

    # =========================================================================
    # Persistent knowledge base (v9): verified AI memory
    # =========================================================================
    #
    # Only APPROVED memories are ever used in analysis. Log text, agent
    # reports and model output can *suggest* a memory (PENDING_APPROVAL,
    # source != 'administrator') but never activate it by themselves — this
    # is the anti-poisoning boundary.

    def create_memory(
        self, *, memory_id: str, title: str, description: str | None,
        category: str, agent_id: str | None, host: str | None,
        process: str | None, service: str | None, network: str | None,
        evidence: list[dict[str, Any]] | None, source: str,
        created_by: str | None, status: str, confidence: str | None,
        scope: str, expires_at: str | None = None,
        question_id: str | None = None, alert_id: int | None = None,
    ) -> str:
        now = _now_iso()
        now_epoch = datetime.now(timezone.utc).timestamp()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO ai_memories(
                    memory_id, title, description, category, agent_id, host,
                    process, service, network, evidence_json, source,
                    created_by, status, confidence, scope,
                    created_at, created_epoch, expires_at, expiry_epoch,
                    question_id, alert_id
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    memory_id, title[:200], description, category, agent_id,
                    host, process, service, network,
                    json.dumps(evidence or [], ensure_ascii=False, default=str),
                    source, created_by, status, confidence, scope[:20],
                    now, now_epoch, expires_at,
                    (datetime.fromisoformat(expires_at).timestamp()
                     if expires_at else None),
                    question_id, alert_id,
                ),
            )
            self._commit()
        return memory_id

    @staticmethod
    def _memory_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        if d.get("evidence_json"):
            try:
                d["evidence"] = json.loads(d.pop("evidence_json"))
            except (TypeError, ValueError):
                d.pop("evidence_json", None)
        else:
            d.pop("evidence_json", None)
        return d

    def get_memory(self, memory_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM ai_memories WHERE memory_id = ?", (memory_id,)
            ).fetchone()
        return self._memory_row_to_dict(row) if row else None

    def list_memories(
        self, *, category: str | None = None, status: str | None = None,
        agent_id: str | None = None, include_expired: bool = True,
        limit: int = 200, offset: int = 0,
    ) -> list[dict[str, Any]]:
        now = datetime.now(timezone.utc).timestamp()
        # lazy expiry bookkeeping: rows past their validity window are EXPIRED
        with self._lock:
            self._conn.execute(
                """
                UPDATE ai_memories SET status = 'EXPIRED'
                WHERE expiry_epoch IS NOT NULL AND expiry_epoch < ?
                  AND status IN ('APPROVED', 'PENDING_APPROVAL')
                """,
                (now,),
            )
            self._commit()
        where: list[str] = []
        params: list[Any] = []
        if category:
            where.append("category = ?")
            params.append(category)
        if status:
            where.append("status = ?")
            params.append(status)
        if agent_id:
            where.append("agent_id = ?")
            params.append(agent_id)
        if not include_expired:
            where.append("status != 'EXPIRED'")
        cond = ("WHERE " + " AND ".join(where)) if where else ""
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT * FROM ai_memories {cond}
                ORDER BY id DESC LIMIT ? OFFSET ?
                """,
                (*params, limit, offset),
            ).fetchall()
        return [self._memory_row_to_dict(r) for r in rows]

    def approve_memory(
        self, memory_id: str, *, approved_by: str, status: str = "APPROVED"
    ) -> bool:
        ok = self._memory_status_check(memory_id, allowed=("PENDING_APPROVAL",))
        if not ok:
            return False
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE ai_memories SET status = ?, approved_by = ?, approved_at = ?,
                       updated_at = ?
                WHERE memory_id = ?
                """,
                (status, approved_by, _now_iso(), _now_iso(), memory_id),
            )
            self._commit()
        return cur.rowcount > 0

    def revoke_memory(
        self, memory_id: str, *, revoked_by: str, reason: str | None = None
    ) -> bool:
        """Administrator cancels knowledge. The reason is kept, not the row —
        history stays auditable while the knowledge stops being used."""
        ok = self._memory_status_check(
            memory_id, allowed=("APPROVED", "PENDING_APPROVAL")
        )
        if not ok:
            return False
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE ai_memories SET status = 'REVOKED', revoked_by = ?,
                       revoke_reason = ?, updated_at = ?
                WHERE memory_id = ?
                """,
                (revoked_by, reason, _now_iso(), memory_id),
            )
            self._commit()
        return cur.rowcount > 0

    def update_memory(
        self, memory_id: str, *, title: str | None = None,
        description: str | None = None, confidence: str | None = None,
        expires_at: str | None = ...,  # type: ignore[assignment]
    ) -> bool:
        updates: dict[str, Any] = {}
        if title is not None:
            updates["title"] = title[:200]
        if description is not None:
            updates["description"] = description
        if confidence is not None:
            updates["confidence"] = confidence
        if expires_at is not ...:
            updates["expires_at"] = expires_at
            updates["expiry_epoch"] = (
                datetime.fromisoformat(expires_at).timestamp() if expires_at else None
            )
        if not updates:
            return False
        updates["updated_at"] = _now_iso()
        with self._lock:
            sets = ", ".join(f"{k} = ?" for k in updates)
            cur = self._conn.execute(
                f"UPDATE ai_memories SET {sets} WHERE memory_id = ?",
                (*updates.values(), memory_id),
            )
            self._commit()
        return cur.rowcount > 0

    def _memory_status_check(
        self, memory_id: str, *, allowed: tuple[str, ...]
    ) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT status FROM ai_memories WHERE memory_id = ?", (memory_id,)
            ).fetchone()
        return bool(row) and row["status"] in allowed

    def usable_memories(self, *, now_epoch: float | None = None) -> list[dict[str, Any]]:
        """APPROVED, non-revoked, non-expired rows (candidate pool only)."""
        now_epoch = now_epoch if now_epoch is not None else datetime.now(timezone.utc).timestamp()
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM ai_memories
                WHERE status = 'APPROVED'
                  AND (expiry_epoch IS NULL OR expiry_epoch >= ?)
                ORDER BY id DESC LIMIT 2000
                """,
                (now_epoch,),
            ).fetchall()
        return [self._memory_row_to_dict(r) for r in rows]

    def record_memory_hits(self, memory_ids: list[str]) -> None:
        """Count real retrievals (observability signal, not truth)."""
        if not memory_ids:
            return
        now = _now_iso()
        with self._lock:
            for mid in memory_ids[:50]:
                self._conn.execute(
                    """
                    UPDATE ai_memories SET hit_count = hit_count + 1, last_hit_at = ?
                    WHERE memory_id = ?
                    """,
                    (now, mid),
                )
            self._commit()

    def memory_usage_summary(self) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT status, COUNT(*) AS c FROM ai_memories GROUP BY status
                """
            ).fetchall()
            per_cat = [
                {"category": r["category"], "approved": (
                    self._conn.execute(
                        """
                        SELECT COUNT(*) AS c FROM ai_memories
                        WHERE category = ? AND status = 'APPROVED'
                        """,
                        (r["category"],),
                    ).fetchone()["c"]
                )}
                for r in self._conn.execute(
                    "SELECT DISTINCT category FROM ai_memories ORDER BY category"
                ).fetchall()
            ]
        return {"status_counts": {r["status"]: r["c"] for r in rows}, "categories": per_cat}

    # -------------------------------------------------------------------------
    # AI knowledge questions (v10): admin asks; the answer may propose memory
    # -------------------------------------------------------------------------

    def create_ai_question(
        self, *, question_id: str, question: str, agent_id: str | None = None,
        evidence: list[dict[str, Any]] | None = None, asked_by: str | None = None,
        model: str | None = None, prompt_version: str | None = None,
    ) -> str:
        now = _now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO ai_questions(
                    question_id, question, context_json, agent_id,
                    status, asked_by, asked_at, asked_epoch,
                    model, prompt_version
                ) VALUES(?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    question_id, question,
                    json.dumps(evidence or [], ensure_ascii=False, default=str),
                    agent_id, "PENDING", asked_by, now,
                    datetime.now(timezone.utc).timestamp(),
                    model, prompt_version,
                ),
            )
            self._commit()
        return question_id

    @staticmethod
    def _question_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        if d.get("context_json"):
            try:
                d["evidence"] = json.loads(d.pop("context_json"))
            except (TypeError, ValueError):
                d.pop("context_json", None)
        else:
            d.pop("context_json", None)
        if d.get("answer_meta_json"):
            try:
                d["answer_meta"] = json.loads(d.pop("answer_meta_json"))
            except (TypeError, ValueError):
                d.pop("answer_meta_json", None)
        else:
            d.pop("answer_meta_json", None)
        if d.get("memory_proposal_ids"):
            try:
                d["memory_proposal_ids"] = json.loads(d["memory_proposal_ids"])
            except (TypeError, ValueError):
                d["memory_proposal_ids"] = []
        return d

    def get_ai_question(self, question_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM ai_questions WHERE question_id = ?", (question_id,)
            ).fetchone()
        return self._question_row_to_dict(row) if row else None

    def list_ai_questions(
        self, *, status: str | None = None, limit: int = 100, offset: int = 0,
    ) -> list[dict[str, Any]]:
        where, params = [], []
        if status:
            where.append("status = ?")
            params.append(status)
        cond = ("WHERE " + " AND ".join(where)) if where else ""
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT * FROM ai_questions {cond}
                ORDER BY id DESC LIMIT ? OFFSET ?
                """,
                (*params, limit, offset),
            ).fetchall()
        return [self._question_row_to_dict(r) for r in rows]

    def finish_ai_question(
        self, question_id: str, *, status: str, answer: str | None = None,
        answer_meta: dict[str, Any] | None = None,
        memory_proposal_ids: list[str] | None = None,
        duration_ms: float | None = None, error: str | None = None,
    ) -> bool:
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE ai_questions SET
                    status = ?, answer = ?, answer_meta_json = ?,
                    memory_proposal_ids = ?, answered_at = ?, duration_ms = ?,
                    error = ?
                WHERE question_id = ? AND status = 'PENDING'
                """,
                (
                    status, answer,
                    json.dumps(answer_meta, ensure_ascii=False, default=str)
                    if answer_meta is not None else None,
                    json.dumps(memory_proposal_ids or [], ensure_ascii=False),
                    _now_iso() if status != "PENDING" else None,
                    duration_ms, error, question_id,
                ),
            )
            self._commit()
        return cur.rowcount > 0

    def set_question_proposals(self, question_id: str, proposal_ids: list[str]) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE ai_questions SET memory_proposal_ids = ? WHERE question_id = ?",
                (json.dumps(proposal_ids, ensure_ascii=False), question_id),
            )
            self._commit()

    # -------------------------------------------------------------------------
    # AI action proposals (v11): observe-first engine output, admin executes
    # -------------------------------------------------------------------------

    def propose_ai_action(
        self, *, action_id: str, kind: str, rationale: str | None,
        target: dict[str, Any] | None, dedupe_key: str,
        source: str = "ai-analysis",
    ) -> str | None:
        """Insert one OBSERVED proposal; duplicate dedupe_key → None (no
        duplicate nagging). Observe-only: nothing here executes."""
        now = _now_iso()
        with self._lock:
            try:
                self._conn.execute(
                    """
                    INSERT INTO ai_action_proposals(
                        action_id, kind, rationale, target_json, source,
                        status, created_at, created_epoch, dedupe_key
                    ) VALUES(?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        action_id, kind, rationale,
                        json.dumps(target or {}, ensure_ascii=False, default=str),
                        source, "OBSERVED", now,
                        datetime.now(timezone.utc).timestamp(), dedupe_key,
                    ),
                )
                self._commit()
            except sqlite3.IntegrityError:
                return None
        return action_id

    @staticmethod
    def _action_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        for col, key in ("target_json", "target"), ("result_json", "result"):
            if d.get(col):
                try:
                    d[key] = json.loads(d.pop(col))
                except (TypeError, ValueError):
                    d.pop(col, None)
            else:
                d.pop(col, None)
        return d

    def get_ai_action(self, action_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM ai_action_proposals WHERE action_id = ?", (action_id,)
            ).fetchone()
        return self._action_row_to_dict(row) if row else None

    def list_ai_actions(
        self, *, status: str | None = None, limit: int = 100, offset: int = 0, kind: str | None = None,
    ) -> list[dict[str, Any]]:
        where, params = [], []
        if status:
            where.append("status = ?")
            params.append(status)
        if kind:
            where.append("kind = ?")
            params.append(kind)
        cond = ("WHERE " + " AND ".join(where)) if where else ""
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT * FROM ai_action_proposals {cond}
                ORDER BY id DESC LIMIT ? OFFSET ?
                """,
                (*params, limit, offset),
            ).fetchall()
        return [self._action_row_to_dict(r) for r in rows]

    def decide_ai_action(
        self, action_id: str, *, decided_by: str, status: str,
    ) -> bool:
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE ai_action_proposals
                SET status = ?, decided_by = ?, decided_at = ?
                WHERE action_id = ? AND status = 'OBSERVED'
                """,
                (status, decided_by, _now_iso(), action_id),
            )
            self._commit()
        return cur.rowcount > 0

    def finish_ai_action(
        self, action_id: str, *, status: str,
        result: dict[str, Any] | None = None,
    ) -> bool:
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE ai_action_proposals SET status = ?, result_json = ?
                WHERE action_id = ?
                """,
                (
                    status,
                    json.dumps(result or {}, ensure_ascii=False, default=str),
                    action_id,
                ),
            )
            self._commit()
        return cur.rowcount > 0

    # =========================================================================
    # Endpoint traffic monitoring (v6): per-interface counters + connections
    # =========================================================================

    def insert_traffic_samples(
        self,
        agent_id: str,
        samples: list[dict[str, Any]],
        *,
        retention: int = 576,
        collected_epoch: float | None = None,
    ) -> dict[str, Any]:
        """Store one sample per interface; compute rates from the previous
        sample of the same (agent, interface). Counter resets (reboot/interface
        recreate) produce a NULL rate instead of a bogus spike."""
        now_epoch = time.time() if collected_epoch is None else collected_epoch
        now = datetime.fromtimestamp(now_epoch, timezone.utc).isoformat(timespec="milliseconds")
        stored = 0
        with self._lock:
            for s in samples:
                iface = str(s.get("interface") or "").strip()[:64]
                if not iface:
                    continue
                rx = int(s.get("rx_bytes") or 0)
                tx = int(s.get("tx_bytes") or 0)
                prev = self._conn.execute(
                    """
                    SELECT epoch, rx_bytes, tx_bytes FROM agent_traffic_samples
                    WHERE agent_id = ? AND interface = ? AND epoch < ?
                    ORDER BY epoch DESC LIMIT 1
                    """,
                    (agent_id, iface, now_epoch),
                ).fetchone()
                rx_rate = tx_rate = None
                if prev is not None:
                    dt = now_epoch - float(prev["epoch"])
                    if dt > 0.2 and rx >= prev["rx_bytes"] and tx >= prev["tx_bytes"]:
                        rx_rate = round((rx - prev["rx_bytes"]) / dt, 1)
                        tx_rate = round((tx - prev["tx_bytes"]) / dt, 1)
                connections = s.get("connections")
                self._conn.execute(
                    """
                    INSERT INTO agent_traffic_samples(
                        agent_id, ts, epoch, interface, rx_bytes, tx_bytes,
                        rx_rate, tx_rate, active_connections, connections_json
                    ) VALUES(?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        agent_id, now, now_epoch, iface, rx, tx, rx_rate, tx_rate,
                        len(connections) if isinstance(connections, list) else None,
                        json.dumps(connections, ensure_ascii=False, default=str)[: 64 * 1024]
                        if isinstance(connections, list) else None,
                    ),
                )
                stored += 1
            self._commit()
        self._prune_traffic(agent_id, retention)
        return {"stored": stored}

    def _prune_traffic(self, agent_id: str, retention: int) -> None:
        with self._lock:
            self._conn.execute(
                """
                DELETE FROM agent_traffic_samples WHERE agent_id = ? AND id NOT IN (
                    SELECT id FROM agent_traffic_samples WHERE agent_id = ?
                    ORDER BY epoch DESC LIMIT ?
                )
                """,
                (agent_id, agent_id, max(10, int(retention))),
            )
            self._commit()

    def list_traffic_samples(
        self, agent_id: str, *, hours: float = 24, limit: int = 600, include_connections: bool = True,
    ) -> list[dict[str, Any]]:
        since = datetime.now(timezone.utc).timestamp() - max(0.25, float(hours)) * 3600
        connection_column = ", connections_json" if include_connections else ""
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT id, ts, epoch, interface, rx_bytes, tx_bytes, rx_rate, tx_rate,
                       active_connections{connection_column}
                FROM agent_traffic_samples
                WHERE agent_id = ? AND epoch >= ?
                ORDER BY epoch ASC LIMIT ?
                """,
                (agent_id, since, limit),
            ).fetchall()
        if not include_connections:
            return [dict(row) for row in rows]
        out = []
        for r in rows:
            d = dict(r)
            if d.get("connections_json"):
                try:
                    d["connections"] = json.loads(d.pop("connections_json"))
                except (TypeError, ValueError):
                    d.pop("connections_json", None)
            else:
                d.pop("connections_json", None)
            out.append(d)
        return out

    def latest_traffic_sample(self, agent_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT ts, epoch, interface, rx_bytes, tx_bytes, rx_rate, tx_rate,
                       active_connections, connections_json
                FROM agent_traffic_samples WHERE agent_id = ?
                ORDER BY epoch DESC, connections_json IS NULL, id ASC LIMIT 1
                """,
                (agent_id,),
            ).fetchone()
        if row is None:
            return None
        d = dict(row)
        if d.get("connections_json"):
            try:
                d["connections"] = json.loads(d.pop("connections_json"))
            except (TypeError, ValueError):
                d.pop("connections_json", None)
        return d

    def list_audit(
        self, *, action: str | None = None, target_contains: str | None = None, limit: int = 100, offset: int = 0
    ) -> tuple[list[dict[str, Any]], int]:
        cond, params = "", []
        if action:
            cond = "WHERE action = ?"
            params.append(action)
        if target_contains:
            cond += (" AND " if cond else "WHERE ") + "instr(target, ?) > 0"
            params.append(target_contains)
        with self._lock:
            total = self._conn.execute(
                f"SELECT COUNT(*) AS c FROM admin_audit {cond}", params
            ).fetchone()["c"]
            rows = self._conn.execute(
                f"SELECT * FROM admin_audit {cond} ORDER BY id DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            if d.get("detail_json"):
                try:
                    d["detail"] = json.loads(d.pop("detail_json"))
                except (TypeError, ValueError):
                    d.pop("detail_json", None)
            out.append(d)
        return out, int(total)

    def dashboard_recent_audit(self, limit: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT at, actor, action, target, outcome FROM admin_audit ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

    # =========================================================================
    # Interactive Python console (v3): sessions and commands
    # =========================================================================

    def create_console_session(
        self,
        *,
        session_id: str,
        agent_id: str,
        actor: str,
        ttl_seconds: int,
        idle_timeout_seconds: int,
        policy: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = _now_iso()
        now_epoch = datetime.now(timezone.utc).timestamp()
        expiry_epoch = now_epoch + max(60, int(ttl_seconds))
        expiry_iso = datetime.fromtimestamp(expiry_epoch, timezone.utc).isoformat(timespec="seconds")
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO console_sessions(
                    id, agent_id, actor, created_at, created_epoch, expires_at,
                    expiry_epoch, idle_timeout_seconds, status, policy_json,
                    last_active_at
                ) VALUES(?,?,?,?,?,?,?,?, 'creating', ?, ?)
                """,
                (
                    session_id, agent_id, actor, now, now_epoch, expiry_iso,
                    expiry_epoch, idle_timeout_seconds,
                    json.dumps(policy or {}, ensure_ascii=False, default=str), now,
                ),
            )
            self._commit()
        return self.get_console_session(session_id)  # type: ignore[return-value]

    @staticmethod
    def _console_session_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        if d.get("policy_json"):
            try:
                d["policy"] = json.loads(d.pop("policy_json"))
            except (TypeError, ValueError):
                d.pop("policy_json", None)
        return d

    def get_console_session(self, session_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM console_sessions WHERE id = ?", (session_id,)
            ).fetchone()
        return self._console_session_row_to_dict(row) if row else None

    def list_console_sessions(
        self,
        *,
        agent_id: str | None = None,
        actor: str | None = None,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        where: list[str] = []
        params: list[Any] = []
        if agent_id:
            where.append("agent_id = ?")
            params.append(agent_id)
        if actor:
            where.append("actor = ?")
            params.append(actor)
        if status:
            where.append("status = ?")
            params.append(status)
        cond = ("WHERE " + " AND ".join(where)) if where else ""
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT * FROM console_sessions {cond}
                ORDER BY created_epoch DESC LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
        return [self._console_session_row_to_dict(r) for r in rows]

    def update_console_session(
        self, session_id: str, *, status: str | None = None, touch: bool = False,
        expected: tuple[str, ...] = (), error: str | None = None,
    ) -> None:
        now = _now_iso()
        with self._lock:
            if status:
                where = "id=?"
                if expected:
                    where += f" AND status IN ({','.join('?' for _ in expected)})"
                self._conn.execute(
                    "UPDATE console_sessions SET status=?, error=COALESCE(?, error), "
                    "last_active_at=CASE WHEN ? THEN ? ELSE last_active_at END, "
                    "closed_at=CASE WHEN ? THEN COALESCE(closed_at, ?) ELSE closed_at END "
                    f"WHERE {where}",
                    (status, error, touch, now, status in {"terminated", "expired", "lost", "failed"},
                     now, session_id, *expected),
                )
            elif touch:
                self._conn.execute(
                    "UPDATE console_sessions SET last_active_at=? WHERE id=? AND status='active'",
                    (now, session_id),
                )
            self._commit()

    def count_active_console_sessions(
        self, *, actor: str | None = None, agent_id: str | None = None
    ) -> int:
        where = ["status IN ('creating', 'active', 'terminating')", "(expiry_epoch IS NULL OR expiry_epoch>?)"]
        params: list[Any] = [time.time()]
        if actor:
            where.append("actor=?")
            params.append(actor)
        if agent_id:
            where.append("agent_id=?")
            params.append(agent_id)
        with self._lock:
            row = self._conn.execute(
                f"SELECT COUNT(*) FROM console_sessions WHERE {' AND '.join(where)}",
                params,
            ).fetchone()
        return int(row[0])

    def sweep_console_sessions(self, now_epoch: float | None = None, *, session_id=None,
                               actor=None, limit: int = 64) -> int:
        """Close a bounded set of expired sessions and settle their queued commands."""
        now_epoch = time.time() if now_epoch is None else now_epoch
        where, values = "", []
        if session_id:
            where, values = "AND s.id=?", [session_id]
        elif actor:
            where, values = "AND s.actor=?", [actor]
        select = f"""
            SELECT s.id FROM console_sessions AS s
            WHERE s.status IN ('creating', 'active', 'terminating') {where}
                AND (s.expiry_epoch <= ? OR
                     (? - unixepoch(s.last_active_at) > s.idle_timeout_seconds
                      AND NOT EXISTS (
                        SELECT 1 FROM agent_tasks AS t WHERE t.console_session_id=s.id
                          AND t.type='console_command' AND t.status='dispatched' AND t.expiry_epoch>?
                      )))
            LIMIT ?
        """
        params = (*values, now_epoch, now_epoch, now_epoch, max(1, min(limit, 500)))
        with self._lock:
            if not self._conn.execute(select, params).fetchone():
                return 0
            with self.transaction():
                rows = self._conn.execute(select, params).fetchall()
                for row in rows:
                    self.update_console_session(row["id"], status="expired")
                    self.cancel_console_tasks(row["id"], "session expired")
        return len(rows)

    def count_pending_console_commands(self, session_id: str) -> int:
        with self._lock:
            return self._conn.execute(
                "SELECT COUNT(*) FROM console_commands WHERE session_id=? "
                "AND status IN ('queued', 'dispatched', 'running', 'cancelling')", (session_id,),
            ).fetchone()[0]

    def cancel_console_tasks(self, session_id: str, reason: str, *, command_id: str | None = None,
                             keep_command: str | None = None) -> None:
        with self._lock:
            task_filter = " AND console_command_id=?" if command_id else ""
            command_filter = " AND id=?" if command_id else " AND id!=?" if keep_command else ""
            self._conn.execute(
                "UPDATE agent_tasks SET status='cancelled', error=?, finished_at=? "
                "WHERE console_session_id=? AND type IN ('console_session', 'console_command') "
                "AND status IN ('pending', 'dispatched')" + task_filter,
                (reason, _now_iso(), session_id, *((command_id,) if command_id else ())),
            )
            self._conn.execute(
                "UPDATE console_commands SET status='cancelled', error=?, finished_at=? "
                "WHERE session_id=? AND status IN ('queued', 'dispatched', 'running', 'cancelling')" + command_filter,
                (reason, _now_iso(), session_id, *((command_id or keep_command,) if command_id or keep_command else ())),
            )
            self._commit()

    def next_console_seq(self, session_id: str) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(MAX(seq), 0) AS m FROM console_commands WHERE session_id = ?",
                (session_id,),
            ).fetchone()
        return int(row["m"]) + 1

    def create_console_command(
        self, *, command_id: str, session_id: str, seq: int, code: str
    ) -> dict[str, Any]:
        now = _now_iso()
        now_epoch = datetime.now(timezone.utc).timestamp()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO console_commands(
                    id, session_id, seq, code, status, submitted_at, submitted_epoch
                ) VALUES(?,?,?,?, 'queued', ?, ?)
                """,
                (command_id, session_id, seq, code, now, now_epoch),
            )
            self._commit()
        return self.get_console_command(command_id)  # type: ignore[return-value]

    def get_console_command(self, command_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM console_commands WHERE id = ?", (command_id,)
            ).fetchone()
        return dict(row) if row else None

    def set_console_command_status(self, command_id: str, status: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE console_commands SET status = ? WHERE id = ?", (status, command_id)
            )
            self._commit()
        return cur.rowcount > 0

    def complete_console_command(
        self,
        command_id: str,
        *,
        ok: bool,
        stdout: str,
        stderr: str,
        result_repr: str | None,
        error: str | None,
        duration_ms: float,
        truncated: bool = False,
    ) -> bool:
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE console_commands SET status = ?, finished_at = ?, stdout = ?,
                       stderr = ?, result_repr = ?, error = ?, duration_ms = ?,
                       truncated = ?
                WHERE id = ? AND status IN ('queued', 'dispatched', 'running', 'cancelling')
                """,
                (
                    "completed" if ok else "failed", _now_iso(), stdout, stderr,
                    result_repr, error, duration_ms, int(truncated), command_id,
                ),
            )
            self._commit()
        return cur.rowcount > 0

    def list_console_commands(
        self, session_id: str, *, limit: int = 50, offset: int = 0, after_seq: int = 0,
    ) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM console_commands WHERE session_id=? AND seq>? ORDER BY seq LIMIT ? OFFSET ?",
                (session_id, after_seq, limit, offset),
            ).fetchall()
        return [dict(row) for row in rows]

    # =========================================================================
    # Event Observability, Duplicate Ingestion Stats & Retention (v12)
    # =========================================================================

    _AI_STATS_FIELDS = (
        "attempts", "successes", "failures", "deferrals", "model_calls",
        "prompt_tokens", "completion_tokens", "calls_with_prompt_tokens",
        "calls_with_completion_tokens", "duration_ms", "duration_count",
        "calls_with_token_data", "calls_with_complete_usage", "total_tokens",
    )

    def _increment_counter(self, key: str, value: int | float) -> None:
        # Called inside the same transaction as the operation being observed.
        cast = "REAL" if isinstance(value, float) else "INTEGER"
        self._conn.execute(
            f"INSERT INTO meta(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET "
            f"value=CAST(CAST(meta.value AS {cast}) + CAST(excluded.value AS {cast}) AS TEXT)",
            (key, str(value)),
        )

    def _observability_cutoff(self) -> str:
        current = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
        return (current - timedelta(hours=self.observability_bucket_hours - 1)).strftime("%Y-%m-%dT%H:00:00Z")

    @staticmethod
    def _ai_activity_mode(task_type: str) -> str:
        return "batch" if task_type == "alert_analysis_batch" else "single" if task_type == "alert_analysis" else "other"

    def _record_ai_observability(self, task_type: str, **values: int | float) -> None:
        if any(name not in self._AI_STATS_FIELDS or value < 0 for name, value in values.items()):
            raise ValueError("invalid AI observability counter")
        mode = self._ai_activity_mode(task_type)
        bucket = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:00:00Z")
        fields = self._AI_STATS_FIELDS
        names = ", ".join(fields)
        updates = ", ".join(f"{name}={name}+excluded.{name}" for name in fields)
        params = [bucket, mode, *(values.get(name, 0) for name in fields), _now_iso()]
        self._conn.execute(
            f"INSERT INTO ai_observability_stats(bucket_hour, mode, {names}, updated_at) "
            f"VALUES ({','.join('?' for _ in params)}) ON CONFLICT(bucket_hour, mode) "
            f"DO UPDATE SET {updates}, updated_at=excluded.updated_at", params,
        )
        for name, value in values.items():
            self._increment_counter(f"ai_observability:{mode}:{name}", value)
        self._conn.execute("DELETE FROM ai_observability_stats WHERE bucket_hour < ?", (self._observability_cutoff(),))

    def record_event_ingest_stats(
        self,
        events_ingested: int = 0,
        duplicates_skipped: int = 0,
        malformed_skipped: int = 0,
        alerts_created: int = 0,
        bucket_hour: str | None = None,
    ) -> None:
        values = {"events_ingested": events_ingested, "duplicates_skipped": duplicates_skipped,
                  "malformed_skipped": malformed_skipped, "alerts_created": alerts_created}
        if any(not isinstance(value, int) or value < 0 for value in values.values()):
            raise ValueError("ingestion counters must be nonnegative integers")
        if bucket_hour is None:
            bucket_hour = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:00:00Z")
        else:
            bucket = datetime.fromisoformat(bucket_hour)
            bucket = bucket.replace(tzinfo=timezone.utc) if bucket.tzinfo is None else bucket.astimezone(timezone.utc)
            if bucket.minute or bucket.second or bucket.microsecond or bucket > datetime.now(timezone.utc):
                raise ValueError("ingestion bucket must be a current or past UTC hour")
            bucket_hour = bucket.strftime("%Y-%m-%dT%H:00:00Z")
        now_iso = _now_iso()
        with self.transaction():
            self._conn.execute(
                """
                INSERT INTO event_ingestion_stats(
                    bucket_hour, events_ingested, duplicates_skipped,
                    malformed_skipped, alerts_created, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(bucket_hour) DO UPDATE SET
                    events_ingested = events_ingested + excluded.events_ingested,
                    duplicates_skipped = duplicates_skipped + excluded.duplicates_skipped,
                    malformed_skipped = malformed_skipped + excluded.malformed_skipped,
                    alerts_created = alerts_created + excluded.alerts_created,
                    updated_at = excluded.updated_at
                """,
                (
                    bucket_hour, events_ingested, duplicates_skipped,
                    malformed_skipped, alerts_created, now_iso,
                ),
            )
            for name, value in values.items():
                self._increment_counter(f"observability:{name}", value)
            self._conn.execute("DELETE FROM event_ingestion_stats WHERE bucket_hour < ?", (self._observability_cutoff(),))

    def get_total_duplicates_skipped(self) -> int:
        with self._lock:
            value = self.get_meta("observability:duplicates_skipped")
            return int(value) if value is not None else 0

    @staticmethod
    def _semantic_alert_frequencies(connection, since_epoch: float, until_epoch: float) -> list[dict[str, Any]]:
        """Read-only repetition measurements; no event is merged or gated."""
        rows = connection.execute("""
            WITH groups AS (
                SELECT signature_id,src_ip,severity,count(*) AS alert_count FROM alerts
                WHERE ts_epoch BETWEEN :start AND :end GROUP BY signature_id,src_ip,severity
                HAVING count(*)>1 ORDER BY alert_count DESC,signature_id,src_ip LIMIT 20
            ), matches AS (
                SELECT DISTINCT a.id,g.signature_id,g.src_ip,g.severity
                FROM ai_activity a
                JOIN json_each(CASE WHEN json_valid(a.ref_json) THEN a.ref_json ELSE '[]' END) r
                JOIN alerts al ON al.id=CASE WHEN r.type='object' THEN COALESCE(
                    json_extract(r.value,'$.alert_id'), CASE WHEN json_extract(r.value,'$.type')='alert'
                    THEN json_extract(r.value,'$.id') END) END
                JOIN groups g ON al.signature_id IS g.signature_id AND al.src_ip IS g.src_ip AND al.severity IS g.severity
                WHERE a.created_epoch>=:start AND al.ts_epoch BETWEEN :start AND :end
            ), counts AS (
                SELECT m.signature_id,m.src_ip,m.severity,count(*) AS attempts,
                    sum((SELECT count(*) FROM json_each(CASE WHEN json_valid(a.timeline_json)
                         THEN a.timeline_json ELSE '[]' END) t
                         WHERE CASE WHEN t.type='object' THEN json_extract(t.value,'$.stage') END='MODEL_CALL_STARTED')) AS calls
                FROM matches m JOIN ai_activity a ON a.id=m.id GROUP BY m.signature_id,m.src_ip,m.severity
            )
            SELECT g.*,coalesce(c.attempts,0) AS retained_analysis_activities,coalesce(c.calls,0) AS model_calls_recorded
            FROM groups g LEFT JOIN counts c ON c.signature_id IS g.signature_id AND c.src_ip IS g.src_ip
                AND c.severity IS g.severity
            ORDER BY g.alert_count DESC,g.signature_id,g.src_ip""", {"start": since_epoch, "end": until_epoch})
        return [dict(row) for row in rows]

    @contextmanager
    def _event_stats_snapshot(self):
        # Keep the history scan out of the shared writer's queue. All stats
        # in a response still come from one SQLite snapshot.
        with self.read_connection() as reader:
            yield reader

    def get_event_observability_stats(self, *, max_attempts: int = 3) -> dict[str, Any]:
        now_epoch = datetime.now(timezone.utc).timestamp()
        day_epoch = now_epoch - 86400
        this_hour = datetime.fromtimestamp(now_epoch, timezone.utc).replace(minute=0, second=0, microsecond=0)
        frequency_start = this_hour - timedelta(hours=23)

        with self._event_stats_snapshot() as reader:
            event_hours = {row["hour"]: int(row["c"]) for row in reader.execute(
                "SELECT strftime('%Y-%m-%dT%H:00:00Z', ts_epoch, 'unixepoch') AS hour, COUNT(*) AS c "
                "FROM events WHERE ts_epoch>=? AND ts_epoch<=? GROUP BY hour",
                (frequency_start.timestamp(), now_epoch),
            )}
            alert_hours = {row["hour"]: int(row["c"]) for row in reader.execute(
                "SELECT strftime('%Y-%m-%dT%H:00:00Z', ts_epoch, 'unixepoch') AS hour, COUNT(*) AS c "
                "FROM alerts WHERE ts_epoch>=? AND ts_epoch<=? GROUP BY hour",
                (frequency_start.timestamp(), now_epoch),
            )}
            frequency = []
            for index in range(24):
                bucket = (frequency_start + timedelta(hours=index)).strftime("%Y-%m-%dT%H:00:00Z")
                frequency.append({"bucket_hour": bucket, "events": event_hours.get(bucket, 0), "alerts": alert_hours.get(bucket, 0)})
            # Events
            ev_24h = int(reader.execute(
                "SELECT COUNT(*) FROM events WHERE ts_epoch >= ? AND ts_epoch <= ?", (day_epoch, now_epoch)
            ).fetchone()[0])
            type_rows = reader.execute(
                "SELECT event_type, COUNT(*) AS c FROM events GROUP BY event_type ORDER BY c DESC"
            ).fetchall()
            ev_total = sum(row["c"] for row in type_rows)
            ev_by_type = {r["event_type"] or "unknown": int(r["c"]) for r in type_rows}

            # Alerts
            al_24h = int(reader.execute(
                "SELECT COUNT(*) FROM alerts WHERE ts_epoch >= ? AND ts_epoch <= ?", (day_epoch, now_epoch)
            ).fetchone()[0])
            sev_rows = reader.execute(
                "SELECT severity, COUNT(*) AS c FROM alerts GROUP BY severity ORDER BY severity ASC"
            ).fetchall()
            al_total = sum(row["c"] for row in sev_rows)
            al_by_sev = {int(r["severity"] or 0): int(r["c"]) for r in sev_rows}

            sig_rows = reader.execute(
                """
                SELECT signature_id, signature, severity, COUNT(*) AS c
                FROM alerts
                GROUP BY signature_id, signature, severity
                ORDER BY c DESC LIMIT 10
                """
            ).fetchall()
            top_sigs = [
                {
                    "signature_id": r["signature_id"],
                    "signature": r["signature"],
                    "severity": r["severity"],
                    "count": int(r["c"]),
                }
                for r in sig_rows
            ]
            by_signature = {str(row["signature_id"]) if row["signature_id"] is not None else "unknown": int(row["c"])
                            for row in reader.execute("SELECT signature_id, COUNT(*) AS c FROM alerts GROUP BY signature_id")}
            semantic_groups = self._semantic_alert_frequencies(reader, day_epoch, now_epoch)

            # Ingestion & Duplicates
            counters = dict(reader.execute(
                "SELECT key,value FROM meta WHERE key GLOB 'observability:*' OR key GLOB 'ai_observability:*'"))
            ingest_totals = {short: int(counters.get(f"observability:{name}") or 0) for short, name in (
                ("ing", "events_ingested"), ("dup", "duplicates_skipped"),
                ("mal", "malformed_skipped"), ("alt", "alerts_created"),
            )}
            recent_hourly = [
                dict(r) for r in reader.execute(
                    "SELECT * FROM event_ingestion_stats WHERE bucket_hour>=? ORDER BY bucket_hour DESC LIMIT 24",
                    (frequency_start.strftime("%Y-%m-%dT%H:00:00Z"),),
                ).fetchall()
            ]

            # AI Activity
            ai_status_rows = reader.execute(
                "SELECT status, COUNT(*) AS c FROM ai_activity GROUP BY status"
            ).fetchall()
            ai_calls = sum(row["c"] for row in ai_status_rows)
            ai_by_status = {r["status"]: int(r["c"]) for r in ai_status_rows}

            token_row = reader.execute(
                """
                SELECT COALESCE(SUM(prompt_tokens), 0) AS p_tokens,
                       COALESCE(SUM(completion_tokens), 0) AS c_tokens,
                       COUNT(prompt_tokens) AS prompt_count,
                       COUNT(completion_tokens) AS completion_count,
                       AVG(duration_ms) AS avg_duration
                FROM ai_activity
                """
            ).fetchone()
            by_mode = {mode: {name: float(counters.get(f"ai_observability:{mode}:{name}") or 0) if name == "duration_ms"
                              else int(counters.get(f"ai_observability:{mode}:{name}") or 0)
                              for name in self._AI_STATS_FIELDS} for mode in ("single", "batch", "other")}
            ai_totals = {name: sum(mode[name] for mode in by_mode.values()) for name in self._AI_STATS_FIELDS}
            analysis_totals = {name: by_mode["single"][name] + by_mode["batch"][name] for name in self._AI_STATS_FIELDS}
            ai_recent = [dict(row) for row in reader.execute(
                "SELECT * FROM ai_observability_stats WHERE bucket_hour>=? ORDER BY bucket_hour DESC, mode LIMIT 72",
                (frequency_start.strftime("%Y-%m-%dT%H:00:00Z"),),
            )]

            # AI Analyses Queue Health
            anal_status_rows = reader.execute(
                "SELECT status, COUNT(*) AS c FROM alert_analyses GROUP BY status"
            ).fetchall()
            anal_by_status = {r["status"]: int(r["c"]) for r in anal_status_rows}
            intake_depth = int(reader.execute("SELECT COUNT(*) FROM ai_analysis_intake").fetchone()[0])
            retry_depth = int(reader.execute(
                "SELECT COUNT(*) FROM alert_analyses WHERE status='FAILED' AND retry_blocked=0 AND attempts<? AND provider_failures<?",
                (max_attempts, max_attempts),
            ).fetchone()[0])
            queue_depth = anal_by_status.get("PENDING", 0) + intake_depth + retry_depth

            oldest_pending_row = reader.execute(
                """
                SELECT created_at FROM (
                    SELECT created_at FROM alert_analyses WHERE status='PENDING' OR
                        (status='FAILED' AND retry_blocked=0 AND attempts<? AND provider_failures<?)
                    UNION ALL SELECT created_at FROM ai_analysis_intake
                )
                ORDER BY created_at ASC LIMIT 1
                """, (max_attempts, max_attempts),
            ).fetchone()
            oldest_pending_age_s: float | None = None
            if oldest_pending_row and oldest_pending_row["created_at"]:
                try:
                    dt = datetime.fromisoformat(str(oldest_pending_row["created_at"]))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    oldest_pending_age_s = max(0.0, now_epoch - dt.timestamp())
                except ValueError:
                    pass

            batch_count = int(reader.execute(
                "SELECT COUNT(DISTINCT batch_id) FROM alert_analyses WHERE batch_id IS NOT NULL"
            ).fetchone()[0])
            single_count = int(reader.execute(
                "SELECT COUNT(*) FROM alert_analyses WHERE batch_id IS NULL"
            ).fetchone()[0])

        return {
            "events": {
                "total": ev_total,
                "last_24h": ev_24h,
                "by_type": ev_by_type,
                "count_scope": "retained_events",
            },
            "alerts": {
                "total": al_total,
                "last_24h": al_24h,
                "by_severity": al_by_sev,
                "top_signatures": top_sigs,
                "by_signature_id": by_signature,
                "semantic_groups_last_24h": semantic_groups,
                "semantic_group_fields": ["signature_id", "src_ip", "severity"],
            },
            "frequency_hourly_utc": frequency,
            "ingestion": {
                "lifetime_events_ingested": int(ingest_totals["ing"]),
                "lifetime_duplicates_skipped": int(ingest_totals["dup"]),
                "lifetime_malformed_skipped": int(ingest_totals["mal"]),
                "lifetime_alerts_created": int(ingest_totals["alt"]),
                "recent_hourly": recent_hourly,
                "tracking_started_at": counters.get("observability:started_at"),
                "bucket_retention_hours": self.observability_bucket_hours,
            },
            "ai_observability": {
                "total_calls": ai_totals["model_calls"],
                "tracking_started_at": counters.get("ai_observability:started_at"),
                "analysis_attempts": analysis_totals["attempts"],
                "analysis_successes": analysis_totals["successes"],
                "analysis_failures": analysis_totals["failures"],
                "analysis_deferrals": analysis_totals["deferrals"],
                "by_mode": by_mode,
                "recent_hourly": ai_recent,
                "retained_activity_count": ai_calls,
                "by_status": ai_by_status,
                "calls_with_token_data": ai_totals["calls_with_token_data"],
                "calls_with_complete_usage": ai_totals["calls_with_complete_usage"],
                "prompt_tokens_recorded": ai_totals["prompt_tokens"] if ai_totals["calls_with_prompt_tokens"] else None,
                "completion_tokens_recorded": ai_totals["completion_tokens"] if ai_totals["calls_with_completion_tokens"] else None,
                "total_tokens_recorded": ai_totals["total_tokens"] if ai_totals["calls_with_complete_usage"] else None,
                "token_totals_are_partial": ai_totals["calls_with_complete_usage"] < ai_totals["model_calls"],
                "avg_duration_ms": round(ai_totals["duration_ms"] / ai_totals["duration_count"], 1) if ai_totals["duration_count"] else None,
                "retained_activity_usage": {
                    "prompt_tokens": int(token_row["p_tokens"]) if token_row["prompt_count"] else None,
                    "completion_tokens": int(token_row["c_tokens"]) if token_row["completion_count"] else None,
                    "avg_duration_ms": round(float(token_row["avg_duration"]), 1) if token_row["avg_duration"] is not None else None,
                    "model_call_count": None,
                },
                "queue": {
                    "depth": queue_depth,
                    "intake_depth": intake_depth,
                    "retryable_failed_depth": retry_depth,
                    "processing": anal_by_status.get("PROCESSING", 0),
                    "oldest_pending_age_seconds": round(oldest_pending_age_s, 1) if oldest_pending_age_s is not None else None,
                    "by_status": anal_by_status,
                    "batches_dispatched": by_mode["batch"]["model_calls"],
                    "single_dispatched": by_mode["single"]["model_calls"],
                    "retained_analysis_batch_groups": batch_count,
                    "retained_individual_analysis_rows": single_count,
                },
            },
            "generated_at": _now_iso(),
        }

    _EVENT_RETENTION_PROTECTED = """(
        event_type IS NULL OR lower(event_type)='alert'
        OR EXISTS (SELECT 1 FROM alerts al WHERE al.event_id=events.id)
        OR (flow_id IS NOT NULL AND EXISTS (SELECT 1 FROM alerts al WHERE al.flow_id=events.flow_id))
        OR CASE WHEN json_valid(raw_json)
                THEN json_type(raw_json, '$.alert') IS NOT NULL OR COALESCE(lower(json_extract(raw_json, '$.event_type'))='alert', 0)
                ELSE 1 END
    )"""
    _JOB_RETENTION_ELIGIBLE = """(
        status IN ('completed','failed','cancelled','interrupted') AND finished_at IS NOT NULL
        AND kind='monitoring'
        AND NOT EXISTS (SELECT 1 FROM metric_schedules ms WHERE ms.last_job_id=background_jobs.id AND ms.run_token IS NOT NULL)
    )"""
    _AI_RETENTION_ELIGIBLE = """(
        status IN ('COMPLETED','FAILED','TIMEOUT')
        AND task_type NOT IN ('alert_analysis','alert_analysis_batch','investigation','question','knowledge_question','diagnostic')
        AND (ref_json IS NULL OR CASE WHEN json_valid(ref_json)
             THEN json_type(ref_json)='array' AND json_array_length(ref_json)=0 ELSE 0 END)
    )"""

    def preview_retention_counts(
        self,
        keep_non_alert_events_days: int | None = None,
        keep_metric_samples_days: int | None = 30,
        keep_background_jobs_days: int | None = 14,
        keep_ai_activity_records: int | None = 1000,
        now_epoch: float | None = None,
    ) -> dict[str, int]:
        now_epoch = now_epoch if now_epoch is not None else datetime.now(timezone.utc).timestamp()
        counts: dict[str, int] = {
            "eligible_non_alert_events": 0,
            "protected_alert_events": 0,
            "protected_evidence_events": 0,
            "eligible_metric_samples": 0,
            "eligible_finished_jobs": 0,
            "eligible_ai_activity": 0,
            "protected_ai_activity": 0,
        }
        with self._lock:
            # Protected alerts count
            counts["protected_alert_events"] = int(self._conn.execute(
                "SELECT COUNT(*) FROM events WHERE lower(event_type)='alert' OR EXISTS (SELECT 1 FROM alerts al WHERE al.event_id=events.id)"
            ).fetchone()[0])
            counts["protected_evidence_events"] = int(self._conn.execute(
                f"SELECT COUNT(*) FROM events WHERE {self._EVENT_RETENTION_PROTECTED}"
            ).fetchone()[0])

            if keep_non_alert_events_days is not None and keep_non_alert_events_days > 0:
                cutoff = now_epoch - keep_non_alert_events_days * 86400
                counts["eligible_non_alert_events"] = int(self._conn.execute(
                    f"""
                    SELECT COUNT(*) FROM events
                    WHERE NOT {self._EVENT_RETENTION_PROTECTED}
                      AND ts_epoch < ?
                    """,
                    (cutoff,),
                ).fetchone()[0])

            if keep_metric_samples_days is not None and keep_metric_samples_days > 0:
                cutoff = now_epoch - keep_metric_samples_days * 86400
                from netagent.services.endpoint_history import METRIC_PURGE_ELIGIBILITY

                counts["eligible_metric_samples"] = int(self._conn.execute(
                    f"SELECT COUNT(*) FROM metric_samples WHERE ts_epoch < ? AND ({METRIC_PURGE_ELIGIBILITY})", (cutoff,)
                ).fetchone()[0])

            if keep_background_jobs_days is not None and keep_background_jobs_days > 0:
                cutoff = now_epoch - keep_background_jobs_days * 86400
                counts["eligible_finished_jobs"] = int(self._conn.execute(
                    f"""
                    SELECT COUNT(*) FROM background_jobs
                    WHERE {self._JOB_RETENTION_ELIGIBLE}
                      AND finished_at < ?
                    """,
                    (cutoff,),
                ).fetchone()[0])
            eligible_ai = int(self._conn.execute(
                f"SELECT COUNT(*) FROM ai_activity WHERE {self._AI_RETENTION_ELIGIBLE}"
            ).fetchone()[0])
            counts["protected_ai_activity"] = int(self._conn.execute("SELECT COUNT(*) FROM ai_activity").fetchone()[0]) - eligible_ai
            if keep_ai_activity_records is not None:
                counts["eligible_ai_activity"] = max(0, eligible_ai - keep_ai_activity_records)

        return counts

    def _purge_retention_batch(self, table: str, eligible: str, params: Sequence[Any],
                               batch_size: int, max_batches: int, *, order: str = "id", offset: int = 0) -> int:
        """A finite number of guarded deletes, committed together by the caller."""
        if table not in {"events", "metric_samples", "background_jobs", "ai_activity"}:
            raise ValueError("unsupported housekeeping category")
        if not 1 <= batch_size <= 2000 or not 1 <= max_batches <= 10:
            raise ValueError("cleanup needs batch_size=1..2000 and max_batches=1..10")
        deleted = 0
        with self.transaction():
            for _ in range(max_batches):
                cur = self._conn.execute(
                    f"DELETE FROM {table} WHERE id IN (SELECT id FROM {table} WHERE {eligible} "
                    f"ORDER BY {order} LIMIT ? OFFSET ?)", (*params, batch_size, offset),
                )
                deleted += cur.rowcount
                if cur.rowcount < batch_size:
                    break
        return deleted

    def purge_non_alert_events(self, keep_days: int, batch_size: int = 500, *, max_batches: int = 1,
                               now_epoch: float | None = None) -> int:
        """Purge non-alert events older than keep_days.

        Mandatory safety rule: events with event_type='alert' or referenced by
        alerts(event_id) are strictly excluded and never deleted.
        """
        if keep_days <= 0:
            return 0
        cutoff = (now_epoch if now_epoch is not None else datetime.now(timezone.utc).timestamp()) - keep_days * 86400
        return self._purge_retention_batch(
            "events", f"NOT {self._EVENT_RETENTION_PROTECTED} AND ts_epoch < ?",
            (cutoff,), batch_size, max_batches, order="ts_epoch, id",
        )

    def purge_metric_samples(self, keep_days: int, batch_size: int = 500, *, max_batches: int = 1,
                             now_epoch: float | None = None) -> int:
        if keep_days <= 0:
            return 0
        cutoff = (now_epoch if now_epoch is not None else datetime.now(timezone.utc).timestamp()) - keep_days * 86400
        from netagent.services.endpoint_history import METRIC_PURGE_ELIGIBILITY

        return self._purge_retention_batch(
            "metric_samples", f"ts_epoch < ? AND ({METRIC_PURGE_ELIGIBILITY})", (cutoff,), batch_size, max_batches, order="ts_epoch, id",
        )

    def purge_finished_background_jobs(self, keep_days: int, batch_size: int = 500, *, max_batches: int = 1,
                                        now_epoch: float | None = None) -> int:
        if keep_days <= 0:
            return 0
        cutoff = (now_epoch if now_epoch is not None else datetime.now(timezone.utc).timestamp()) - keep_days * 86400
        return self._purge_retention_batch(
            "background_jobs", f"{self._JOB_RETENTION_ELIGIBLE} AND finished_at < ?",
            (cutoff,), batch_size, max_batches, order="finished_at, id",
        )


def parse_iso_epoch(value: str | None) -> float | None:
    """Parse Suricata-style ISO timestamps into epoch seconds (best effort)."""
    if not value:
        return None
    try:
        return datetime.fromisoformat(value).timestamp()
    except ValueError:
        return None
