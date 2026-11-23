"""مهاجرت‌های افزایشی و تکرارپذیر؛ داده‌ها و شناسه‌های موجود حفظ می‌شوند."""

MIGRATIONS = {
    "005_monitoring_foundation": """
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

        CREATE TABLE IF NOT EXISTS event_ingestion_stats (
            bucket_hour TEXT PRIMARY KEY,
            events_ingested INTEGER NOT NULL DEFAULT 0,
            duplicates_skipped INTEGER NOT NULL DEFAULT 0,
            malformed_skipped INTEGER NOT NULL DEFAULT 0,
            alerts_created INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL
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
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_metric_sched_run ON metric_schedules(enabled, next_run_epoch);

        INSERT OR IGNORE INTO metric_items(key, name, description, data_type, unit, collection_source, interval_seconds, enabled, resource_type, created_at, updated_at)
        VALUES
        ('system.cpu.utilization', 'مصرف پردازنده', 'درصد استفاده از پردازنده', 'numeric', 'percent', 'agent_push', 15, 1, 'host', datetime('now'), datetime('now')),
        ('system.cpu.load', 'میانگین بار پردازنده', 'بار پردازشی میانگین سیستم', 'numeric', 'load', 'agent_push', 15, 1, 'host', datetime('now'), datetime('now')),
        ('system.memory.total', 'کل حافظه رم', 'کل حافظه فیزیکی سیستم به بایت', 'numeric', 'bytes', 'agent_push', 30, 1, 'host', datetime('now'), datetime('now')),
        ('system.memory.available', 'حافظه رم در دسترس', 'حافظه فیزیکی قابل استفاده به بایت', 'numeric', 'bytes', 'agent_push', 30, 1, 'host', datetime('now'), datetime('now')),
        ('system.memory.used_percent', 'درصد استفاده از رم', 'نسبت حافظه مصرفی به کل', 'numeric', 'percent', 'agent_push', 30, 1, 'host', datetime('now'), datetime('now')),
        ('system.swap.used_percent', 'درصد استفاده از Swap', 'نسبت حافظه مبادله مصرفی به کل', 'numeric', 'percent', 'agent_push', 30, 1, 'host', datetime('now'), datetime('now')),
        ('system.disk.usage_percent', 'درصد پر بودن دیسک', 'درصد مصرف فضای ذخیره‌سازی پارتیشن', 'numeric', 'percent', 'agent_push', 60, 1, 'disk', datetime('now'), datetime('now')),
        ('system.disk.io.read_bytes', 'بایت‌های خوانده‌شده از دیسک', 'مجموع بایت‌های خوانده شده از دیسک', 'counter', 'bytes', 'agent_push', 60, 1, 'disk', datetime('now'), datetime('now')),
        ('system.disk.io.write_bytes', 'بایت‌های نوشته‌شده روی دیسک', 'مجموع بایت‌های نوشته شده روی دیسک', 'counter', 'bytes', 'agent_push', 60, 1, 'disk', datetime('now'), datetime('now')),
        ('network.interface.rx_bytes', 'بایت‌های دریافتی رابط شبکه', 'مجموع بایت‌های دریافت شده روی کارت شبکه', 'counter', 'bytes', 'agent_push', 15, 1, 'interface', datetime('now'), datetime('now')),
        ('network.interface.tx_bytes', 'بایت‌های ارسالی رابط شبکه', 'مجموع بایت‌های ارسال شده روی کارت شبکه', 'counter', 'bytes', 'agent_push', 15, 1, 'interface', datetime('now'), datetime('now')),
        ('network.interface.rx_packets', 'بسته‌های دریافتی رابط شبکه', 'تعداد بسته‌های دریافت‌شده روی کارت شبکه', 'counter', 'packets', 'agent_push', 15, 1, 'interface', datetime('now'), datetime('now')),
        ('network.interface.tx_packets', 'بسته‌های ارسالی رابط شبکه', 'تعداد بسته‌های ارسال‌شده روی کارت شبکه', 'counter', 'packets', 'agent_push', 15, 1, 'interface', datetime('now'), datetime('now')),
        ('network.interface.errors', 'خطاهای رابط شبکه', 'مجموع خطاهای دریافتی و ارسالی کارت شبکه', 'counter', 'count', 'agent_push', 15, 1, 'interface', datetime('now'), datetime('now')),
        ('network.interface.drops', 'بسته‌های ساقط‌شده رابط شبکه', 'مجموع بسته‌های drop شده روی کارت شبکه', 'counter', 'count', 'agent_push', 15, 1, 'interface', datetime('now'), datetime('now')),
        ('network.interface.link_speed', 'سرعت پیوند شبکه', 'سرعت اسمی کارت شبکه به مگابیت بر ثانیه', 'numeric', 'mbps', 'agent_push', 60, 1, 'interface', datetime('now'), datetime('now')),
        ('system.service.status', 'وضعیت سرویس سیستمی', 'وضعیت اجرای سرویس نظیر systemd یا ویندوز', 'state', 'state', 'agent_push', 30, 1, 'service', datetime('now'), datetime('now')),
        ('network.icmp.latency_ms', 'تاخیر پینگ ICMP', 'مدت زمان رفت و برگشت پینگ سرور به میزبان', 'numeric', 'ms', 'server_icmp', 30, 1, 'host', datetime('now'), datetime('now')),
        ('network.icmp.packet_loss_percent', 'درصد مفقودی بسته ICMP', 'درصد بسته‌های بی‌پاسخ در آزمون پینگ', 'numeric', 'percent', 'server_icmp', 30, 1, 'host', datetime('now'), datetime('now'));
    """,
    "004_security_ai_backlog_policy": """
        INSERT OR IGNORE INTO meta(key,value) VALUES('security_ai_backlog_policy','future_only');
        INSERT OR IGNORE INTO meta(key,value) VALUES('security_ai_backlog_limit','50');
    """,
    "003_security_ai_control": """
        INSERT OR IGNORE INTO meta(key, value) VALUES('security_ai_auto_enabled', 'false');
        ALTER TABLE alert_analyses ADD COLUMN job_id TEXT;
        ALTER TABLE alert_analyses ADD COLUMN origin TEXT NOT NULL DEFAULT 'legacy';
        ALTER TABLE alert_analyses ADD COLUMN next_retry_epoch REAL NOT NULL DEFAULT 0;
        ALTER TABLE alert_analyses ADD COLUMN provider_failures INTEGER NOT NULL DEFAULT 0;
        UPDATE alert_analyses SET job_id = lower(hex(randomblob(16))) WHERE job_id IS NULL;
        CREATE UNIQUE INDEX IF NOT EXISTS idx_alert_analysis_job ON alert_analyses(job_id);
        CREATE TABLE IF NOT EXISTS ai_analysis_intake (
            alert_id INTEGER PRIMARY KEY REFERENCES alerts(id),
            job_id TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL,
            priority INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS ai_analysis_history (
            job_id TEXT PRIMARY KEY, alert_id INTEGER NOT NULL REFERENCES alerts(id),
            archived_at TEXT NOT NULL, result_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_ai_history_alert ON ai_analysis_history(alert_id);
    """,
    "001_agent_result_receipts": """
        CREATE TABLE IF NOT EXISTS agent_result_receipts (
            result_id TEXT PRIMARY KEY,
            task_id TEXT NOT NULL UNIQUE REFERENCES agent_tasks(id),
            agent_id TEXT NOT NULL REFERENCES endpoint_agents(id),
            payload_sha256 TEXT NOT NULL,
            received_at TEXT NOT NULL,
            disposition TEXT NOT NULL,
            late_result_json TEXT
        );
    """,
    "002_background_jobs": """
        CREATE TABLE IF NOT EXISTS background_jobs (
            id TEXT PRIMARY KEY, kind TEXT NOT NULL, status TEXT NOT NULL,
            created_at REAL NOT NULL, started_at REAL, finished_at REAL,
            timeout_seconds REAL NOT NULL, result_json TEXT, error TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_background_jobs_status ON background_jobs(status, created_at);
    """,
}


def _metric_series_integrity(connection):
    """Upgrade the interrupted schema without discarding rows or inventing agents.

    SQLite cannot add a declared foreign key or relax NOT NULL with ALTER
    COLUMN. Rebuild only this telemetry table, preserving IDs and references.
    Refuse orphan identities and ambiguous duplicate series for manual review.
    """
    orphans = connection.execute(
        "SELECT COUNT(*) FROM metric_series ms WHERE ms.agent_id IS NOT NULL "
        "AND NOT EXISTS (SELECT 1 FROM endpoint_agents a WHERE a.id = ms.agent_id)"
    ).fetchone()[0]
    if orphans:
        raise ValueError(
            f"metric integrity migration: {orphans} series reference unregistered agents; "
            "review these records explicitly before upgrading (no records were deleted)"
        )
    duplicates = connection.execute(
        "SELECT 1 FROM metric_series GROUP BY metric_key, COALESCE(agent_id, ''), "
        "COALESCE(host_ip, ''), resource_type, resource_name HAVING COUNT(*) > 1 LIMIT 1"
    ).fetchone()
    if duplicates:
        raise ValueError(
            "metric integrity migration: duplicate resource series require explicit review; "
            "no records were merged or deleted"
        )
    columns = {row[1]: row for row in connection.execute("PRAGMA table_info(metric_series)")}
    has_agent_fk = any(
        row[2] == "endpoint_agents" and row[3] == "agent_id"
        for row in connection.execute("PRAGMA foreign_key_list(metric_series)")
    )
    if columns["last_epoch"][3] or not has_agent_fk:
        sequence = connection.execute(
            "SELECT seq FROM sqlite_sequence WHERE name = 'metric_series'"
        ).fetchone()
        connection.execute("""
            CREATE TABLE metric_series_integrity (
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
            )
        """)
        # Repair the previous NULL-value update bug from actual accepted
        # samples. Keep a cached value whose history was already pruned.
        connection.execute("""
            INSERT INTO metric_series_integrity
            SELECT ms.id, ms.metric_key, ms.agent_id, ms.host_ip,
                   ms.resource_type, ms.resource_name, ms.first_seen_at,
                   COALESCE(s.ts, ms.last_seen_at),
                   CASE WHEN s.id IS NOT NULL THEN s.ts_epoch
                        WHEN ?=0 OR ms.last_value_numeric IS NOT NULL OR ms.last_value_text IS NOT NULL
                             OR ms.last_seen_at != ms.first_seen_at
                        THEN ms.last_epoch ELSE NULL END,
                   CASE WHEN s.id IS NOT NULL THEN s.value_numeric ELSE ms.last_value_numeric END,
                   CASE WHEN s.id IS NOT NULL THEN s.value_text ELSE ms.last_value_text END
            FROM metric_series ms
            LEFT JOIN metric_samples s ON s.id = (
                SELECT id FROM metric_samples WHERE series_id = ms.id
                ORDER BY ts_epoch DESC, id DESC LIMIT 1
            )
        """, (columns["last_epoch"][3],))
        connection.execute("DROP TABLE metric_series")
        connection.execute("ALTER TABLE metric_series_integrity RENAME TO metric_series")
        if sequence:
            connection.execute(
                "UPDATE sqlite_sequence SET seq = MAX(seq, ?) WHERE name = 'metric_series'",
                (sequence[0],),
            )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_metric_series_key ON metric_series(metric_key)"
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_metric_series_agent ON metric_series(agent_id, last_epoch)"
    )
    connection.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_metric_series_identity ON metric_series("
        "metric_key, COALESCE(agent_id, ''), COALESCE(host_ip, ''), resource_type, resource_name)"
    )
    # A previously applied migration may already have the nullable column
    # and FK while retaining the old creation-time cache. Reconcile from
    # accepted history even when no table rebuild is necessary.
    connection.execute("""
        UPDATE metric_series AS ms SET
            last_seen_at = (SELECT ts FROM metric_samples WHERE series_id=ms.id ORDER BY ts_epoch DESC, id DESC LIMIT 1),
            last_epoch = (SELECT ts_epoch FROM metric_samples WHERE series_id=ms.id ORDER BY ts_epoch DESC, id DESC LIMIT 1),
            last_value_numeric = (SELECT value_numeric FROM metric_samples WHERE series_id=ms.id ORDER BY ts_epoch DESC, id DESC LIMIT 1),
            last_value_text = (SELECT value_text FROM metric_samples WHERE series_id=ms.id ORDER BY ts_epoch DESC, id DESC LIMIT 1)
        WHERE EXISTS (SELECT 1 FROM metric_samples WHERE series_id=ms.id)
    """)
    if connection.execute("PRAGMA foreign_key_check").fetchone():
        raise ValueError("metric integrity migration failed foreign_key_check; upgrade rolled back")


MIGRATIONS["006_metric_series_integrity"] = _metric_series_integrity

MIGRATIONS["007_metric_delivery_receipts"] = """
    CREATE TABLE IF NOT EXISTS metric_delivery_receipts (
        agent_id TEXT NOT NULL REFERENCES endpoint_agents(id),
        delivery_id TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        result_json TEXT NOT NULL,
        created_epoch REAL NOT NULL,
        PRIMARY KEY(agent_id, delivery_id)
    );
"""


def _monitoring_schedule_jobs(connection):
    columns = {row[1] for row in connection.execute("PRAGMA table_info(metric_schedules)")}
    for name, declaration in (
        ("run_token", "TEXT"), ("last_job_id", "TEXT"),
        ("retry_count", "INTEGER NOT NULL DEFAULT 0"),
    ):
        if name not in columns:
            connection.execute(f"ALTER TABLE metric_schedules ADD COLUMN {name} {declaration}")


MIGRATIONS["008_monitoring_schedule_jobs"] = _monitoring_schedule_jobs
_metric_series_integrity.requires_table_rebuild = True


MIGRATIONS["009_bounded_observability"] = """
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
    INSERT OR IGNORE INTO meta(key,value)
        SELECT 'observability:events_ingested', CAST(COALESCE(SUM(events_ingested),0) AS TEXT) FROM event_ingestion_stats;
    INSERT OR IGNORE INTO meta(key,value)
        SELECT 'observability:duplicates_skipped', CAST(COALESCE(SUM(duplicates_skipped),0) AS TEXT) FROM event_ingestion_stats;
    INSERT OR IGNORE INTO meta(key,value)
        SELECT 'observability:malformed_skipped', CAST(COALESCE(SUM(malformed_skipped),0) AS TEXT) FROM event_ingestion_stats;
    INSERT OR IGNORE INTO meta(key,value)
        SELECT 'observability:alerts_created', CAST(COALESCE(SUM(alerts_created),0) AS TEXT) FROM event_ingestion_stats;
    INSERT OR IGNORE INTO meta(key,value)
        SELECT 'observability:started_at', COALESCE(MIN(bucket_hour), strftime('%Y-%m-%dT%H:%M:%SZ','now')) FROM event_ingestion_stats;
    INSERT OR IGNORE INTO meta(key,value)
        VALUES('ai_observability:started_at', strftime('%Y-%m-%dT%H:%M:%SZ','now'));
"""

# This separate marker also repairs installations that already applied 006.
MIGRATIONS["010_metric_latest_sample_repair"] = _metric_series_integrity

MIGRATIONS["011_housekeeping_evidence_index"] = "CREATE INDEX IF NOT EXISTS idx_alerts_flow ON alerts(flow_id);"


def apply_migrations(connection):
    for name, sql in sorted(MIGRATIONS.items()):
        if connection.execute("SELECT 1 FROM meta WHERE key = ?", (f"migration:{name}",)).fetchone():
            continue
        # executescript is used only during Database initialization, before
        # application workers can access the shared connection.
        rebuild = callable(sql) and getattr(sql, "requires_table_rebuild", False)
        try:
            if rebuild:
                # Only during startup, with no workers, and outside a
                # transaction. All references are checked before commit.
                connection.execute("PRAGMA foreign_keys=OFF")
            if callable(sql):
                connection.execute("BEGIN")
                sql(connection)
            else:
                connection.executescript("BEGIN;\n" + sql)
            connection.execute("INSERT INTO meta(key, value) VALUES(?, 'applied')", (f"migration:{name}",))
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            if rebuild:
                connection.execute("PRAGMA foreign_keys=ON")
