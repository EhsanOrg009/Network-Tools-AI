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

MIGRATIONS["012_advanced_endpoint_monitoring"] = """
    INSERT OR IGNORE INTO metric_items(
        key, name, description, data_type, unit, collection_source,
        interval_seconds, enabled, resource_type, metadata_json, created_at, updated_at
    )
    VALUES
    ('system.cpu.core.utilization_percent', 'مصرف هسته پردازنده', 'درصد استفاده از هر هسته منطقی پردازنده', 'numeric', 'percent', 'agent_push', 15, 1, 'cpu', '{"os":["linux","windows"],"category":"cpu"}', datetime('now'), datetime('now')),
    ('system.cpu.load5', 'میانگین بار ۵ دقیقه‌ای', 'میانگین بار پردازشی سیستم در ۵ دقیقه اخیر (لینوکس)', 'numeric', 'load', 'agent_push', 15, 1, 'host', '{"os":["linux"],"category":"cpu"}', datetime('now'), datetime('now')),
    ('system.cpu.load15', 'میانگین بار ۱۵ دقیقه‌ای', 'میانگین بار پردازشی سیستم در ۱۵ دقیقه اخیر (لینوکس)', 'numeric', 'load', 'agent_push', 15, 1, 'host', '{"os":["linux"],"category":"cpu"}', datetime('now'), datetime('now')),
    ('system.cpu.logical_cores', 'تعداد هسته‌های منطقی', 'تعداد هسته‌های منطقی پردازنده', 'numeric', 'count', 'agent_push', 60, 1, 'host', '{"os":["linux","windows"],"category":"cpu"}', datetime('now'), datetime('now')),
    ('system.cpu.idle_percent', 'درصد بیکاری پردازنده', 'درصد زمان بیکاری پردازنده از تفاضل شمارنده‌ها', 'numeric', 'percent', 'agent_push', 15, 1, 'host', '{"os":["linux","windows"],"category":"cpu"}', datetime('now'), datetime('now')),
    ('system.cpu.iowait_percent', 'درصد انتظار I/O پردازنده', 'درصد زمان انتظار پردازنده برای عملیات ورودی/خروجی (لینوکس)', 'numeric', 'percent', 'agent_push', 15, 1, 'host', '{"os":["linux"],"category":"cpu"}', datetime('now'), datetime('now')),
    ('system.cpu.processor_queue_length', 'طول صف پردازنده', 'تعداد رشته‌های در انتظار در صف پردازنده (ویندوز)', 'numeric', 'count', 'agent_push', 15, 1, 'host', '{"os":["windows"],"category":"cpu"}', datetime('now'), datetime('now')),
    ('system.memory.used_bytes', 'حافظه رم مصرفی', 'حافظه فیزیکی مصرف‌شده سیستم به بایت', 'numeric', 'bytes', 'agent_push', 30, 1, 'host', '{"os":["linux","windows"],"category":"memory"}', datetime('now'), datetime('now')),
    ('system.swap.total_bytes', 'کل حافظه Swap', 'حجم کل فضای مبادله یا Pagefile به بایت', 'numeric', 'bytes', 'agent_push', 30, 1, 'host', '{"os":["linux","windows"],"category":"swap"}', datetime('now'), datetime('now')),
    ('system.swap.used_bytes', 'حافظه Swap مصرفی', 'حجم مصرف‌شده از فضای مبادله به بایت', 'numeric', 'bytes', 'agent_push', 30, 1, 'host', '{"os":["linux","windows"],"category":"swap"}', datetime('now'), datetime('now')),
    ('system.swap.free_bytes', 'حافظه Swap آزاد', 'حجم آزاد باقی‌مانده از فضای مبادله به بایت', 'numeric', 'bytes', 'agent_push', 30, 1, 'host', '{"os":["linux","windows"],"category":"swap"}', datetime('now'), datetime('now')),
    ('system.disk.filesystem.total_bytes', 'ظرفیت کل فایل‌سیستم', 'ظرفیت کل نقطه اتصال یا درایو به بایت', 'numeric', 'bytes', 'agent_push', 60, 1, 'filesystem', '{"os":["linux","windows"],"category":"filesystem"}', datetime('now'), datetime('now')),
    ('system.disk.filesystem.used_bytes', 'فضای مصرفی فایل‌سیستم', 'فضای مصرف‌شده فایل‌سیستم یا درایو به بایت', 'numeric', 'bytes', 'agent_push', 60, 1, 'filesystem', '{"os":["linux","windows"],"category":"filesystem"}', datetime('now'), datetime('now')),
    ('system.disk.filesystem.available_bytes', 'فضای آزاد فایل‌سیستم', 'فضای قابل استفاده فایل‌سیستم برای کاربر غیرممتاز به بایت', 'numeric', 'bytes', 'agent_push', 60, 1, 'filesystem', '{"os":["linux","windows"],"category":"filesystem"}', datetime('now'), datetime('now')),
    ('system.disk.filesystem.used_percent', 'درصد پر بودن فایل‌سیستم', 'نسبت فضای مصرفی فایل‌سیستم به کل ظرفیت', 'numeric', 'percent', 'agent_push', 60, 1, 'filesystem', '{"os":["linux","windows"],"category":"filesystem"}', datetime('now'), datetime('now')),
    ('system.disk.io.read_ops_total', 'تعداد عملیات خواندن دیسک', 'شمارنده تجمعی عملیات خواندن کامل‌شده دیسک', 'counter', 'count', 'agent_push', 15, 1, 'disk', '{"os":["linux","windows"],"category":"disk_io"}', datetime('now'), datetime('now')),
    ('system.disk.io.write_ops_total', 'تعداد عملیات نوشتن دیسک', 'شمارنده تجمعی عملیات نوشتن کامل‌شده دیسک', 'counter', 'count', 'agent_push', 15, 1, 'disk', '{"os":["linux","windows"],"category":"disk_io"}', datetime('now'), datetime('now')),
    ('system.disk.io.read_time_ms_total', 'زمان خواندن دیسک', 'شمارنده تجمعی زمان صرف‌شده برای خواندن دیسک به میلی‌ثانیه', 'counter', 'ms', 'agent_push', 15, 1, 'disk', '{"os":["linux"],"category":"disk_io"}', datetime('now'), datetime('now')),
    ('system.disk.io.write_time_ms_total', 'زمان نوشتن دیسک', 'شمارنده تجمعی زمان صرف‌شده برای نوشتن دیسک به میلی‌ثانیه', 'counter', 'ms', 'agent_push', 15, 1, 'disk', '{"os":["linux"],"category":"disk_io"}', datetime('now'), datetime('now')),
    ('system.disk.io.busy_time_ms_total', 'زمان مشغولی دیسک', 'شمارنده تجمعی زمان انجام عملیات ورودی/خروجی دیسک به میلی‌ثانیه', 'counter', 'ms', 'agent_push', 15, 1, 'disk', '{"os":["linux"],"category":"disk_io"}', datetime('now'), datetime('now')),
    ('network.interface.rx_errors_total', 'خطاهای دریافتی رابط شبکه', 'شمارنده تجمعی خطاهای دریافت روی کارت شبکه', 'counter', 'count', 'agent_push', 15, 1, 'interface', '{"os":["linux","windows"],"category":"network"}', datetime('now'), datetime('now')),
    ('network.interface.tx_errors_total', 'خطاهای ارسالی رابط شبکه', 'شمارنده تجمعی خطاهای ارسال روی کارت شبکه', 'counter', 'count', 'agent_push', 15, 1, 'interface', '{"os":["linux","windows"],"category":"network"}', datetime('now'), datetime('now')),
    ('network.interface.rx_dropped_total', 'بسته‌های ساقط‌شده دریافتی', 'شمارنده تجمعی بسته‌های ساقط‌شده در دریافت کارت شبکه', 'counter', 'count', 'agent_push', 15, 1, 'interface', '{"os":["linux","windows"],"category":"network"}', datetime('now'), datetime('now')),
    ('network.interface.tx_dropped_total', 'بسته‌های ساقط‌شده ارسالی', 'شمارنده تجمعی بسته‌های ساقط‌شده در ارسال کارت شبکه', 'counter', 'count', 'agent_push', 15, 1, 'interface', '{"os":["linux","windows"],"category":"network"}', datetime('now'), datetime('now')),
    ('network.interface.link_speed_bps', 'سرعت پیوند شبکه (bps)', 'سرعت اسمی کارت شبکه به بیت بر ثانیه', 'numeric', 'bps', 'agent_push', 60, 1, 'interface', '{"os":["linux","windows"],"category":"network"}', datetime('now'), datetime('now')),
    ('network.interface.oper_state', 'وضعیت عملیاتی رابط شبکه', 'وضعیت عملیاتی کارت شبکه (up/down/unknown)', 'state', 'state', 'agent_push', 15, 1, 'interface', '{"os":["linux","windows"],"category":"network"}', datetime('now'), datetime('now')),
    ('network.interface.admin_state', 'وضعیت اداری رابط شبکه', 'وضعیت فعال/غیرفعال اداری کارت شبکه', 'state', 'state', 'agent_push', 60, 1, 'interface', '{"os":["linux","windows"],"category":"network"}', datetime('now'), datetime('now')),
    ('network.interface.rx_rate_bps', 'نرخ دریافت رابط شبکه', 'نرخ ترافیک دریافتی محاسبه‌شده به بیت بر ثانیه', 'rate', 'bps', 'agent_push', 15, 1, 'interface', '{"os":["linux","windows"],"category":"network"}', datetime('now'), datetime('now')),
    ('network.interface.tx_rate_bps', 'نرخ ارسال رابط شبکه', 'نرخ ترافیک ارسالی محاسبه‌شده به بیت بر ثانیه', 'rate', 'bps', 'agent_push', 15, 1, 'interface', '{"os":["linux","windows"],"category":"network"}', datetime('now'), datetime('now')),
    ('network.interface.bandwidth_utilization_percent', 'درصد بهره‌برداری پهنای باند', 'نسبت نرخ ترافیک جهت غالب به ظرفیت لینک (فقط با سرعت لینک معتبر)', 'numeric', 'percent', 'agent_push', 15, 1, 'interface', '{"os":["linux","windows"],"category":"network"}', datetime('now'), datetime('now')),
    ('system.service.enabled', 'وضعیت راه‌اندازی سرویس', 'وضعیت پیکربندی شروع خودکار سرویس (enabled/disabled/static/...)', 'state', 'state', 'agent_push', 60, 1, 'service', '{"os":["linux","windows"],"category":"service"}', datetime('now'), datetime('now')),
    ('system.sensor.temperature_celsius', 'دمای حسگر سخت‌افزار', 'دمای حسگر حرارتی بر حسب درجه سانتی‌گراد (اختیاری)', 'numeric', 'celsius', 'agent_push', 60, 1, 'sensor', '{"os":["linux"],"category":"sensor"}', datetime('now'), datetime('now')),
    ('system.collector.status', 'وضعیت جمع‌آورنده پایش', 'وضعیت دسترسی و پشتیبانی هر زیرسیستم پایش روی میزبان', 'state', 'state', 'agent_push', 60, 1, 'collector', '{"os":["linux","windows"],"category":"collector"}', datetime('now'), datetime('now'));
"""


def _endpoint_metric_observations(connection):
    from netagent.services.endpoint_catalog import seed_endpoint_items

    columns = {row[1] for row in connection.execute("PRAGMA table_info(metric_series)")}
    for name, declaration in (("last_metadata_json", "TEXT"), ("last_success_epoch", "REAL")):
        if name not in columns:
            connection.execute(f"ALTER TABLE metric_series ADD COLUMN {name} {declaration}")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_metric_agent_resource ON metric_series(agent_id,resource_type,resource_name)")
    connection.execute("""UPDATE metric_series AS ms SET last_metadata_json = (
        SELECT metadata_json FROM metric_samples WHERE series_id=ms.id
        ORDER BY ts_epoch DESC,id DESC LIMIT 1)
        WHERE EXISTS(SELECT 1 FROM metric_samples WHERE series_id=ms.id)""")
    connection.execute("""UPDATE metric_series AS ms SET last_success_epoch = COALESCE(
        (SELECT MAX(ts_epoch) FROM metric_samples WHERE series_id=ms.id
         AND (value_numeric IS NOT NULL OR value_text IS NOT NULL)
         AND COALESCE(json_extract(metadata_json,'$.collection_status'),'available') IN ('available','not_configured')),
        CASE WHEN (last_value_numeric IS NOT NULL OR last_value_text IS NOT NULL)
             AND COALESCE(json_extract(last_metadata_json,'$.collection_status'),'available') IN ('available','not_configured')
             THEN last_epoch END)""")
    seed_endpoint_items(connection)


MIGRATIONS["013_endpoint_metric_observations"] = _endpoint_metric_observations


from netagent.services.intelligence.schema import migrate as _event_intelligence

MIGRATIONS["014_event_intelligence"] = _event_intelligence


MIGRATIONS["015_analysis_reliability"] = """
    ALTER TABLE alert_analyses ADD COLUMN claim TEXT;
    ALTER TABLE alert_analyses ADD COLUMN retry_blocked INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE alert_analyses ADD COLUMN recovery_used INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE alert_analyses ADD COLUMN dispatched INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE intel_analyses ADD COLUMN recovery_used INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE intel_analyses ADD COLUMN dispatched INTEGER NOT NULL DEFAULT 0;
    -- An older worker left no durable indication of how far its request got.
    UPDATE alert_analyses SET dispatched=1 WHERE status='PROCESSING';
    UPDATE intel_analyses SET dispatched=1 WHERE status='PROCESSING';
    CREATE INDEX idx_analysis_finished ON alert_analyses(analyzed_at DESC);
"""


MIGRATIONS["016_dashboard_alert_queries"] = """
    CREATE INDEX IF NOT EXISTS idx_alerts_severity_ts ON alerts(severity, ts_epoch);
    CREATE INDEX IF NOT EXISTS idx_alerts_signature_details ON alerts(signature_id, signature, severity);
"""


MIGRATIONS["017_endpoint_task_delivery"] = """
    ALTER TABLE console_sessions ADD COLUMN error TEXT;
    ALTER TABLE agent_tasks ADD COLUMN duration_ms REAL;
    ALTER TABLE agent_tasks ADD COLUMN result_metadata_json TEXT;
    ALTER TABLE agent_tasks ADD COLUMN dispatch_poll_id TEXT;
    ALTER TABLE agent_tasks ADD COLUMN console_session_id TEXT;
    ALTER TABLE agent_tasks ADD COLUMN console_command_id TEXT;
    UPDATE agent_tasks
    SET console_session_id = json_extract(params_json, '$.session_id'),
        console_command_id = json_extract(params_json, '$.command_id')
    WHERE type IN ('console_session', 'console_command', 'console_terminate')
          AND status IN ('pending', 'dispatched') AND json_valid(params_json);
    CREATE INDEX idx_endpoint_task_due
        ON agent_tasks(expiry_epoch, id)
        WHERE status IN ('pending', 'dispatched') AND expiry_epoch IS NOT NULL;
    CREATE INDEX idx_endpoint_task_pending
        ON agent_tasks(agent_id, priority, created_epoch, id) WHERE status = 'pending';
    CREATE INDEX idx_endpoint_task_feed
        ON agent_tasks(agent_id, created_epoch DESC, id DESC);
    CREATE INDEX idx_endpoint_task_recent
        ON agent_tasks(created_epoch DESC, id DESC);
    CREATE UNIQUE INDEX idx_endpoint_task_poll
        ON agent_tasks(agent_id, dispatch_poll_id) WHERE dispatch_poll_id IS NOT NULL;
    CREATE INDEX idx_endpoint_task_console
        ON agent_tasks(console_session_id, type, status, expiry_epoch)
        WHERE console_session_id IS NOT NULL;
    CREATE INDEX idx_console_session_agent_recent
        ON console_sessions(agent_id, created_epoch DESC);

    CREATE TABLE agent_screenshot_artifacts (
        task_id TEXT PRIMARY KEY REFERENCES agent_tasks(id) ON DELETE CASCADE,
        png BLOB NOT NULL,
        size_bytes INTEGER NOT NULL,
        created_epoch REAL NOT NULL
    );
    CREATE INDEX idx_screenshot_artifact_created ON agent_screenshot_artifacts(created_epoch);

    CREATE TABLE agent_snapshot_receipts (
        id INTEGER PRIMARY KEY,
        agent_id TEXT NOT NULL REFERENCES endpoint_agents(id),
        kind TEXT NOT NULL,
        delivery_id TEXT NOT NULL,
        digest TEXT NOT NULL,
        summary_json TEXT NOT NULL,
        UNIQUE(agent_id, kind, delivery_id)
    );
    CREATE INDEX idx_endpoint_snapshot_receipt_age ON agent_snapshot_receipts(agent_id, kind, id DESC);
"""


MIGRATIONS["018_endpoint_metric_history"] = """
    CREATE TABLE endpoint_metric_progress (
        id INTEGER PRIMARY KEY CHECK(id=1), sample_id INTEGER NOT NULL,
        sweep_epoch REAL NOT NULL DEFAULT -1e18, sweep_id INTEGER NOT NULL DEFAULT 0
    );
    INSERT INTO endpoint_metric_progress(id,sample_id) VALUES(1, 0);
    CREATE TABLE endpoint_metric_tails (
        series_id INTEGER PRIMARY KEY REFERENCES metric_series(id) ON DELETE CASCADE,
        observation TEXT NOT NULL
    );
    CREATE TABLE endpoint_metric_rollups (
        series_id INTEGER NOT NULL REFERENCES metric_series(id) ON DELETE CASCADE,
        bucket INTEGER NOT NULL,
        samples INTEGER NOT NULL, count INTEGER NOT NULL, total REAL NOT NULL,
        minimum REAL, maximum REAL, min_at REAL, peak_at REAL, peak_id INTEGER, histogram TEXT,
        PRIMARY KEY(series_id,bucket)
    ) WITHOUT ROWID;
    CREATE INDEX idx_endpoint_rollup_age ON endpoint_metric_rollups(bucket,series_id);
    CREATE INDEX idx_metric_series_sample_id ON metric_samples(series_id,id);
"""



MIGRATIONS["019_endpoint_anomalies"] = """
    CREATE TABLE endpoint_detector_state (
        series_id INTEGER PRIMARY KEY REFERENCES metric_series(id) ON DELETE CASCADE,
        state TEXT NOT NULL
    );
    CREATE TABLE endpoint_incidents (
        incident_id INTEGER PRIMARY KEY REFERENCES incidents(id),
        agent_id TEXT NOT NULL REFERENCES endpoint_agents(id), family TEXT NOT NULL
    );
    CREATE INDEX idx_endpoint_incidents_agent ON endpoint_incidents(agent_id,family,incident_id DESC);
    CREATE TABLE endpoint_anomalies (
        id INTEGER PRIMARY KEY, series_id INTEGER NOT NULL REFERENCES metric_series(id),
        agent_id TEXT NOT NULL REFERENCES endpoint_agents(id), family TEXT NOT NULL,
        severity INTEGER NOT NULL, reason TEXT NOT NULL, status TEXT NOT NULL,
        first_at REAL NOT NULL, detected_at REAL NOT NULL, last_at REAL NOT NULL, recovered_at REAL,
        sample_first INTEGER NOT NULL, sample_peak INTEGER NOT NULL, peak_at REAL NOT NULL, peak_value REAL NOT NULL,
        boundary REAL NOT NULL, baseline REAL, observations INTEGER NOT NULL,
        incident_id INTEGER REFERENCES endpoint_incidents(incident_id)
    );
    CREATE UNIQUE INDEX idx_endpoint_anomaly_active ON endpoint_anomalies(series_id) WHERE recovered_at IS NULL;
    CREATE INDEX idx_endpoint_anomalies_agent ON endpoint_anomalies(agent_id,last_at DESC,id DESC);
    CREATE INDEX idx_endpoint_anomaly_incident ON endpoint_anomalies(incident_id,last_at DESC,id DESC);
    CREATE TABLE endpoint_heartbeat_gaps (
        agent_id TEXT NOT NULL REFERENCES endpoint_agents(id),
        last_heartbeat REAL NOT NULL, stale_at REAL NOT NULL, next_heartbeat REAL NOT NULL,
        PRIMARY KEY(agent_id,next_heartbeat)
    ) WITHOUT ROWID;
"""



MIGRATIONS["020_endpoint_analysis"] = """
    CREATE TABLE endpoint_analyses (
        id TEXT PRIMARY KEY, agent_id TEXT NOT NULL REFERENCES endpoint_agents(id),
        incident_id INTEGER REFERENCES endpoint_incidents(incident_id),
        request_key TEXT, origin TEXT NOT NULL, actor TEXT NOT NULL,
        start_epoch REAL NOT NULL, end_epoch REAL NOT NULL, hours INTEGER,
        created_at REAL NOT NULL, started_at REAL, completed_at REAL, next_attempt REAL NOT NULL,
        claim TEXT, lease_until REAL, attempts INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL,
        model TEXT, prompt_version TEXT NOT NULL, usage TEXT, evidence TEXT, report TEXT, health TEXT, error TEXT,
        UNIQUE(agent_id,request_key)
    );
    CREATE INDEX idx_endpoint_analysis_agent ON endpoint_analyses(agent_id,created_at DESC,id);
    CREATE INDEX idx_endpoint_analysis_pending ON endpoint_analyses(next_attempt,created_at) WHERE status='PENDING';
    CREATE INDEX idx_endpoint_analysis_active ON endpoint_analyses(status)
        WHERE status IN ('PENDING','COLLECTING','PREPARING','ANALYZING');
    CREATE INDEX idx_endpoint_analysis_lease ON endpoint_analyses(lease_until) WHERE claim IS NOT NULL;
    CREATE UNIQUE INDEX idx_endpoint_incident_auto ON endpoint_analyses(incident_id) WHERE origin='automatic';
    CREATE INDEX idx_ai_actions_kind_status ON ai_action_proposals(kind,status,id);
    CREATE INDEX idx_ai_actions_status_id ON ai_action_proposals(status,id);
"""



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
