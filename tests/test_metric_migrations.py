"""Upgrade the interrupted telemetry schema using only temporary databases."""

import sqlite3

import pytest

from netagent.database import Database
from netagent.services.metric_store import MetricSampleInput, SqliteMetricStore
from tests.conftest import ALERT_LINE, register_test_agent


def legacy_database(tmp_path):
    path = tmp_path / "interrupted.sqlite3"
    database = Database(path)
    register_test_agent(database, "registered")
    store = SqliteMetricStore(database)
    result = store.ingest_samples([
        MetricSampleInput(metric_key="system.cpu.utilization", agent_id="registered", value=10, ts_epoch=100),
        MetricSampleInput(metric_key="system.cpu.utilization", agent_id="registered", value=20, ts_epoch=200),
    ])
    assert result.stored == 2
    from netagent.collectors.suricata import parse_eve_line, store_event
    event, _ = parse_eve_line(ALERT_LINE)
    store_event(database, event, ALERT_LINE)
    database.close()
    with sqlite3.connect(path) as connection:
        connection.execute("PRAGMA foreign_keys=OFF")
        connection.executescript("""
            CREATE TABLE metric_series_old (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                metric_key TEXT NOT NULL REFERENCES metric_items(key), agent_id TEXT,
                host_ip TEXT, resource_type TEXT NOT NULL DEFAULT 'host',
                resource_name TEXT NOT NULL DEFAULT '', first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL, last_epoch REAL NOT NULL,
                last_value_numeric REAL, last_value_text TEXT
            );
            INSERT INTO metric_series_old SELECT id,metric_key,agent_id,host_ip,resource_type,resource_name,
                first_seen_at,last_seen_at,last_epoch,last_value_numeric,last_value_text FROM metric_series;
            DROP TABLE metric_series;
            ALTER TABLE metric_series_old RENAME TO metric_series;
            UPDATE sqlite_sequence SET seq=90 WHERE name='metric_series';
            UPDATE metric_series SET last_epoch=300, last_value_numeric=NULL;
            DELETE FROM meta WHERE key='migration:006_metric_series_integrity';
            DELETE FROM meta WHERE key='migration:013_endpoint_metric_observations';
        """)
    return path


def test_new_schema_requires_registered_agent_and_preserves_receipt_fk(tmp_path):
    database = Database(tmp_path / "new.sqlite3")
    try:
        fks = database._conn.execute("PRAGMA foreign_key_list(metric_series)").fetchall()
        assert any(row[2] == "endpoint_agents" and row[3] == "agent_id" for row in fks)
        columns = {row[1]: row for row in database._conn.execute("PRAGMA table_info(metric_series)")}
        assert columns["last_epoch"][3] == 0
        receipts = database._conn.execute("PRAGMA foreign_key_list(agent_result_receipts)").fetchall()
        assert any(row[2] == "endpoint_agents" and row[3] == "agent_id" for row in receipts)
        assert database._conn.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        database.close()


def test_upgrade_repairs_cache_preserves_samples_ids_and_security_evidence(tmp_path):
    path = legacy_database(tmp_path)
    database = Database(path)
    try:
        store = SqliteMetricStore(database)
        series = store.query_series()[0]
        assert series["id"] == 1
        assert series["last_epoch"] == 200
        assert series["last_value_numeric"] == 20
        assert [sample["id"] for sample in store.query_samples()] == [2, 1]
        assert database._conn.execute("SELECT raw_json FROM events").fetchone()[0] == ALERT_LINE
        assert database.query_alerts()[1] == 1
        assert store.get_or_create_series("system.memory.total").id == 91
        assert database._conn.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        database.close()
    reopened = Database(path)
    try:
        assert reopened.get_meta("migration:006_metric_series_integrity") == "applied"
        assert SqliteMetricStore(reopened).query_series(metric_key="system.cpu.utilization")[0]["last_epoch"] == 200
        assert reopened._conn.execute("SELECT raw_json FROM events").fetchone()[0] == ALERT_LINE
    finally:
        reopened.close()


@pytest.mark.parametrize("invalid", ["orphan", "duplicate"])
def test_upgrade_refuses_ambiguous_data_and_rolls_back_without_deletion(tmp_path, invalid):
    path = legacy_database(tmp_path)
    with sqlite3.connect(path) as connection:
        if invalid == "orphan":
            connection.execute("UPDATE metric_series SET agent_id='not-enrolled'")
        else:
            connection.execute("INSERT INTO metric_series SELECT 2,metric_key,agent_id,host_ip,resource_type,resource_name,first_seen_at,last_seen_at,last_epoch,last_value_numeric,last_value_text FROM metric_series")
        before = connection.execute("SELECT * FROM metric_series ORDER BY id").fetchall()
    with pytest.raises(ValueError, match="unregistered agents|duplicate resource series"):
        Database(path)
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT * FROM metric_series ORDER BY id").fetchall() == before
        assert connection.execute("SELECT COUNT(*) FROM metric_samples").fetchone()[0] == 2
        assert connection.execute("SELECT raw_json FROM events").fetchone()[0] == ALERT_LINE
        assert not connection.execute("SELECT 1 FROM meta WHERE key='migration:006_metric_series_integrity'").fetchone()


def test_additive_repair_handles_already_applied_nullable_schema(tmp_path):
    path = tmp_path / "already_applied.sqlite3"
    database = Database(path)
    store = SqliteMetricStore(database)
    store.ingest_samples([MetricSampleInput(metric_key="system.cpu.utilization", value=42, ts_epoch=100)])
    with database.transaction():
        database._conn.execute("UPDATE metric_series SET last_epoch=200,last_value_numeric=NULL")
        database._conn.execute("DELETE FROM meta WHERE key='migration:010_metric_latest_sample_repair'")
    database.close()
    reopened = Database(path)
    try:
        series = SqliteMetricStore(reopened).query_series()[0]
        assert series["last_epoch"] == 100 and series["last_value_numeric"] == 42
        assert reopened.get_meta("migration:006_metric_series_integrity") == "applied"
        assert reopened.get_meta("migration:010_metric_latest_sample_repair") == "applied"
    finally:
        reopened.close()


def test_fk_rebuild_preserves_accepted_null_cache_after_sample_retention(tmp_path):
    path = tmp_path / "retained_null.sqlite3"
    database = Database(path)
    store = SqliteMetricStore(database)
    store.ingest_samples([MetricSampleInput(metric_key="system.cpu.utilization", value=None, ts_epoch=100)])
    assert database.purge_metric_samples(keep_days=30) == 1
    database.close()
    with sqlite3.connect(path) as connection:
        connection.execute("PRAGMA foreign_keys=OFF")
        connection.executescript("""
            CREATE TABLE metric_series_without_fk (
                id INTEGER PRIMARY KEY AUTOINCREMENT, metric_key TEXT NOT NULL REFERENCES metric_items(key),
                agent_id TEXT, host_ip TEXT, resource_type TEXT NOT NULL DEFAULT 'host', resource_name TEXT NOT NULL DEFAULT '',
                first_seen_at TEXT NOT NULL,last_seen_at TEXT NOT NULL,last_epoch REAL,last_value_numeric REAL,last_value_text TEXT
            );
            INSERT INTO metric_series_without_fk SELECT id,metric_key,agent_id,host_ip,resource_type,resource_name,
                first_seen_at,last_seen_at,last_epoch,last_value_numeric,last_value_text FROM metric_series;
            DROP TABLE metric_series;
            ALTER TABLE metric_series_without_fk RENAME TO metric_series;
            DELETE FROM meta WHERE key='migration:010_metric_latest_sample_repair';
            DELETE FROM meta WHERE key='migration:013_endpoint_metric_observations';
        """)
    reopened = Database(path)
    try:
        store = SqliteMetricStore(reopened)
        assert store.query_series()[0]["last_epoch"] == 100
        result = store.ingest_samples([MetricSampleInput(metric_key="system.cpu.utilization", value=5, ts_epoch=99)])
        assert result.series_updated == 0
        assert store.query_series()[0]["last_value_numeric"] is None
        assert reopened._conn.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        reopened.close()
