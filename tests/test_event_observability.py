"""Unit tests for Event Observability and Persistent Deduplication Statistics."""

import time
import json
from datetime import datetime, timedelta, timezone
import pytest

from netagent.services.monitoring import Monitor
from tests.conftest import ALERT_LINE, DNS_LINE, TLS_LINE


def append(path, *lines):
    with path.open("a") as stream:
        stream.write("\n".join(lines) + "\n")


def test_persistent_duplicate_counter_survives_restart(settings, db):
    append(settings.suricata_eve_path, DNS_LINE, TLS_LINE)
    m1 = Monitor(db, settings)
    m1.poll_once()
    m1.stop()

    # Duplicate ingest
    append(settings.suricata_eve_path, DNS_LINE)
    m2 = Monitor(db, settings)
    m2.poll_once()
    m2.stop()

    total = db.get_total_duplicates_skipped()
    assert total >= 1


def test_event_ingestion_stats_buckets(settings, db):
    append(settings.suricata_eve_path, DNS_LINE, TLS_LINE, ALERT_LINE)
    m = Monitor(db, settings)
    m.poll_once()
    m.stop()

    stats = db.get_event_observability_stats()
    assert stats["events"]["total"] >= 3
    assert stats["alerts"]["total"] >= 1
    assert stats["ingestion"]["lifetime_events_ingested"] >= 3
    assert stats["ingestion"]["lifetime_alerts_created"] >= 1
    assert isinstance(stats["ingestion"]["recent_hourly"], list)


def test_event_stats_by_type_and_severity(settings, db):
    append(settings.suricata_eve_path, DNS_LINE, TLS_LINE, ALERT_LINE)
    m = Monitor(db, settings)
    m.poll_once()
    m.stop()

    stats = db.get_event_observability_stats()
    assert "dns" in stats["events"]["by_type"] or "tls" in stats["events"]["by_type"]
    assert stats["alerts"]["total"] >= 1
    assert isinstance(stats["alerts"]["by_severity"], dict)
    assert isinstance(stats["alerts"]["top_signatures"], list)


def test_ai_observability_stats_structure(settings, db):
    # Even with no AI activity, the stats structure must be correct
    stats = db.get_event_observability_stats()
    ai = stats["ai_observability"]
    assert "total_calls" in ai
    assert "by_status" in ai
    assert "queue" in ai
    assert "depth" in ai["queue"]
    assert "batches_dispatched" in ai["queue"]
    assert "single_dispatched" in ai["queue"]
    # Token fields are None when no token data exists
    assert ai["prompt_tokens_recorded"] is None or isinstance(ai["prompt_tokens_recorded"], int)


def test_duplicate_stats_persistence_after_reopen(settings, db, tmp_path):
    """Duplicates counter persists across database reopen."""
    from netagent.database import Database

    db_path = tmp_path / "persist_test.db"
    db1 = Database(str(db_path))
    db1.record_event_ingest_stats(events_ingested=10, duplicates_skipped=5)
    db1.close()

    db2 = Database(str(db_path))
    total = db2.get_total_duplicates_skipped()
    assert total == 5
    db2.close()


def test_malformed_counter_in_stats(settings, db):
    # Write a malformed line and a valid line
    append(settings.suricata_eve_path, "{broken_json", DNS_LINE)
    m = Monitor(db, settings)
    m.poll_once()
    m.stop()

    stats = db.get_event_observability_stats()
    assert stats["ingestion"]["lifetime_malformed_skipped"] >= 1


def test_health_includes_lifetime_duplicates(settings, db):
    append(settings.suricata_eve_path, DNS_LINE)
    m = Monitor(db, settings)
    m.poll_once()
    # Duplicate
    append(settings.suricata_eve_path, DNS_LINE)
    m.poll_once()
    m.stop()

    health = m.health()
    assert "lifetime_duplicates_skipped" in health["suricata"]
    assert health["suricata"]["lifetime_duplicates_skipped"] >= 1


def test_exact_duplicates_are_separate_from_semantically_repeated_alerts(settings, db):
    now = datetime.now(timezone.utc)
    records = []
    for index in range(2):
        event = json.loads(ALERT_LINE)
        event["timestamp"] = (now - timedelta(minutes=5 - index)).isoformat()
        event["flow_id"] += index
        records.append(json.dumps(event))
    append(settings.suricata_eve_path, records[0], records[1], records[0])
    monitor = Monitor(db, settings)
    monitor.poll_once()
    stats = db.get_event_observability_stats()
    assert stats["events"]["total"] == 2 and stats["alerts"]["total"] == 2
    assert stats["ingestion"]["lifetime_duplicates_skipped"] == 1
    assert stats["alerts"]["by_signature_id"]["2027865"] == 2
    group = stats["alerts"]["semantic_groups_last_24h"][0]
    assert group["alert_count"] == 2 and group["model_calls_recorded"] == 0
    assert sum(bucket["events"] for bucket in stats["frequency_hourly_utc"]) == 2
    assert sum(bucket["alerts"] for bucket in stats["frequency_hourly_utc"]) == 2
    assert len(stats["frequency_hourly_utc"]) == 24
    monitor.stop()


def test_semantic_groups_count_a_shared_call_once_for_existing_activity_refs(settings, db):
    from netagent.services.ai_activity import ActivityTrace, traced_chat
    from unittest.mock import Mock
    now = datetime.now(timezone.utc)
    records = []
    for index in range(3):
        event = json.loads(ALERT_LINE)
        event["timestamp"] = (now - timedelta(minutes=3 - index)).isoformat()
        event["flow_id"] += index
        records.append(json.dumps(event))
    append(settings.suricata_eve_path, *records)
    monitor = Monitor(db, settings)
    monitor.poll_once()
    alerts, _ = db.query_alerts()
    trace = ActivityTrace(db, task_type="alert_analysis_batch", model="fake", refs=[{"alert_id": alert["id"]} for alert in alerts])
    llm = Mock()
    llm.chat.return_value = "synthetic response"
    assert traced_chat(llm, [{"role": "user", "content": "test"}], trace=trace)
    trace.complete()
    stats = db.get_event_observability_stats()
    group = stats["alerts"]["semantic_groups_last_24h"][0]
    assert group["alert_count"] == 3 and group["model_calls_recorded"] == 1
    assert group["retained_analysis_activities"] == 1
    assert stats["ai_observability"]["queue"]["batches_dispatched"] == 1
    llm.chat.assert_called_once()
    monitor.stop()


def test_hourly_bucket_retention_preserves_lifetime_counters_across_reopen(tmp_path):
    from netagent.database import Database

    path = tmp_path / "bounded.sqlite3"
    database = Database(path, observability_bucket_hours=24)
    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    try:
        for offset in range(48):
            database.record_event_ingest_stats(events_ingested=2, duplicates_skipped=1,
                bucket_hour=(now - timedelta(hours=offset)).strftime("%Y-%m-%dT%H:00:00Z"))
        assert database._conn.execute("SELECT COUNT(*) FROM event_ingestion_stats").fetchone()[0] == 24
        assert database.get_total_duplicates_skipped() == 48
    finally:
        database.close()
    reopened = Database(path, observability_bucket_hours=24)
    try:
        stats = reopened.get_event_observability_stats()
        assert stats["ingestion"]["lifetime_events_ingested"] == 96
        assert stats["ingestion"]["lifetime_duplicates_skipped"] == 48
        assert len(stats["ingestion"]["recent_hourly"]) == 24
    finally:
        reopened.close()


def test_failed_ingestion_rolls_back_events_counters_and_cursor(settings, db, monkeypatch):
    import sqlite3

    append(settings.suricata_eve_path, DNS_LINE, ALERT_LINE)
    monitor = Monitor(db, settings)
    with monkeypatch.context() as patch:
        patch.setattr(db, "record_event_ingest_stats", lambda **kwargs: (_ for _ in ()).throw(sqlite3.OperationalError("stats storage failed")))
        monitor.poll_once()
        assert db.query_events()[1] == 0 and db.query_alerts()[1] == 0
        assert db.get_event_observability_stats()["ingestion"]["lifetime_events_ingested"] == 0
    monitor.poll_once()
    stats = db.get_event_observability_stats()
    assert stats["events"]["total"] == 2
    assert stats["ingestion"]["lifetime_events_ingested"] == 2
    assert stats["ingestion"]["lifetime_duplicates_skipped"] == 0
    monitor.stop()


def test_historical_token_fields_are_not_fabricated(db):
    with db.transaction():
        db._conn.execute(
            "INSERT INTO ai_activity(request_id,task_type,status,created_at,created_epoch,prompt_tokens) "
            "VALUES('historical','legacy','COMPLETED','2020-01-01T00:00:00Z',1,123)"
        )
    stats = db.get_event_observability_stats()["ai_observability"]
    assert stats["total_calls"] == 0  # since explicit instrumentation began
    assert stats["prompt_tokens_recorded"] is None
    assert stats["retained_activity_usage"]["prompt_tokens"] == 123
    assert stats["retained_activity_usage"]["completion_tokens"] is None
    assert stats["retained_activity_usage"]["model_call_count"] is None


def test_ai_statistics_survive_trace_pruning_and_restart(tmp_path):
    from netagent.database import Database
    from netagent.services.ai_activity import ActivityTrace, traced_chat

    class FakeLLM:
        def chat(self, messages):
            return "synthetic response"
    path = tmp_path / "ai_stats.sqlite3"
    database = Database(path)
    try:
        for _ in range(4):
            trace = ActivityTrace(database, task_type="operational", model="fake")
            assert traced_chat(FakeLLM(), [{"role": "user", "content": "test"}], trace=trace)
            trace.complete()
            trace.complete()  # repeating the close does not count a second success
        assert database.prune_ai_activity(keep=1) == 3
        assert database.get_event_observability_stats()["ai_observability"]["total_calls"] == 4
    finally:
        database.close()
    reopened = Database(path)
    try:
        stats = reopened.get_event_observability_stats()["ai_observability"]
        assert stats["retained_activity_count"] == 1
        assert stats["by_mode"]["other"]["attempts"] == 4
        assert stats["by_mode"]["other"]["successes"] == 4
        assert stats["prompt_tokens_recorded"] is None
        assert stats["avg_duration_ms"] is not None
    finally:
        reopened.close()


def test_queue_depth_and_age_include_durable_intake(db):
    from netagent.collectors.suricata import parse_eve_line, store_event

    event, _ = parse_eve_line(ALERT_LINE)
    event_id = store_event(db, event, ALERT_LINE)
    alert_id = db.query_alerts()[0][0]["id"]
    created = (datetime.now(timezone.utc) - timedelta(seconds=120)).isoformat()
    with db.transaction():
        db._conn.execute("INSERT INTO ai_analysis_intake(alert_id,job_id,created_at,priority) VALUES(?,?,?,?)",
                         (alert_id, "intake_test", created, 2))
    queue = db.get_event_observability_stats()["ai_observability"]["queue"]
    assert queue["intake_depth"] == 1 and queue["depth"] >= 1
    assert queue["oldest_pending_age_seconds"] >= 120


def test_event_stats_endpoint_requires_admin_and_exposes_frequency(full_client):
    from tests.conftest import admin_headers

    assert full_client.get("/api/dashboard/v1/event-stats").status_code == 401
    response = full_client.get("/api/dashboard/v1/event-stats", headers=admin_headers())
    assert response.status_code == 200
    assert len(response.json()["frequency_hourly_utc"]) == 24
