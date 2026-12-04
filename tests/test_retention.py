"""Unit tests for Retention and Housekeeping safety guarantees."""

import json
import time
import pytest

from netagent.database import Database
from netagent.services.retention import RetentionManager, RetentionPolicy
from tests.conftest import register_test_agent


def summarize(db):
    from netagent.config import Settings
    from netagent.services.endpoint_history import materialize

    materialize(db, Settings(_env_file=None), time.time())


def old_metrics(database, count=20):
    from netagent.services.metric_store import MetricSampleInput, SqliteMetricStore
    register_test_agent(database, "retention_registered")
    store = SqliteMetricStore(database)
    result = store.ingest_samples([MetricSampleInput(
        metric_key="system.cpu.utilization", agent_id="retention_registered",
        value=index, ts_epoch=time.time() - 90 * 86400 + index,
    ) for index in range(count)])
    assert result.stored == count and not result.errors
    summarize(database)
    return store


def test_preview_returns_dry_run_without_deleting(db):
    mgr = RetentionManager(db)
    policy = RetentionPolicy(dry_run=True, confirmed=False)
    result = mgr.preview(policy)
    assert result["dry_run"] is True
    assert "preview_counts" in result
    assert result["safety_guarantees"]["alerts_preserved"] is True


def test_execute_without_confirmation_returns_preview(db):
    mgr = RetentionManager(db)
    policy = RetentionPolicy(dry_run=False, confirmed=False)
    result = mgr.execute(policy)
    assert result["dry_run"] is True  # Falls back to preview


def test_alert_events_never_deleted(tmp_path):
    db = Database(str(tmp_path / "retention_test.db"))
    from netagent.collectors.suricata import parse_eve_line, store_event
    from tests.conftest import ALERT_LINE, DNS_LINE

    # Insert an alert event and a dns event
    alert_ev, _ = parse_eve_line(ALERT_LINE)
    store_event(db, alert_ev, ALERT_LINE)

    dns_ev, _ = parse_eve_line(DNS_LINE)
    store_event(db, dns_ev, DNS_LINE)

    assert db.query_alerts()[1] == 1
    assert db.query_events()[1] == 2

    # Both fixtures are old; perform real cleanup and prove only DNS goes.
    deleted = db.purge_non_alert_events(keep_days=1)
    assert deleted == 1
    assert db.query_events()[1] == 1
    # Alert-class events must NOT be deleted
    assert db.query_alerts()[1] == 1

    # The alert's corresponding event must also still exist
    alerts, _ = db.query_alerts(limit=10)
    for a in alerts:
        event = db._conn.execute("SELECT id FROM events WHERE id = ?", (a["event_id"],)).fetchone()
        assert event is not None, "Alert's event record was deleted!"

    db.close()


def test_bounded_batch_deletion_of_metric_samples(tmp_path):
    db = Database(str(tmp_path / "metric_ret.db"))
    register_test_agent(db, "agt_ret")
    from netagent.services.metric_store import SqliteMetricStore, MetricSampleInput

    store = SqliteMetricStore(db)
    old_epoch = time.time() - 90 * 86400  # 90 days ago
    samples = [
        MetricSampleInput(
            metric_key="system.cpu.utilization",
            value=float(i),
            ts_epoch=old_epoch + i,
            agent_id="agt_ret",
        )
        for i in range(20)
    ]
    store.ingest_samples(samples)

    before = len(store.query_samples(agent_id="agt_ret", limit=1000))
    assert before == 20

    assert db.purge_metric_samples(keep_days=30, batch_size=5) == 0
    summarize(db)
    deleted = db.purge_metric_samples(keep_days=30, batch_size=5)
    assert deleted == 5

    after = len(store.query_samples(agent_id="agt_ret", limit=1000))
    assert after == 15
    assert db.purge_metric_samples(keep_days=30, batch_size=5, max_batches=2) == 10
    assert len(store.query_samples(agent_id="agt_ret", limit=1000)) == 5
    assert db.purge_metric_samples(keep_days=30, batch_size=5) == 5
    assert store.query_samples(agent_id="agt_ret") == []
    db.close()


def test_full_retention_execute_with_audit(tmp_path):
    db = Database(str(tmp_path / "full_ret.db"))
    mgr = RetentionManager(db)

    policy = RetentionPolicy(
        keep_non_alert_events_days=None,  # disabled
        keep_metric_samples_days=30,
        keep_finished_background_jobs_days=14,
        keep_ai_activity_records=1000,
        dry_run=False,
        confirmed=True,
    )

    result = mgr.execute(policy, actor="test-admin")
    assert result["dry_run"] is False
    assert result["confirmed"] is True
    assert "deleted" in result
    assert result["safety_guarantees"]["alerts_preserved"] is True
    assert result["safety_guarantees"]["alert_raw_evidence_preserved"] is True

    # Audit record must exist
    audit, total = db.list_audit(action="retention_cleanup", limit=10)
    assert total >= 1
    assert audit[0]["actor"] == "test-admin"
    db.close()


def test_non_alert_event_purge_disabled_by_default(tmp_path):
    db = Database(str(tmp_path / "default_ret.db"))

    preview = db.preview_retention_counts(
        keep_non_alert_events_days=None,
        keep_metric_samples_days=30,
    )
    # With None, eligible count should be 0
    assert preview["eligible_non_alert_events"] == 0
    db.close()


def test_foreign_key_integrity_after_purge(tmp_path):
    db = Database(str(tmp_path / "fk_ret.db"))
    register_test_agent(db, "agt_fk")
    from netagent.services.metric_store import SqliteMetricStore, MetricSampleInput

    store = SqliteMetricStore(db)
    old_epoch = time.time() - 90 * 86400
    samples = [
        MetricSampleInput(metric_key="system.cpu.utilization", value=1.0,
                          ts_epoch=old_epoch, agent_id="agt_fk"),
    ]
    store.ingest_samples(samples)
    db.purge_metric_samples(keep_days=30)

    # Series should still exist even after samples are purged
    series = store.query_series(agent_id="agt_fk")
    assert len(series) >= 1

    # DB integrity check
    result = db._conn.execute("PRAGMA foreign_key_check").fetchall()
    assert result == []
    db.close()


def test_confirmed_default_policy_preserves_all_raw_evidence(db):
    from netagent.collectors.suricata import parse_eve_line, store_event
    from tests.conftest import ALERT_LINE, DNS_LINE
    for line in (ALERT_LINE, DNS_LINE):
        event, _ = parse_eve_line(line)
        store_event(db, event, line)
    before = [row[0] for row in db._conn.execute("SELECT raw_json FROM events ORDER BY id")]
    old_metrics(db, 3)
    result = RetentionManager(db).execute(RetentionPolicy(dry_run=False, confirmed=True))
    assert result["deleted"]["metric_samples"] == 3
    assert result["deleted"]["non_alert_events"] == 0
    assert [row[0] for row in db._conn.execute("SELECT raw_json FROM events ORDER BY id")] == before
    assert db.query_alerts()[1] == 1


def test_cleanup_preserves_non_alert_flow_context_and_raw_alert_class(db):
    from datetime import datetime, timezone
    from netagent.collectors.suricata import parse_eve_line, store_event
    from tests.conftest import ALERT_LINE, DNS_LINE
    old = time.time() - 90 * 86400
    lines = []
    for index, template in enumerate((ALERT_LINE, DNS_LINE, DNS_LINE)):
        record = json.loads(template)
        record["timestamp"] = datetime.fromtimestamp(old + index, timezone.utc).isoformat()
        if index == 1:
            record["flow_id"] = json.loads(ALERT_LINE)["flow_id"]
        line = json.dumps(record)
        event, _ = parse_eve_line(line)
        store_event(db, event, line)
        lines.append(line)
    raw_alert = json.dumps({"event_type": "alert", "alert": {"signature_id": 99}})
    with db.transaction():
        db._conn.execute("INSERT INTO events(event_type,ts_epoch,raw_json,dedupe_key,created_at) VALUES('dns',?,?,?,?)",
                         (old, raw_alert, "raw-alert-without-normalized-row", "2020-01-01T00:00:00Z"))
    manager = RetentionManager(db)
    policy = RetentionPolicy(keep_non_alert_events_days=30, dry_run=False, confirmed=True)
    preview = manager.preview(policy)
    assert preview["preview_counts"]["eligible_non_alert_events"] == 1
    assert preview["preview_counts"]["protected_evidence_events"] == 3
    result = manager.execute(policy)
    assert result["deleted"]["non_alert_events"] == 1
    retained = [row[0] for row in db._conn.execute("SELECT raw_json FROM events ORDER BY id")]
    assert retained == [lines[0], lines[1], raw_alert]
    assert db._conn.execute("PRAGMA foreign_key_check").fetchall() == []


def test_cleanup_is_bounded_and_resumable_after_database_reopen(tmp_path):
    path = tmp_path / "resume.sqlite3"
    database = Database(path)
    old_metrics(database)
    policy = RetentionPolicy(batch_size=3, max_batches=2, dry_run=False, confirmed=True)
    first = RetentionManager(database).execute(policy, actor="test-admin")
    assert first["deleted"]["metric_samples"] == 6 and first["more_eligible"]
    assert first["remaining_counts"]["eligible_metric_samples"] == 14
    database.close()
    reopened = Database(path)
    try:
        second = RetentionManager(reopened).execute(policy, actor="test-admin")
        assert second["deleted"]["metric_samples"] == 6
        assert second["remaining_counts"]["eligible_metric_samples"] == 8
        assert second["run_id"] != first["run_id"]
        assert reopened.list_audit(action="retention_cleanup")[1] == 2
        assert reopened._conn.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        reopened.close()


def test_cleanup_failure_rolls_back_deletions_and_audits_error(db, monkeypatch):
    store = old_metrics(db)
    policy = RetentionPolicy(batch_size=5, dry_run=False, confirmed=True)
    def crash(*args, **kwargs):
        raise RuntimeError("simulated cleanup interruption")
    with monkeypatch.context() as patch:
        patch.setattr(db, "purge_finished_background_jobs", crash)
        with pytest.raises(RuntimeError, match="cleanup interruption"):
            RetentionManager(db).execute(policy, actor="test-admin")
    assert len(store.query_samples()) == 20
    records, total = db.list_audit(action="retention_cleanup")
    assert total == 1 and records[0]["outcome"] == "error"
    assert json.loads(records[0]["detail"])["rolled_back"] is True
    assert RetentionManager(db).execute(policy)["deleted"]["metric_samples"] == 5


def test_audit_write_failure_cannot_commit_unaudited_deletions(db, monkeypatch):
    store = old_metrics(db)
    def unavailable(*args, **kwargs):
        raise RuntimeError("audit storage unavailable")
    monkeypatch.setattr(db, "record_audit", unavailable)
    with pytest.raises(RuntimeError, match="audit storage unavailable"):
        RetentionManager(db).execute(RetentionPolicy(dry_run=False, confirmed=True))
    assert len(store.query_samples()) == 20
    assert db._conn.execute("PRAGMA foreign_key_check").fetchall() == []


def test_pruning_preserves_live_and_security_traces_and_investigation_jobs(db):
    from netagent.services.ai_activity import ActivityTrace
    from netagent.services.scheduler import MonitoringScheduler
    from netagent.services.metric_store import SqliteMetricStore
    from netagent.config import Settings
    protected = [ActivityTrace(db, task_type="alert_analysis", model=None),
                 ActivityTrace(db, task_type="operational", model=None, refs=[{"alert_id": 123}]),
                 ActivityTrace(db, task_type="operational", model=None)]
    protected[0].complete()
    protected[1].complete()
    for _ in range(5):
        ActivityTrace(db, task_type="operational", model=None).complete()
    for identity, kind in (("forensic", "investigation"), ("safe", "monitoring"), ("active", "monitoring")):
        db.create_background_job(identity, kind, 10)
        db.update_background_job(identity, "completed", result={"evidence": "kept"} if kind == "investigation" else {})
    scheduler = MonitoringScheduler(db, SqliteMetricStore(db), Settings(_env_file=None))
    schedule = scheduler.create_schedule("active", "synthetic", "test", ["system.cpu.utilization"])
    with db.transaction():
        db._conn.execute("UPDATE background_jobs SET finished_at=1")
        db._conn.execute("UPDATE metric_schedules SET last_job_id='active',run_token='active-token' WHERE id=?", (schedule["id"],))
    result = RetentionManager(db).execute(RetentionPolicy(keep_ai_activity_records=1, batch_size=2, dry_run=False, confirmed=True))
    assert result["deleted"]["ai_activity_pruned"] == 2
    assert result["deleted"]["finished_jobs"] == 1
    assert db.get_background_job("forensic") is not None and db.get_background_job("active") is not None
    assert db.get_background_job("safe") is None
    assert all(db.get_ai_activity(trace.request_id) is not None for trace in protected)
    assert result["remaining_counts"]["eligible_ai_activity"] == 2


def test_retention_api_requires_admin_and_explicit_boolean_confirmation(full_client, db):
    from tests.conftest import admin_headers
    old_metrics(db, 3)
    assert full_client.post("/api/admin/v1/retention/preview", json={}).status_code == 401
    assert full_client.post("/api/admin/v1/retention/preview", headers=admin_headers(), json={}).json()["dry_run"] is True
    assert full_client.post("/api/admin/v1/retention/apply", headers=admin_headers(), json={}).status_code == 400
    for changes in ({"confirmed": "true"}, {"keep_non_alert_events_days": 0}, {"keep_alerts_days": 1}):
        assert full_client.post("/api/admin/v1/retention/apply", headers=admin_headers(), json={
            "dry_run": False, "confirmed": True, **changes,
        }).status_code == 422
    result = full_client.post("/api/admin/v1/retention/apply", headers=admin_headers("test-admin"), json={
        "dry_run": False, "confirmed": True, "batch_size": 1,
    })
    assert result.status_code == 200, result.text
    assert result.json()["deleted"]["metric_samples"] == 1
    assert db.list_audit(action="retention_cleanup")[0][0]["actor"] == "test-admin"
