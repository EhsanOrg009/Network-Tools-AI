"""Unit tests for the Metric Engine and MetricStore abstraction."""

import time
import pytest

from netagent.services.metric_store import (
    MetricItem,
    MetricSampleInput,
    SqliteMetricStore,
)
from tests.conftest import register_test_agent


def test_metric_item_registration_and_retrieval(db):
    store = SqliteMetricStore(db)

    item = MetricItem(
        key="custom.cpu.temp",
        name="دمای پردازنده",
        description="دمای هسته بر حسب سانتیگراد",
        data_type="numeric",
        unit="celsius",
        collection_source="agent_push",
        interval_seconds=15,
        enabled=True,
        resource_type="cpu",
    )
    registered = store.register_item(item)
    assert registered.key == "custom.cpu.temp"

    retrieved = store.get_item("custom.cpu.temp")
    assert retrieved is not None
    assert retrieved.name == "دمای پردازنده"
    assert retrieved.unit == "celsius"
    assert retrieved.interval_seconds == 15
    assert retrieved.enabled is True


def test_metric_item_update_and_listing(db):
    store = SqliteMetricStore(db)
    items = store.list_items()
    # Initial catalog has standard seeded items
    assert len(items) >= 15
    keys = {i.key for i in items}
    assert "system.cpu.utilization" in keys
    assert "network.interface.rx_bytes" in keys

    updated = store.update_item("system.cpu.utilization", interval_seconds=10)
    assert updated is not None
    assert updated.interval_seconds == 10

    disk_items = store.list_items(resource_type="disk")
    assert len(disk_items) >= 3
    for d in disk_items:
        assert d.resource_type == "disk"


def test_metric_series_identity_and_multi_resource(db):
    store = SqliteMetricStore(db)
    register_test_agent(db, "agt_01")

    # Same metric, same host, different interfaces
    s1 = store.get_or_create_series("network.interface.rx_bytes", agent_id="agt_01", resource_name="eth0")
    s2 = store.get_or_create_series("network.interface.rx_bytes", agent_id="agt_01", resource_name="eth1")
    s3 = store.get_or_create_series("network.interface.rx_bytes", agent_id="agt_01", resource_name="eth0")

    assert s1.id != s2.id
    assert s1.id == s3.id
    assert s1.resource_name == "eth0"
    assert s2.resource_name == "eth1"


def test_metric_sample_ingestion_and_series_update(db):
    store = SqliteMetricStore(db)
    register_test_agent(db, "agt_test")
    now = time.time()

    samples = [
        MetricSampleInput(
            metric_key="system.cpu.utilization",
            resource_type="host",
            value=45.2,
            ts_epoch=now,
            agent_id="agt_test",
        ),
        MetricSampleInput(
            metric_key="network.interface.rx_bytes",
            resource_type="interface",
            resource_name="eth0",
            value=1024500,
            ts_epoch=now,
            agent_id="agt_test",
        ),
        MetricSampleInput(
            metric_key="system.service.status",
            resource_type="service",
            resource_name="suricata",
            value="active",
            ts_epoch=now,
            agent_id="agt_test",
        ),
    ]

    result = store.ingest_samples(samples)
    assert result.stored == 3
    assert result.series_updated == 3
    assert not result.errors

    series = store.query_series(agent_id="agt_test")
    assert len(series) == 3
    by_key = {s["metric_key"]: s for s in series}

    assert by_key["system.cpu.utilization"]["last_value_numeric"] == 45.2
    assert by_key["network.interface.rx_bytes"]["last_value_numeric"] == 1024500.0
    assert by_key["system.service.status"]["last_value_text"] == "active"


def test_query_metric_samples_filtering(db):
    store = SqliteMetricStore(db)
    register_test_agent(db, "agt_1")
    register_test_agent(db, "agt_2")
    base_epoch = 1700000000.0

    samples = [
        MetricSampleInput(
            metric_key="system.cpu.utilization",
            value=10.0,
            ts_epoch=base_epoch,
            agent_id="agt_1",
        ),
        MetricSampleInput(
            metric_key="system.cpu.utilization",
            value=20.0,
            ts_epoch=base_epoch + 15,
            agent_id="agt_1",
        ),
        MetricSampleInput(
            metric_key="system.cpu.utilization",
            value=30.0,
            ts_epoch=base_epoch + 30,
            agent_id="agt_2",
        ),
    ]
    store.ingest_samples(samples)

    q1 = store.query_samples(agent_id="agt_1")
    assert len(q1) == 2
    assert {s["value_numeric"] for s in q1} == {10.0, 20.0}

    q2 = store.query_samples(metric_key="system.cpu.utilization", since_epoch=base_epoch + 10)
    assert len(q2) == 2
    assert {s["value_numeric"] for s in q2} == {20.0, 30.0}


def test_sample_validation_and_error_handling(db):
    store = SqliteMetricStore(db)
    invalid_samples = [
        {"metric_key": ""},  # empty key
        "not-a-dict",  # wrong type
        {"metric_key": "custom.valid", "value": 99.0},
    ]

    res = store.ingest_samples(invalid_samples)
    assert res.stored == 1
    assert len(res.errors) == 2


@pytest.mark.parametrize("key,values,field", [
    ("system.cpu.utilization", [10.0, 20.0, 15.0], "last_value_numeric"),
    ("system.service.status", ["initial", "latest", "older"], "last_value_text"),
    ("system.cpu.utilization", [10.0, None, 15.0], "last_value_numeric"),
])
def test_latest_sample_timestamp_is_independent_of_creation(db, key, values, field):
    store = SqliteMetricStore(db)
    series = store.get_or_create_series(key)
    assert series.last_epoch is None
    base = time.time() - 10
    for epoch, value in zip([base, base + 6, base + 4], values):
        result = store.ingest_samples([MetricSampleInput(metric_key=key, value=value, ts_epoch=epoch)])
        assert result.stored == 1 and not result.errors
    latest = store.query_series(metric_key=key)[0]
    assert latest["last_epoch"] == base + 6
    assert latest[field] == values[1]
    assert result.series_updated == 0
    assert len(store.query_samples(metric_key=key)) == 3


def test_metric_series_rejects_unregistered_identity(db):
    import sqlite3

    store = SqliteMetricStore(db)
    with pytest.raises(sqlite3.IntegrityError):
        store.get_or_create_series("system.cpu.utilization", agent_id="unregistered")
    result = store.ingest_samples([MetricSampleInput(
        metric_key="system.cpu.utilization", value=1, agent_id="unregistered",
    )])
    assert result.stored == 0 and result.errors
    assert db._conn.execute("PRAGMA foreign_key_check").fetchall() == []


def test_server_metric_series_needs_no_endpoint_agent(db):
    store = SqliteMetricStore(db)
    result = store.ingest_samples([MetricSampleInput(
        metric_key="network.icmp.latency_ms", value=3, host_ip="192.0.2.1", source="server_icmp",
    )])
    assert result.stored == 1 and not result.errors
    series = store.query_series()[0]
    assert series["agent_id"] is None and series["host_ip"] == "192.0.2.1"


@pytest.mark.parametrize("key,initial,replacement,field", [
    ("system.cpu.utilization", None, 42.0, "last_value_numeric"),
    ("system.service.status", None, "running", "last_value_text"),
    ("system.cpu.utilization", 42.0, None, "last_value_numeric"),
    ("system.service.status", "running", None, "last_value_text"),
])
def test_equal_timestamps_use_last_accepted_submission(db, key, initial, replacement, field):
    store = SqliteMetricStore(db)
    epoch = time.time() - 20
    for value in (initial, replacement, replacement):
        result = store.ingest_samples([MetricSampleInput(metric_key=key, value=value, ts_epoch=epoch)])
        assert result.stored == 1 and not result.errors
    latest = store.query_series(metric_key=key)[0]
    assert latest["last_epoch"] == epoch
    assert latest[field] == replacement
    older = store.ingest_samples([MetricSampleInput(metric_key=key, value=initial, ts_epoch=epoch - 1)])
    assert older.series_updated == 0
    assert store.query_series(metric_key=key)[0][field] == replacement


def test_concurrent_ingestion_preserves_one_series_and_newest_sample(db):
    from concurrent.futures import ThreadPoolExecutor

    store = SqliteMetricStore(db)
    epoch = time.time() - 100
    def ingest(index):
        return store.ingest_samples([MetricSampleInput(
            metric_key="system.cpu.utilization", value=float(index), ts_epoch=epoch + index,
        )])
    with ThreadPoolExecutor(max_workers=8) as workers:
        results = list(workers.map(ingest, reversed(range(50))))
    assert all(result.stored == 1 and not result.errors for result in results)
    series = store.query_series(metric_key="system.cpu.utilization")
    assert len(series) == 1
    assert series[0]["last_epoch"] == epoch + 49
    assert series[0]["last_value_numeric"] == 49.0
    assert len(store.query_samples(metric_key="system.cpu.utilization")) == 50
    assert db._conn.execute("PRAGMA foreign_key_check").fetchall() == []


def test_concurrent_connections_reserve_writer_before_reading_series(db):
    from concurrent.futures import ThreadPoolExecutor
    from netagent.database import Database

    other = Database(db.path)
    stores = (SqliteMetricStore(db), SqliteMetricStore(other))
    base = time.time() - 100
    def ingest(index):
        return stores[index % 2].ingest_samples([MetricSampleInput(
            metric_key="system.cpu.utilization", value=index, ts_epoch=base + index,
        )])
    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(ingest, reversed(range(50))))
        assert all(result.stored == 1 and not result.errors for result in results)
        series = stores[0].query_series()
        assert len(series) == 1 and series[0]["last_value_numeric"] == 49
        assert len(stores[0].query_samples()) == 50
        assert db._conn.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        other.close()


@pytest.mark.parametrize("changes", [
    {"value": float("nan")}, {"value_numeric": float("inf")},
    {"ts_epoch": float("nan")}, {"timestamp": "not-a-time"},
    {"timestamp": "2026-01-01T00:00:00Z", "ts_epoch": 100},
    {"metadata": {"not_json": object()}}, {"value": {"nested": "object"}},
])
def test_invalid_samples_never_create_items_series_or_history(db, changes):
    store = SqliteMetricStore(db)
    sample = {"metric_key": "custom.invalid", "value": 10, **changes}
    result = store.ingest_samples([sample])
    assert result.stored == 0 and len(result.errors) == 1
    assert store.get_item("custom.invalid") is None
    assert store.query_series() == [] and store.query_samples() == []


def test_text_numeric_strings_and_boolean_states_remain_typed(db):
    store = SqliteMetricStore(db)
    store.register_item(MetricItem(key="custom.serial", name="serial", data_type="text"))
    result = store.ingest_samples([
        MetricSampleInput(metric_key="custom.serial", value="000123"),
        MetricSampleInput(metric_key="system.service.status", value=False, resource_name="service"),
    ])
    assert result.stored == 2 and not result.errors
    assert store.query_series(metric_key="custom.serial")[0]["last_value_text"] == "000123"
    state = store.query_series(metric_key="system.service.status")[0]
    assert state["last_value_numeric"] == 0 and state["last_value_text"] == "false"
    invalid = store.ingest_samples([MetricSampleInput(metric_key="network.interface.rx_bytes", value=-1)])
    assert invalid.stored == 0 and invalid.errors


def test_timestamps_are_normalized_to_utc_without_losing_fraction(db):
    store = SqliteMetricStore(db)
    result = store.ingest_samples([MetricSampleInput(
        metric_key="system.cpu.utilization", value=10, timestamp="2026-01-01T03:30:00.123456+03:30",
    )])
    assert result.stored == 1
    sample = store.query_samples()[0]
    assert sample["ts"] == "2026-01-01T00:00:00.123456+00:00"
    assert store.query_series()[0]["last_epoch"] == sample["ts_epoch"]


def test_disabled_items_cannot_accept_telemetry(db):
    store = SqliteMetricStore(db)
    store.update_item("system.cpu.utilization", enabled=False)
    result = store.ingest_samples([MetricSampleInput(metric_key="system.cpu.utilization", value=10)])
    assert result.stored == 0 and "disabled" in result.errors[0]
    assert store.query_series() == []


def test_item_updates_preserve_the_type_and_unit_of_existing_history(db):
    store = SqliteMetricStore(db)
    store.ingest_samples([MetricSampleInput(metric_key="system.cpu.utilization", value=42)])
    with pytest.raises(ValueError, match="sample history"):
        store.update_item("system.cpu.utilization", data_type="text")
    with pytest.raises(ValueError, match="sample history"):
        store.update_item("system.cpu.utilization", unit="bytes")
    assert store.get_item("system.cpu.utilization").unit == "percent"
    assert store.get_item("system.cpu.utilization").data_type == "numeric"
    assert store.query_samples()[0]["value_numeric"] == 42
    assert store.update_item("system.cpu.utilization", interval_seconds=20).interval_seconds == 20


def test_storage_failure_rolls_back_batch_and_is_not_disguised_as_validation(db):
    import sqlite3

    with db.transaction():
        db._conn.execute("CREATE TRIGGER fail_sample BEFORE INSERT ON metric_samples BEGIN SELECT RAISE(ABORT, 'forced storage failure'); END")
    # Integrity violations are reported per sample and their savepoint must
    # remove the newly auto-registered catalog entry too.
    store = SqliteMetricStore(db)
    result = store.ingest_samples([MetricSampleInput(metric_key="custom.failed", value=10)])
    assert result.stored == 0 and "forced storage failure" in result.errors[0]
    assert store.get_item("custom.failed") is None
    assert store.query_series() == []
