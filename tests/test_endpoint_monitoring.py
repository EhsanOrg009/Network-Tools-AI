"""Native fixture -> normalization -> existing spool/API/store/history/dashboard."""

import json
import threading
import time
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import endpoint_agent as ep
from netagent.database import Database
from netagent.services.endpoint_catalog import ENDPOINT_ITEMS
from netagent.services.metric_store import MetricBatchRejected, SqliteMetricStore, counter_rates
from netagent.services.telemetry import build_agent_telemetry_bundle
from tests.conftest import admin_headers, agent_headers, enroll, register_test_agent
from tests.test_endpoint_result_spool import endpoint


class NativeFixture:
    os_name = "linux"
    unsupported_keys = {"system.cpu.processor_queue_length"}

    def __init__(self):
        self.step = -1
        self.network_present = True
        self.rx_override = None

    def cpu(self):
        self.step += 1
        step = self.step
        text = f"cpu {100+60*step} 0 {100+10*step} {800+20*step} {10*step} 0 0 0\n"
        text += f"cpu0 {50+30*step} 0 {50+5*step} {400+10*step} {5*step} 0 0 0\n"
        text += f"cpu1 {50+30*step} 0 {50+5*step} {400+10*step} {5*step} 0 0 0"
        return dict(counters=ep.parse_proc_stat(text), cores=2, loads=(0.1, 0.2, 0.3), queue=None, uptime=3600+step*15, status="available")

    def memory(self, include_swap):
        return ep._memory_and_swap_from_meminfo(dict(MemTotal=1000, MemAvailable=400, SwapTotal=0))

    def resources(self, category, services):
        step = max(0, self.step)
        if category == "filesystem":
            return [dict(resource_id=ep._resource_id("fs", name), mountpoint=name, device="/dev/sda1", fstype="ext4",
                         total_bytes=10000, used_bytes=6000, available_bytes=3000, used_percent=60) for name in ("/", "/home")], "available", None
        if category == "disk_io":
            return [dict(disk="sda", resource_id="disk:sda", read_bytes=1000+step*300, write_bytes=2000+step*150,
                         read_ops_total=10+step*3, write_ops_total=20+step*2, read_time_ms_total=100+step*10,
                         write_time_ms_total=200+step*20, busy_time_ms_total=500+step*30)], "available", None
        if category == "network":
            if not self.network_present:
                return [], "available", None
            return [dict(interface=name, resource_id=f"if:{name}", ifindex=index, rx_bytes=self.rx_override if self.rx_override is not None else 1000+step*500,
                         tx_bytes=2000+step*250, rx_packets=100+step*5, tx_packets=200+step*10, rx_errors=2, tx_errors=3,
                         rx_dropped=4, tx_dropped=5, errors=5, drops=9, link_speed_bps=1_000_000, link_speed_mbps=1,
                         link_speed_reliable=True,
                         oper_state="up", admin_state="up") for name, index in (("eth0", 2), ("eth1", 3))], "available", None
        if category == "service":
            return [dict(service=name, state="RUNNING", enabled="enabled", collection_status="available") for name in services], "available" if services else "not_configured", None
        return [], "unavailable", "no exposed sensor"


def fixture_collector():
    clock = dict(wall=time.time()-30, mono=100)
    native = NativeFixture()
    collector = ep.EndpointTelemetryCollector(platform_collector=native, services=["ssh"],
                                               mono_fn=lambda: clock["mono"], wall_fn=lambda: clock["wall"])
    return collector, clock, native


def test_complete_collection_outbox_authenticated_ingestion_and_performance_query(full_client, db, tmp_path):
    agent_id, token = enroll(full_client)
    full_client.app.state.settings.agent_monitored_services = "ssh"
    collector, clock, native = fixture_collector()
    agent = endpoint(tmp_path)
    agent.state.data.update(agent_id=agent_id, agent_token=token)
    agent.telemetry = collector
    inventory = {"interfaces": [dict(name="eth0", ifindex=2, ipv4=["192.0.2.2/24"], mac="00:11:22:33:44:55")], "monitored_services": ["ssh"]}
    assert full_client.post("/api/agent/v1/inventory", headers=agent_headers(token), json=inventory).status_code == 200

    def transport(method, path, payload=None, **kwargs):
        response = full_client.request(method, path, headers=agent_headers(token), json=payload)
        assert response.status_code == 200, response.text
        return response.json()

    agent.client = SimpleNamespace(request=transport)
    try:
        first = collector.collect_due(force=True)
        assert all(sample["metric_key"] in ENDPOINT_ITEMS for sample in first)
        assert next(s for s in first if s["metric_key"] == "system.cpu.utilization").get("value_numeric") is None
        assert agent.push_metrics(first)["queued"] == len(first)
        original = json.loads(agent.spool.due_metrics(agent_id)[0]["payload_json"])
        assert original["samples"][0]["ts_epoch"] == clock["wall"]
        agent.deliver_results()
        clock["wall"] += 15
        clock["mono"] += 15
        second = collector.collect_due(force=True)
        agent.push_metrics(second)
        agent.deliver_results()
        assert agent.spool.due_metrics(agent_id) == []
        bundle = full_client.get(f"/api/dashboard/v1/agents/{agent_id}/performance?hours=1&points=1000", headers=admin_headers()).json()
        assert bundle["summary"]["cpu_utilization_percent"] == 70
        assert bundle["summary"]["cpu_idle_percent"] == 20 and bundle["summary"]["cpu_iowait_percent"] == 10
        assert bundle["summary"]["memory_used_percent"] == 60 and bundle["summary"]["swap_used_percent"] is None
        assert bundle["summary_metrics"]["swap_used_percent"]["status"] == "not_configured"
        assert len(bundle["cpu"]["cores"]) == 2 and len(bundle["filesystems"]) == 2 and len(bundle["interfaces"]) == 2
        assert bundle["interfaces"][0]["rx_rate_bps"] == pytest.approx(500*8/15)
        assert bundle["interfaces"][0]["mac"] == "00:11:22:33:44:55"
        assert bundle["disks"][0]["read_bytes_per_sec"] == 20 and bundle["disks"][0]["read_iops"] == 0.2
        assert bundle["services"][0]["state"] == "RUNNING" and bundle["services"][0]["configured"]
        assert bundle["cpu"]["history"][0]["utilization"] is None
        assert bundle["cpu"]["history"][-1]["utilization"] == 70
        traffic = full_client.get(f"/api/dashboard/v1/agents/{agent_id}/performance",
            params={"scope": "traffic", "hours": 1, "points": 12, "interface_resource": "if:eth1"},
            headers=admin_headers())
        assert traffic.status_code == 200
        network = traffic.json()
        assert set(network) == {"agent_id", "agent_status", "hours", "points", "generated_at", "interfaces",
                                "interface_history", "interface_history_resource", "history_truncated"}
        assert 1 <= len(network["interface_history"]) <= 12
        assert network["interface_history_resource"] == "if:eth1"
        assert network["interface_history"][-1]["rx_bytes_per_sec_peak"] == pytest.approx(500/15)
        assert network["interfaces"] == bundle["interfaces"]
        assert db._conn.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        agent.spool.close()


def test_offline_retry_restart_duplicate_and_out_of_order_keep_latest(full_client, db, tmp_path):
    agent_id, token = enroll(full_client)
    collector, clock, _ = fixture_collector()
    samples = collector.collect_due({"cpu", "memory"}, force=True)
    spool = ep.ResultSpool(tmp_path/"offline.json")
    identifier = spool.put_metric_batches(agent_id, samples)[0]
    original = spool.due_metrics(agent_id)[0]["payload_json"]
    spool.failed_metrics_delivery(identifier, "offline")
    spool.close()
    restarted = ep.ResultSpool(tmp_path/"offline.json")
    try:
        newer = {"delivery_id": "newer", "samples": [{"metric_key": "system.memory.used_percent", "value_numeric": 90, "ts_epoch": clock["wall"]+15}]}
        assert full_client.post("/api/agent/v1/metrics", headers=agent_headers(token), json=newer).status_code == 200
        with restarted.db:
            restarted.db.execute("UPDATE metric_outbox SET next_retry_epoch=0")
        row = restarted.due_metrics(agent_id)[0]
        assert row["payload_json"] == original and row["retry_count"] == 1
        response = full_client.post("/api/agent/v1/metrics", headers=agent_headers(token), json=json.loads(original))
        assert response.status_code == 200, response.text
        repeated = full_client.post("/api/agent/v1/metrics", headers=agent_headers(token), json=json.loads(original))
        assert repeated.json()["duplicate"] and restarted.acknowledge_metrics(row, repeated.json())
        latest = full_client.app.state.metric_store.query_series(agent_id=agent_id, metric_key="system.memory.used_percent")[0]
        assert latest["last_value_numeric"] == 90 and latest["last_epoch"] == clock["wall"]+15
    finally:
        restarted.close()


@pytest.mark.parametrize("sample", [
    {"metric_key": "unregistered.hardware", "value": 1},
    {"metric_key": "system.cpu.utilization", "value": 101},
    {"metric_key": "system.memory.total", "value": -1},
    {"metric_key": "network.interface.rx_bytes", "resource_type": "interface", "resource_name": "../x", "value": 10},
    {"metric_key": "network.interface.rx_bytes", "resource_type": "host", "value": 10},
    {"metric_key": "network.interface.rx_bytes", "resource_type": "interface", "resource_name": "eth0", "value": 1.5},
    {"metric_key": "system.cpu.utilization", "value": 10, "metadata": {"collection_status": "invented"}},
    {"metric_key": "network.interface.oper_state", "resource_type": "interface", "resource_name": "eth0", "value_text": "healthy"},
    {"metric_key": "system.service.status", "resource_type": "service", "resource_name": "not-authorized", "value_text": "RUNNING"},
    {"metric_key": "system.cpu.utilization", "value": 10, "ts_epoch": time.time()+3600},
])
def test_agent_validation_rejects_unknown_keys_identity_types_and_allowlist_atomically(full_client, db, sample):
    _, token = enroll(full_client)
    payload = {"delivery_id": "invalid-batch", "samples": [{"metric_key": "system.memory.used_percent", "value": 40}, sample]}
    response = full_client.post("/api/agent/v1/metrics", headers=agent_headers(token), json=payload)
    assert response.status_code == 422, response.text
    assert db._conn.execute("SELECT COUNT(*) FROM metric_samples").fetchone()[0] == 0
    assert db._conn.execute("SELECT COUNT(*) FROM metric_delivery_receipts").fetchone()[0] == 0
    assert db._conn.execute("SELECT 1 FROM metric_items WHERE key='unregistered.hardware'").fetchone() is None


def test_metric_cardinality_limit_is_atomic_and_does_not_delete_history(db):
    agent_id = register_test_agent(db, "quota-agent")
    store = SqliteMetricStore(db)
    samples = [dict(metric_key="network.interface.rx_bytes", resource_type="interface", resource_name=name, value=10, ts_epoch=100) for name in ("eth0", "eth1")]
    store.ingest_agent_delivery(samples, agent_id=agent_id, delivery_id="first", max_resources=2)
    with pytest.raises(MetricBatchRejected, match="resource limit"):
        store.ingest_agent_delivery([dict(samples[0], resource_name="eth2")], agent_id=agent_id, delivery_id="second", max_resources=2)
    assert len(store.query_samples(agent_id=agent_id)) == 2
    assert db._conn.execute("SELECT COUNT(*) FROM metric_delivery_receipts").fetchone()[0] == 1


def test_bandwidth_requires_both_directions_and_reliable_fresh_capacity(full_client):
    agent_id, _ = enroll(full_client)
    collector, clock, native = fixture_collector()
    store = full_client.app.state.metric_store
    store.ingest_samples(collector.collect_due({"network"}, force=True), default_agent_id=agent_id)
    clock["mono"] += 15
    clock["wall"] += 15
    native.step = 1
    second = collector.collect_due({"network"}, force=True)
    store.ingest_samples(second, default_agent_id=agent_id)
    bundle = build_agent_telemetry_bundle(store.db, store, full_client.app.state.settings, agent_id)
    assert bundle["interfaces"][0]["bandwidth_utilization_percent"] == pytest.approx((500*8/15)*100/1_000_000)
    unreliable = [dict(sample, ts_epoch=clock["wall"]+1, metadata={**sample["metadata"], "link_speed_reliable": False}) for sample in second
                  if sample["metric_key"] in {"network.interface.link_speed", "network.interface.link_speed_bps"}]
    store.ingest_samples(unreliable, default_agent_id=agent_id)
    assert build_agent_telemetry_bundle(store.db, store, full_client.app.state.settings, agent_id)["interfaces"][0]["bandwidth_utilization_percent"] is None


def test_windows_service_identity_is_case_normalized_without_changing_replay_receipts(full_client):
    agent_id, token = enroll(full_client)
    full_client.app.state.settings.agent_monitored_services = "Spooler"
    assert full_client.post("/api/agent/v1/heartbeat", headers=agent_headers(token), json={"platform": {"os_family": "Windows"}}).status_code == 200
    payload = {"delivery_id": "windows-service", "samples": [dict(metric_key="system.service.status", resource_type="service", resource_name="Spooler", value_text="RUNNING",
        metadata={"display_name": "Spooler"})]}
    assert full_client.post("/api/agent/v1/metrics", headers=agent_headers(token), json=payload).status_code == 200
    assert full_client.post("/api/agent/v1/metrics", headers=agent_headers(token), json=payload).json()["duplicate"]
    rows = full_client.app.state.metric_store.query_series(agent_id=agent_id)
    assert rows[0]["resource_name"] == "spooler"
    result = full_client.get(f"/api/dashboard/v1/agents/{agent_id}/performance", headers=admin_headers()).json()
    assert result["configured_services"] == ["spooler"]
    assert result["services"][0]["name"] == "Spooler" and result["services"][0]["configured"]


def test_existing_inventory_uptime_is_reused_when_native_uptime_has_never_arrived(full_client):
    agent_id, token = enroll(full_client)
    assert full_client.post("/api/agent/v1/inventory", headers=agent_headers(token), json=dict(uptime_seconds=3600, collected_at_epoch=time.time())).status_code == 200
    bundle = full_client.get(f"/api/dashboard/v1/agents/{agent_id}/performance", headers=admin_headers()).json()
    assert bundle["summary"]["uptime_seconds"] == 3600
    assert bundle["summary_metrics"]["uptime_seconds"]["metadata"]["source"] == "inventory"


def test_exact_large_counter_delta_monotonic_clock_reset_and_duplicates(full_client):
    agent_id, token = enroll(full_client)
    clock = time.time()-30
    for index in (0, 1):
        number = 2**63+index
        payload = {"delivery_id": f"large-{index}", "samples": [dict(metric_key="network.interface.rx_bytes", resource_type="interface", resource_name="eth0",
                   value_numeric=number, ts_epoch=clock+index*10, metadata=dict(counter_value_decimal=str(number), monotonic_seconds=100+index, counter_epoch="boot-one"))]}
        response = full_client.post("/api/agent/v1/metrics", headers=agent_headers(token), json=payload)
        assert response.status_code == 200, response.text
    rates = full_client.app.state.metric_store.query_counter_rates(metric_key="network.interface.rx_bytes", agent_id=agent_id, resource_name="eth0",
                                                                   since_epoch=clock-1, until_epoch=clock+20, points=2)
    assert rates[-1]["rate_per_sec"] == 1 and rates[-1]["time_basis"] == "monotonic"
    rows = [dict(ts_epoch=10, id=1, value_numeric=100), dict(ts_epoch=10, id=2, value_numeric=200),
            dict(ts_epoch=20, id=3, value_numeric=300), dict(ts_epoch=30, id=4, value_numeric=1)]
    result = counter_rates(rows)
    assert result[1]["rate_per_sec"] == 10 and result[-1]["rate_per_sec"] is None and result[-1]["reason"] == "counter_reset"


def test_counter_epoch_and_missing_observations_break_history_continuity():
    rows = [dict(ts_epoch=10, value_numeric=100, metadata=dict(counter_epoch="a", monotonic_seconds=1)),
            dict(ts_epoch=20, value_numeric=200, metadata=dict(counter_epoch="b", monotonic_seconds=1)),
            dict(ts_epoch=30, value_numeric=None), dict(ts_epoch=40, value_numeric=400)]
    rates = counter_rates(rows)
    assert all(row["rate_per_sec"] is None for row in rates)


def test_unkeyed_telemetry_keeps_partial_error_contract_and_cannot_register_keys(full_client):
    _, token = enroll(full_client)
    payload = {"samples": [dict(metric_key="system.cpu.utilization", value=50),
                           dict(metric_key="new.arbitrary.key", value=1)]}
    response = full_client.post("/api/agent/v1/metrics", headers=agent_headers(token), json=payload)
    assert response.status_code == 200 and response.json()["stored"] == 1
    assert response.json()["errors"] and "ack" not in response.json()


def test_history_covers_full_selected_range_with_bounded_actual_points(db):
    agent_id = register_test_agent(db, "history-agent")
    store = SqliteMetricStore(db)
    now = time.time()
    start = now-86400
    samples = [dict(metric_key="system.cpu.utilization", agent_id=agent_id, ts_epoch=start+index*900, value=index%100)
               for index in range(96)]
    assert store.ingest_samples(samples).stored == 96
    history = store.query_history(metric_key="system.cpu.utilization", agent_id=agent_id, resource_name="", since_epoch=start, until_epoch=now, points=24)
    assert len(history) <= 24 and history[0]["ts_epoch"] < start+4000
    assert history[-1]["ts_epoch"] == samples[-1]["ts_epoch"]
    with pytest.raises(ValueError, match="seven days"):
        store.query_history(metric_key="system.cpu.utilization", agent_id=agent_id, resource_name="", since_epoch=start-86400*7, until_epoch=now)


def test_item_policy_updates_cadence_and_service_allowlist_without_new_release(full_client):
    agent_id, token = enroll(full_client)
    response = full_client.post("/api/admin/v1/metrics/items", headers=admin_headers(), json={"key": "system.cpu.utilization", "name": "CPU", "interval_seconds": 90})
    assert response.status_code == 200
    policy = full_client.post("/api/agent/v1/heartbeat", headers=agent_headers(token), json={}).json()
    assert next(row for row in policy["metric_items"] if row["key"] == "system.cpu.utilization")["interval_seconds"] == 90
    collector, clock, _ = fixture_collector()
    collector.update_policy(metric_items=[dict(key="system.memory.total", interval_seconds=30)], monitored_services=["nginx"])
    assert collector.due_categories() == {"memory"} and collector.services == ["ssh", "nginx"]
    collector.collect_due()
    clock["mono"] += 29
    assert collector.due_categories() == set()
    clock["mono"] += 1
    assert collector.due_categories() == {"memory"}
    clock["mono"] += 10000
    assert collector.due_categories() == {"memory"}  # one coalesced run
    collector.update_policy(monitored_services=[])
    assert collector.services == ["ssh"]
    collector.update_policy(metric_items=[])
    assert collector.due_categories() == set()


def test_native_collection_does_not_block_poll_and_wake_requests_coalesce(tmp_path):
    agent = endpoint(tmp_path)
    agent._metrics_supported = True
    entered, release = threading.Event(), threading.Event()
    agent.telemetry.due_categories = Mock(return_value={"cpu"})
    agent.telemetry.collect_due = Mock(side_effect=lambda: (entered.set(), release.wait(2), [dict(metric_key="system.cpu.utilization", value=10)])[2])
    agent.client = Mock()
    agent.client.request.return_value = {"task": None}
    agent._start_workers()
    try:
        agent._queue_due_metrics()
        assert entered.wait(1)
        for _ in range(20):
            agent._queue_due_metrics()
        agent.poll_and_execute_task()
        path = agent.client.request.call_args.args[1]
        assert path.startswith("/api/agent/v1/tasks/next?poll_id=")
        assert agent.telemetry.collect_due.call_count == 1
        assert len(agent._workers) == agent.max_workers + 5
    finally:
        release.set()
        agent.shutdown(timeout=3)


def test_byte_aware_outbox_batches_and_backpressure_preserve_entire_snapshot(tmp_path):
    spool = ep.ResultSpool(tmp_path/"batch.json", max_pending=200)
    samples = [dict(metric_key="system.cpu.core.utilization_percent", resource_type="cpu", resource_name=f"cpu{index}", value_numeric=50, ts_epoch=100) for index in range(600)]
    try:
        identifiers = spool.put_metric_batches("agent", samples, max_payload_bytes=4096)
        payloads = [json.loads(row[0]) for row in spool.db.execute("SELECT payload_json FROM metric_outbox")]
        assert len(identifiers) > 2 and sum(len(p["samples"]) for p in payloads) == 600
        assert all(1 <= len(p["samples"]) <= 500 for p in payloads)
        assert all(len(row[0].encode()) <= 4096 for row in spool.db.execute("SELECT payload_json FROM metric_outbox"))
    finally:
        spool.close()
    full = ep.ResultSpool(tmp_path/"full.json", max_pending=2)
    try:
        with pytest.raises(RuntimeError, match="spool full"):
            full.put_metric_batches("agent", samples)
        assert full.db.execute("SELECT COUNT(*) FROM metric_outbox").fetchone()[0] == 0
    finally:
        full.close()


def test_resource_disappearance_and_counter_reset_are_explicit():
    collector, clock, native = fixture_collector()
    first = collector.collect_due({"network"}, force=True)
    native.rx_override = 1
    clock["mono"] += 15
    second = collector.collect_due({"network"}, force=True)
    counter = lambda samples: next(s for s in samples if s["metric_key"] == "network.interface.rx_bytes")
    assert counter(first)["metadata"]["counter_epoch"] != counter(second)["metadata"]["counter_epoch"]
    native.network_present = False
    disappeared = collector.collect_due({"network"}, force=True)
    row = counter(disappeared)
    assert row.get("value_numeric") is None and row["metadata"]["resource_active"] is False
    native.network_present = True
    clock["mono"] += 15
    returned = collector.collect_due({"network"}, force=True)
    assert counter(returned)["metadata"]["counter_epoch"] != counter(first)["metadata"]["counter_epoch"]


def test_database_reopen_preserves_latest_metadata_success_timestamp_and_catalog(tmp_path):
    path = tmp_path/"restart.sqlite3"
    database = Database(path)
    agent_id = register_test_agent(database, "restart-agent")
    store = SqliteMetricStore(database)
    store.ingest_agent_delivery([dict(metric_key="system.cpu.utilization", value=50, ts_epoch=100)], agent_id=agent_id, delivery_id="valid")
    store.ingest_agent_delivery([dict(metric_key="system.cpu.utilization", ts_epoch=200, metadata=dict(collection_status="unavailable", reason="reset"))], agent_id=agent_id, delivery_id="missing")
    database.close()
    restored = Database(path)
    try:
        row = SqliteMetricStore(restored).query_series(agent_id=agent_id)[0]
        assert row["last_value_numeric"] is None and row["last_success_epoch"] == 100 and row["metadata"]["reason"] == "reset"
        assert all(SqliteMetricStore(restored).get_item(key) is not None for key in ENDPOINT_ITEMS)
    finally:
        restored.close()


def test_performance_missing_stale_offline_and_bounded_history(full_client, db):
    agent_id, token = enroll(full_client)
    endpoint_url = f"/api/dashboard/v1/agents/{agent_id}/performance"
    assert full_client.get(endpoint_url).status_code == 401
    assert full_client.get(endpoint_url+"?hours=169", headers=admin_headers()).status_code == 422
    assert full_client.get(endpoint_url+"?points=1001", headers=admin_headers()).status_code == 422
    assert full_client.get(endpoint_url+"?interface_resource=other-agent-interface", headers=admin_headers()).status_code == 422
    missing = full_client.get(endpoint_url, headers=admin_headers()).json()
    assert missing["freshness"] == "never_collected" and missing["summary"]["cpu_utilization_percent"] is None
    assert missing["summary_metrics"]["cpu_utilization_percent"]["status"] == "never_collected"
    now = time.time()
    store = full_client.app.state.metric_store
    store.ingest_samples([dict(metric_key="system.cpu.utilization", agent_id=agent_id, ts_epoch=now-3600, value=20)])
    stale = full_client.get(endpoint_url, headers=admin_headers()).json()
    assert stale["summary_metrics"]["cpu_utilization_percent"]["status"] == "stale"
    db._conn.execute("UPDATE endpoint_agents SET last_heartbeat_at='2000-01-01T00:00:00+00:00',last_heartbeat_epoch=0 WHERE id=?", (agent_id,))
    offline = full_client.get(endpoint_url, headers=admin_headers()).json()
    assert offline["freshness"] == "agent_offline" and offline["summary_metrics"]["cpu_utilization_percent"]["agent_offline"]


def test_performance_exposes_configured_services_before_first_observation(full_client):
    agent_id, token = enroll(full_client)
    full_client.app.state.settings.agent_monitored_services = "sshd,timesyncd"
    full_client.post("/api/agent/v1/inventory", headers=agent_headers(token),
                     json={"monitored_services": ["local.service", "sshd"]}).raise_for_status()
    path = f"/api/dashboard/v1/agents/{agent_id}/performance"
    assert full_client.get(path).status_code == 401
    result = full_client.get(path, headers=admin_headers()).json()
    assert result["configured_services"] == ["local.service", "sshd", "timesyncd"]
    assert result["services"] == []  # No invented observations or timestamps.


def test_performance_latest_refresh_skips_history_queries(full_client, monkeypatch):
    agent_id, _ = enroll(full_client)
    store = full_client.app.state.metric_store
    store.ingest_samples([dict(metric_key="system.cpu.utilization", value=42)], default_agent_id=agent_id)
    path = f"/api/dashboard/v1/agents/{agent_id}/performance"
    full = full_client.get(path, headers=admin_headers()).json()
    assert full["cpu"]["history"][-1]["utilization"] == 42
    monkeypatch.setattr(store, "query_history", lambda **kwargs: pytest.fail("latest-only poll queried chart history"))
    latest = full_client.get(path, headers=admin_headers(), params={"include_history": "false"}).json()
    assert latest["summary"] == full["summary"]
    assert latest["summary_metrics"] == full["summary_metrics"]
    assert latest["cpu"]["history"] == latest["memory"]["history"] == []
    assert latest["disk_history"] == latest["interface_history"] == []


@pytest.mark.parametrize("other_identity", [
    {"host_ip": "192.0.2.70"}, {"resource_type": "probe"},
])
def test_performance_rates_use_only_the_native_resource_series(full_client, other_identity):
    agent_id, _ = enroll(full_client)
    store = full_client.app.state.metric_store
    start = time.time() - 90
    base = dict(metric_key="network.interface.rx_bytes", agent_id=agent_id,
                resource_name="if:eth0", resource_type="interface")
    assert store.ingest_samples([
        dict(base, value=100, ts_epoch=start), dict(base, value=160, ts_epoch=start + 30),
        {**base, **other_identity, "value": 2000, "ts_epoch": start + 55},
        {**base, **other_identity, "value": 8000, "ts_epoch": start + 70},
    ]).stored == 4
    data = full_client.get(f"/api/dashboard/v1/agents/{agent_id}/performance?hours=1",
                           headers=admin_headers()).json()
    assert data["interfaces"][0]["rx_rate_bps"] == 16
    assert data["interface_history"][-1]["rx_bytes_per_sec"] == 2
    assert data["last_collected_epoch"] == start + 30
    assert len(store.query_samples(agent_id=agent_id)) == 4
