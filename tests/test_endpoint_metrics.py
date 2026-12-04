"""Telemetry reuses the existing private outbox without changing task delivery."""

import json
from unittest.mock import Mock

import pytest

import endpoint_agent as endpoint_module
from endpoint_agent import ApiError, ResultSpool
from tests.conftest import agent_headers, enroll
from tests.test_endpoint_result_spool import endpoint


def test_metric_collection_reuses_inventory_and_interface_counters(monkeypatch):
    monkeypatch.setattr(endpoint_module, "IS_WINDOWS", True)
    monkeypatch.setattr(endpoint_module, "collect_optional_stats", lambda: {
        "cpu_percent": None, "memory": {"total_kb": 1000, "available_kb": 400, "used_percent": 60},
    })
    monkeypatch.setattr(endpoint_module, "collect_interface_counters", lambda: ([
        {"interface": "eth0", "rx_bytes": 10, "tx_bytes": 20, "errors": 3, "drops": 4},
        {"interface": "eth1", "rx_bytes": 30, "tx_bytes": 40},
    ], []))
    samples = endpoint_module.collect_system_metrics()
    memory = {sample["metric_key"]: sample["value_numeric"] for sample in samples if sample["resource_type"] == "host"}
    assert memory == {"system.memory.total": 1024000, "system.memory.available": 409600, "system.memory.used_percent": 60}
    assert not any(sample["metric_key"] == "system.cpu.utilization" for sample in samples)
    interfaces = [sample for sample in samples if sample["metric_key"] == "network.interface.rx_bytes"]
    assert {(sample["resource_name"], sample["value_numeric"]) for sample in interfaces} == {("eth0", 10), ("eth1", 30)}
    assert len({sample["ts_epoch"] for sample in samples}) == 1


def test_unavailable_collectors_do_not_fabricate_metrics(monkeypatch):
    monkeypatch.setattr(endpoint_module, "IS_WINDOWS", True)
    monkeypatch.setattr(endpoint_module, "collect_optional_stats", lambda: {"cpu_percent": None, "memory": None})
    monkeypatch.setattr(endpoint_module, "collect_interface_counters", lambda: ([], ["unavailable"]))
    assert endpoint_module.collect_system_metrics() == []


def test_metric_outbox_survives_restart_and_requires_identity_bound_ack(tmp_path):
    path = tmp_path / "state.json"
    spool = ResultSpool(path)
    delivery_id = spool.put_metrics("agent-test", [{"metric_key": "system.cpu.load", "value": 1}])
    row = spool.due_metrics("agent-test")[0]
    original = row["payload_json"]
    assert json.loads(original)["samples"][0]["ts_epoch"] > 0
    spool.failed_metrics_delivery(delivery_id, "offline")
    spool.close()
    restored = ResultSpool(path)
    try:
        with restored.db:
            restored.db.execute("UPDATE metric_outbox SET next_retry_epoch=0, created_epoch=0")
        pending = restored.due_metrics("agent-test")[0]
        assert pending["payload_json"] == original and pending["retry_count"] == 1
        assert restored.due_metrics("another-agent") == []
        assert not restored.acknowledge_metrics(pending, {"ack": {"status": "stored", "agent_id": "another-agent", "delivery_id": delivery_id}})
        assert len(restored.due_metrics("agent-test")) == 1
        assert restored.acknowledge_metrics(pending, {"ack": {"status": "stored", "agent_id": "agent-test", "delivery_id": delivery_id}})
        assert restored.due_metrics("agent-test") == []
    finally:
        restored.close()


def test_telemetry_backpressure_reserves_task_capacity_and_never_evicts_pending(tmp_path):
    spool = ResultSpool(tmp_path / "state.json", max_pending=2)
    try:
        spool.put_metrics("agent-test", [{"metric_key": "system.cpu.load", "value": 1}])
        assert not spool.has_metrics_capacity() and spool.has_capacity()
        with pytest.raises(RuntimeError, match="spool full"):
            spool.put_metrics("agent-test", [{"metric_key": "system.cpu.load", "value": 2}])
        assert spool.begin("task-1", "agent-test")
        spool.put("task-1", "agent-test", {"ok": True, "result": {"evidence": "kept"}})
        assert len(spool.due_metrics("agent-test")) == 1 and len(spool.due("agent-test")) == 1
        assert not spool.has_capacity()
    finally:
        spool.close()


def test_agent_buffers_offline_on_advertised_cadence(tmp_path, monkeypatch):
    agent = endpoint(tmp_path)
    agent._metrics_supported = True
    collector = Mock(return_value=[{"metric_key": "system.cpu.load", "value": 1, "ts_epoch": 123}])
    monkeypatch.setattr(endpoint_module, "collect_system_metrics", collector)
    agent.client = Mock()
    agent.client.request.side_effect = ApiError(0, "offline")
    try:
        agent._queue_due_metrics()
        agent._queue_due_metrics()
        assert collector.call_count == 1
        agent.client.request.assert_not_called()
        agent.deliver_results()
        row = agent.spool.db.execute("SELECT * FROM metric_outbox").fetchone()
        assert row["retry_count"] == 1 and json.loads(row["payload_json"])["samples"][0]["ts_epoch"] == 123
    finally:
        agent.spool.close()


def test_old_server_advertisement_and_local_opt_out_preserve_compatibility(tmp_path, monkeypatch):
    agent = endpoint(tmp_path)
    collector = Mock(return_value=[])
    monkeypatch.setattr(endpoint_module, "collect_system_metrics", collector)
    agent._metrics_supported = False
    agent._queue_due_metrics()
    agent._metrics_supported = True
    agent.enable_metrics = False
    agent._queue_due_metrics()
    collector.assert_not_called()
    assert "metrics" not in agent.capabilities()


def test_server_store_and_lost_response_are_recovered_after_sample_retention(full_client, db, tmp_path):
    agent_id, token = enroll(full_client)
    agent = endpoint(tmp_path)
    agent.state.data.update(agent_id=agent_id, agent_token=token)
    agent.state.save()
    lost_response = True
    def transport(method, path, payload=None, **kwargs):
        nonlocal lost_response
        response = full_client.request(method, path, headers=agent_headers(token), json=payload)
        assert response.status_code == 200, response.text
        if lost_response:
            lost_response = False
            raise ApiError(0, "connection closed after server commit")
        assert response.json()["duplicate"] is True
        return response.json()
    agent.client = Mock()
    agent.client.request.side_effect = transport
    agent.push_metrics([{"metric_key": "system.cpu.utilization", "value": 10, "ts_epoch": 100}])
    agent.deliver_results()
    assert db._conn.execute("SELECT COUNT(*) FROM metric_samples").fetchone()[0] == 1
    original = agent.spool.db.execute("SELECT payload_json FROM metric_outbox").fetchone()[0]
    agent.spool.close()
    from netagent.services.endpoint_history import materialize

    materialize(db, full_client.app.state.settings, 1_000)
    assert db.purge_metric_samples(keep_days=30) == 1
    restored = endpoint_module.EndpointAgent(endpoint_module.build_parser().parse_args([
        "run", "--state-file", str(agent.state.path),
    ]))
    restored.client = Mock()
    restored.client.request.side_effect = transport
    spool = restored._ensure_spool()
    try:
        with spool.db:
            spool.db.execute("UPDATE metric_outbox SET next_retry_epoch=0")
        assert spool.due_metrics(agent_id)[0]["payload_json"] == original
        restored.deliver_results()
        assert spool.due_metrics(agent_id) == []
        assert db._conn.execute("SELECT COUNT(*) FROM metric_samples").fetchone()[0] == 0
        assert db._conn.execute("SELECT COUNT(*) FROM metric_delivery_receipts").fetchone()[0] == 1
        assert db._conn.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        spool.close()


def test_metric_outbox_rejects_oversized_batches_without_truncation(tmp_path):
    spool = ResultSpool(tmp_path / "state.json")
    try:
        with pytest.raises(ValueError, match="1..500"):
            spool.put_metrics("agent-test", [{"metric_key": "system.cpu.load", "value": 1}] * 501)
        with pytest.raises(ValueError, match="payload limit"):
            spool.put_metrics("agent-test", [{"metric_key": "system.service.status", "value": "x" * 2000}], max_payload_bytes=1024)
        assert spool.due_metrics("agent-test") == []
    finally:
        spool.close()
