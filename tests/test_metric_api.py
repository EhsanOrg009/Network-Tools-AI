"""Authenticated telemetry contract, delivery receipts, and API limits."""

import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from tests.conftest import ADMIN_TOKEN, admin_headers, agent_headers, enroll


def batch(**changes):
    return {"delivery_id": "metrics_delivery_1", "samples": [
        {"metric_key": "system.cpu.utilization", "value": 42, "ts_epoch": 100},
    ], **changes}


def test_agent_api_converts_samples_and_binds_provenance_to_credential(full_client, db):
    agent_id, token = enroll(full_client, capabilities=("inventory", "metrics"))
    body = batch()
    body["samples"][0].update(agent_id="unregistered", host_ip="203.0.113.1", source="server_icmp")
    response = full_client.post("/api/agent/v1/metrics", headers=agent_headers(token), json=body)
    assert response.status_code == 200, response.text
    assert response.json()["stored"] == 1
    assert response.json()["ack"] == {"status": "stored", "agent_id": agent_id, "delivery_id": body["delivery_id"]}
    history = full_client.get("/api/admin/v1/metrics/samples", headers=admin_headers()).json()["items"]
    assert len(history) == 1
    assert history[0]["agent_id"] == agent_id and history[0]["host_ip"] is None
    assert history[0]["source"] == "agent" and history[0]["value_numeric"] == 42
    assert db._conn.execute("PRAGMA foreign_key_check").fetchall() == []


def test_delivery_retries_after_lost_ack_are_idempotent_and_content_bound(full_client, db):
    _, token = enroll(full_client)
    headers = agent_headers(token)
    first = full_client.post("/api/agent/v1/metrics", headers=headers, json=batch())
    assert first.status_code == 200
    retry = full_client.post("/api/agent/v1/metrics", headers=headers, json=batch())
    assert retry.status_code == 200 and retry.json()["duplicate"] is True
    assert retry.json()["ack"] == first.json()["ack"]
    changed = batch()
    changed["samples"][0]["value"] = 99
    assert full_client.post("/api/agent/v1/metrics", headers=headers, json=changed).status_code == 409
    assert db._conn.execute("SELECT COUNT(*) FROM metric_samples").fetchone()[0] == 1
    assert db._conn.execute("SELECT COUNT(*) FROM metric_delivery_receipts").fetchone()[0] == 1


def test_concurrent_delivery_creates_one_receipt_and_one_sample(full_client, db):
    _, token = enroll(full_client)
    def submit(_):
        return full_client.post("/api/agent/v1/metrics", headers=agent_headers(token), json=batch())
    with ThreadPoolExecutor(max_workers=4) as pool:
        responses = list(pool.map(submit, range(8)))
    assert all(response.status_code == 200 for response in responses)
    assert sum(not response.json()["duplicate"] for response in responses) == 1
    assert db._conn.execute("SELECT COUNT(*) FROM metric_samples").fetchone()[0] == 1


def test_keyed_invalid_batch_rolls_back_valid_samples_and_has_no_ack(full_client, db):
    _, token = enroll(full_client)
    body = batch()
    body["samples"].append({"metric_key": "custom.invalid", "value": "not-numeric"})
    response = full_client.post("/api/agent/v1/metrics", headers=agent_headers(token), json=body)
    assert response.status_code == 422, response.text
    for table in ("metric_samples", "metric_series", "metric_delivery_receipts"):
        assert db._conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0
    assert db._conn.execute("SELECT 1 FROM metric_items WHERE key='custom.invalid'").fetchone() is None


@pytest.mark.parametrize("credential", [None, "invalid", ADMIN_TOKEN])
def test_agent_metric_ingestion_requires_an_enrolled_agent(full_client, credential):
    response = full_client.post("/api/agent/v1/metrics", headers=agent_headers(credential) if credential else {}, json=batch())
    assert response.status_code == 401


def test_revoked_agent_cannot_ingest_or_replay_receipts(full_client, db):
    agent_id, token = enroll(full_client)
    assert full_client.post("/api/agent/v1/metrics", headers=agent_headers(token), json=batch()).status_code == 200
    revoked = full_client.post(f"/api/admin/v1/agents/{agent_id}/revoke", headers=admin_headers())
    assert revoked.status_code == 200, revoked.text
    assert db.get_agent(agent_id)["status"] == "revoked"
    # Administrative revocation rotates the hash too: the old credential is
    # invalid (401) before the revoked-state check could return 403.
    assert full_client.post("/api/agent/v1/metrics", headers=agent_headers(token), json=batch()).status_code == 401
    assert db._conn.execute("SELECT COUNT(*) FROM metric_samples").fetchone()[0] == 1


def test_admin_server_samples_preserve_nullable_agent_and_host_identity(full_client):
    response = full_client.post("/api/admin/v1/metrics/samples", headers=admin_headers(), json={"samples": [
        {"metric_key": "network.icmp.latency_ms", "host_ip": "192.0.2.1", "value_numeric": 3, "source": "server_icmp"},
    ]})
    assert response.status_code == 200 and response.json()["stored"] == 1
    sample = full_client.get("/api/admin/v1/metrics/samples?host_ip=192.0.2.1", headers=admin_headers()).json()["items"][0]
    assert sample["agent_id"] is None and sample["host_ip"] == "192.0.2.1"


def test_catalog_partial_update_preserves_history_type_unit_and_admin_provenance(full_client):
    sample = full_client.post("/api/admin/v1/metrics/samples", headers=admin_headers(), json={"samples": [
        {"metric_key": "system.cpu.utilization", "value": 5},
    ]})
    assert sample.status_code == 200 and sample.json()["stored"] == 1
    updated = full_client.post("/api/admin/v1/metrics/items", headers=admin_headers(), json={
        "key": "system.cpu.utilization", "name": "CPU", "interval_seconds": 20,
    })
    assert updated.status_code == 200, updated.text
    assert updated.json()["unit"] == "percent" and updated.json()["interval_seconds"] == 20
    history = full_client.get("/api/admin/v1/metrics/samples", headers=admin_headers()).json()["items"]
    assert history[0]["source"] == "admin"


def test_metric_payload_limit_applies_before_parsing(full_client):
    _, token = enroll(full_client)
    body = {"samples": [], "padding": "x" * (256 * 1024)}
    assert full_client.post("/api/agent/v1/metrics", headers=agent_headers(token), json=body).status_code == 413
    assert full_client.post("/api/admin/v1/metrics/samples", headers=admin_headers(), json=body).status_code == 413


@pytest.mark.parametrize("sample", [
    {"metric_key": "system.cpu.utilization", "timestamp": "invalid", "value": 10},
    {"metric_key": "system.cpu.utilization", "value": float("nan")},
    {"metric_key": "system.cpu.utilization", "value_numeric": float("nan")},
    {"metric_key": "system.cpu.utilization", "value": 10, "ts_epoch": float("nan")},
    {"metric_key": "system.cpu.utilization", "value": 10, "metadata": {"large": "x" * 16384}},
])
def test_invalid_values_are_rejected_without_storage(full_client, db, sample):
    _, token = enroll(full_client)
    response = full_client.post("/api/agent/v1/metrics", headers={**agent_headers(token), "Content-Type": "application/json"},
                                content=json.dumps(batch(samples=[sample])))
    assert response.status_code == 422, response.text
    assert db._conn.execute("SELECT COUNT(*) FROM metric_samples").fetchone()[0] == 0


def test_heartbeat_advertises_telemetry_and_server_can_disable_it(full_client):
    _, token = enroll(full_client)
    headers = agent_headers(token)
    heartbeat = full_client.post("/api/agent/v1/heartbeat", headers=headers, json={"claimed_ips": []}).json()
    assert heartbeat["metrics_enabled"] is True and heartbeat["metrics_interval_seconds"] == 60
    full_client.app.state.settings.agent_metrics_enabled = False
    assert full_client.post("/api/agent/v1/metrics", headers=headers, json=batch()).status_code == 409


def test_schedule_api_uses_shared_jobs_and_audits_manual_dispatch(full_client, db):
    response = full_client.post("/api/admin/v1/monitoring/schedules", headers=admin_headers(), json={
        "name": "synthetic test", "target_type": "synthetic", "target_id": "test",
        "metric_keys": ["system.cpu.utilization"],
    })
    assert response.status_code == 200, response.text
    sid = response.json()["id"]
    dispatched = full_client.post(f"/api/admin/v1/monitoring/schedules/{sid}/run", headers=admin_headers())
    assert dispatched.status_code == 200, dispatched.text
    assert dispatched.json()["dispatched"] is True
    full_client.app.state.jobs._queue.join()
    current = full_client.app.state.scheduler.get_schedule(sid)
    assert current["last_run_status"] == "ok"
    assert full_client.app.state.jobs.get(current["last_job_id"])["status"] == "completed"
    assert db.list_audit(action="monitoring.schedule.run")[1] == 1
    assert full_client.app.state.scheduler.stop(2)
    assert full_client.app.state.jobs.shutdown()
