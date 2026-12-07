from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from netagent.agent.llm_client import LLMBusy, LLMStructuredUnsupported, LLMTruncated
from netagent.database import AnalysisQueueFull, Database
from netagent.services import endpoint_analysis
from netagent.services.endpoint_anomalies import findings
from netagent.services.endpoint_evidence import collect, prepare
from netagent.services.endpoint_history import housekeeping, materialize, read_window
from netagent.services.intelligence import queries
from netagent.services.intelligence.policy import Policy
from netagent.services.metric_store import SqliteMetricStore
from tests.conftest import ADMIN_TOKEN, admin_headers, enroll, register_test_agent

CPU = "system.cpu.utilization"
RAM = "system.memory.used_percent"
RX = "network.interface.rx_bytes"


def series(store, agent_id, key=CPU):
    return next(row["id"] for row in store.query_series(agent_id=agent_id) if row["metric_key"] == key)


def metric(key, epoch, value, *, resource_type="host", resource_name="", **metadata):
    return {"metric_key": key, "resource_type": resource_type, "resource_name": resource_name,
            "ts_epoch": epoch, "value": value, "metadata": metadata}


def store_samples(db, agent, samples):
    assert SqliteMetricStore(db).ingest_samples(samples, default_agent_id=agent).stored == len(samples)


def test_rollups_keep_peak_and_missing_counts_before_retention(tmp_path, settings):
    now = int(time.time() // 3600) * 3600 + 300
    hour = (now // 3600) * 3600 - 10 * 86400
    path = tmp_path / "rollup.sqlite"
    with_db = Database(path)
    agent = register_test_agent(with_db, "rollup")
    store_samples(with_db, agent, [metric(CPU, hour + i, value, collection_status="available" if value is not None else "unavailable")
                                    for i, value in enumerate([0, 99, None, 40], 10)])
    assert with_db.purge_metric_samples(8) == 0
    assert materialize(with_db, settings, now) == 4
    sid = series(SqliteMetricStore(with_db), agent)
    with_db.close()
    reopened = Database(path)
    try:
        assert materialize(reopened, settings, now) == 0
        housekeeping(reopened, settings, now)
        assert SqliteMetricStore(reopened).query_samples(agent_id=agent) == []
        buckets, capped = read_window(reopened, sid, hour, hour + 3600)
        assert not capped
        assert len(buckets) == 1
        epoch, bucket = buckets[0]
        assert epoch == hour
        assert bucket["samples"] == 4 and bucket["count"] == 3
        assert bucket["maximum"] == 99 and bucket["minimum"] == 0 and bucket["peak_at"] == hour + 11
        assert bucket["total"] == 139 and bucket["histogram"][19] == 1
        store_samples(reopened, agent, [metric(CPU, hour + 30, 100)])
        assert materialize(reopened, settings, now) == 1
        buckets, _ = read_window(reopened, sid, hour, hour + 3600)
        assert buckets[0][1]["maximum"] == 100 and buckets[0][1]["count"] == 4
        housekeeping(reopened, settings, now + 100 * 86400)
        assert read_window(reopened, sid, hour, hour + 3600)[0] == []
    finally:
        reopened.close()


def test_delivery_retry_cross_agent_and_bounded_batches(db, settings):
    one = register_test_agent(db, "first")
    two = register_test_agent(db, "second")
    store = SqliteMetricStore(db)
    now = time.time()
    samples = [metric(CPU, now - 30 + index, index) for index in range(25)]
    with ThreadPoolExecutor(4) as executor:
        outcomes = list(executor.map(lambda owner: store.ingest_agent_delivery(samples, agent_id=owner,
                                            delivery_id="same-for-agents"), [one, one, two, two]))
    assert [row["duplicate"] for row in outcomes].count(True) == 2
    settings.endpoint_history_batch = 32
    assert materialize(db, settings, now) == 32
    assert materialize(db, settings, now) == 18
    assert materialize(db, settings, now) == 0
    for agent in (one, two):
        rows, capped = read_window(db, series(store, agent), now - 60, now)
        assert len(rows) == 25 and not capped
        assert max(row["maximum"] for _, row in rows) == 24


def test_counter_rollups_preserve_resets_and_ignore_out_of_order_rate(db, settings):
    agent = register_test_agent(db, "counter")
    hour = int(time.time() // 3600) * 3600 - 12 * 86400
    observations = [(15, 0, "boot-a"), (45, 180, "boot-a"), (75, 15, "boot-b"),
                    (105, 375, "boot-b"), (55, 1, "boot-a")]
    store_samples(db, agent, [metric(RX, hour + at, value, resource_type="interface", resource_name="eth0",
                                    monotonic_seconds=at, counter_epoch=boot, counter_value_decimal=str(value))
                              for at, value, boot in observations])
    materialize(db, settings, time.time())
    buckets, _ = read_window(db, series(SqliteMetricStore(db), agent, RX), hour, hour + 3600)
    result = buckets[0][1]
    assert result["samples"] == 5 and result["count"] == 2
    assert result["minimum"] == 6 and result["maximum"] == 12 and result["peak_at"] == hour + 105


def test_persistent_threshold_grouping_and_recovery(db, settings):
    now = time.time()
    one = register_test_agent(db, "pressure")
    two = register_test_agent(db, "other")
    db.intel.configure("shadow", Policy(correlation_enabled=True), 0, "tester")
    start = now - 400
    for agent, key in ((one, CPU), (one, RAM), (two, CPU)):
        store_samples(db, agent, [metric(key, start + 30 * i, value) for i, value in enumerate([91, 0, 92, 95, 100, 99])])
    materialize(db, settings, now)
    with db.read_connection() as sql:
        episodes = findings(sql, one, start - 1, now, 10)
        other = findings(sql, two, start - 1, now, 10)[0]
    assert len(episodes) == 2
    incident = episodes[0]["incident_id"]
    assert {row["incident_id"] for row in episodes} == {incident}
    assert other["incident_id"] != incident
    assert all(row["first_at"] == pytest.approx(start + 60) and row["observations"] == 4 for row in episodes)
    detail = queries.detail(db.intel, incident)
    assert detail["status"] == "OPEN" and len(detail["evidence"]["metrics"]) == 2
    assert all(row["agent_id"] == one for row in detail["evidence"]["metrics"])
    assert endpoint_analysis.list_jobs(db, one, 10, 0)[0] == []

    for key in (CPU, RAM):
        store_samples(db, one, [metric(key, start + 200, 20), metric(key, start + 230, None),
                                metric(key, start + 260, 25)])
    materialize(db, settings, now)
    assert queries.detail(db.intel, incident)["status"] == "OPEN"
    for key in (CPU, RAM):
        store_samples(db, one, [metric(key, start + 290, 20)])
    materialize(db, settings, now)
    assert queries.detail(db.intel, incident)["status"] == "RECOVERED"
    assert queries.page(db.intel, incident, "lifecycle", 10, 0)["items"][0]["reason"] == "metric_recovered"

    store_samples(db, one, [metric(CPU, start + offset, 100) for offset in (310, 340, 370)])
    materialize(db, settings, now)
    reopened = queries.detail(db.intel, incident)
    assert reopened["status"] == "OPEN" and reopened["reopen_count"] == 1


def test_throughput_baseline_and_service_transitions(db, settings):
    now = time.time()
    agent = register_test_agent(db, "baseline")
    total = 0
    for index, per_sec in enumerate([10_000] * 14 + [1_000_000] * 3 + [10_000, 10_000]):
        epoch = now - 700 + index * 30
        total += per_sec * 30
        store_samples(db, agent, [metric(RX, epoch, total, resource_type="interface", resource_name="lan")])
    store_samples(db, agent, [metric("system.service.status", now - 500 + 30 * i, value,
        resource_type="service", resource_name="monitored")
        for i, value in enumerate(["STOPPED", "STOPPED", "STOPPED", "RUNNING", "STOPPED", "STOPPED", "STOPPED"])])
    materialize(db, settings, now)
    with db.read_connection() as sql:
        rows = findings(sql, agent, now - 1000, now, 10)
    assert {row["reason"] for row in rows} == {"throughput_above_baseline", "state_transition"}
    traffic = next(row for row in rows if row["metric_key"] == RX)
    assert traffic["status"] == "RECOVERED" and traffic["baseline"] == pytest.approx(10_000)
    assert traffic["peak_value"] == pytest.approx(1_000_000)
    assert next(row for row in rows if row["reason"] == "state_transition")["incident_id"] is None


def test_enforced_mode_admits_one_critical_analysis_per_incident(db, settings):
    agent = register_test_agent(db, "automatic")
    settings.llm_enabled = settings.ai_analysis_enabled = settings.endpoint_auto_analysis_enabled = True
    db.set_security_ai_auto(True, actor="tester")
    db.intel.configure("enforced", Policy(correlation_enabled=True), 0, "tester")
    now = time.time()
    store_samples(db, agent, [metric(CPU, now - 5 - 50 * i, 100) for i in reversed(range(5))])
    assert materialize(db, settings, now) == 5
    rows, _ = endpoint_analysis.list_jobs(db, agent, 10, 0)
    assert len(rows) == 1 and rows[0]["origin"] == "automatic" and rows[0]["incident_id"]
    db.set_security_ai_auto(False, actor="tester")
    assert not endpoint_analysis.process_one(db, settings, object())


class Model:
    model = "test-health"
    last_usage = SimpleNamespace(prompt_tokens=120, completion_tokens=100, total_tokens=220)

    def __init__(self, invalid=False):
        self.calls = 0
        self.invalid = invalid

    def close(self):
        pass

    def chat(self, messages):
        self.calls += 1
        evidence = json.loads(messages[1]["content"])
        start, end = evidence["requested_interval"]
        row = next(ref for ref in evidence["evidence"] if ref.get("key") == CPU)
        assert row["summary"]["maximum"] == 96
        ref = "metric:0" if self.invalid else row["ref"]
        return json.dumps({"health": "warning", "summary": "Repeated CPU pressure",
            "findings": [{"title": "CPU pressure", "category": "cpu", "kind": "observation", "severity": "warning",
                          "description": "Peak exceeded the normal range", "evidence": [ref], "start": start,
                          "end": end, "confidence": "high", "possible_causes": ["Workload"],
                          "next_steps": ["Review resource scheduling"], "needs_more_data": True}],
            "correlations": [],
            "recommendations": [{"title": "Review workload", "priority": "warning", "description": "Repeated high CPU",
                                 "suggested_action": "Review the workload schedule", "impact": "May identify contention",
                                 "confidence": "high", "evidence": [ref]}]})


def create_job(db, settings, agent, now, *, duration=3600, key=None):
    return endpoint_analysis.admit_manual(db, settings, agent, "tester", key or str(uuid4()),
                                          None, now - duration, now, now)


def test_evidence_filters_time_and_limits_context_with_peaks(db, settings):
    agent = register_test_agent(db, "evidence")
    other = register_test_agent(db, "foreign")
    now = time.time()
    store_samples(db, agent, [metric(CPU, now - 4000, 100), metric(CPU, now - 120, 96), metric(CPU, now - 60, 0)])
    store_samples(db, other, [metric(CPU, now - 90, 99)])
    db.store_inventory(agent, {"hostname": "Bearer never-send-me", "platform": {"os_name": "fake"}})
    job_id = create_job(db, settings, agent, now)
    job = endpoint_analysis.get(db, agent, job_id)
    job["agent_status"] = "active"
    evidence = collect(db, job, settings.agent_heartbeat_timeout_seconds)
    assert "never-send-me" not in json.dumps(evidence)
    point = next(row for row in evidence["evidence"] if row.get("key") == CPU)
    assert point["summary"]["maximum"] == 96 and point["summary"]["count"] == 2
    for index in range(50):
        evidence["evidence"].append({"ref": f"state:{index}", "type": "state", "text": "x" * 500})
    messages, snapshot = prepare(evidence, 3200)
    assert sum(len(item["content"].encode()) for item in messages) <= 3200
    assert snapshot["omitted_evidence_rows"] > 0
    assert point["ref"] in {row["ref"] for row in snapshot["evidence"]}
    with pytest.raises(ValueError):
        prepare(evidence, 500)


def test_analysis_retries_then_persists_or_rejects_invalid_references(db, settings):
    agent = register_test_agent(db, "analysis")
    now = time.time()
    store_samples(db, agent, [metric(CPU, now - 120, 96)])
    job_id = create_job(db, settings, agent, now)
    settings.endpoint_analysis_max_pending = 1
    with pytest.raises(AnalysisQueueFull):
        create_job(db, settings, agent, now, duration=7200)

    class Busy(Model):
        def chat(self, messages):
            raise LLMBusy("provider temporarily busy")

    assert endpoint_analysis.process_one(db, settings, Busy())
    first = endpoint_analysis.get(db, agent, job_id)
    assert first["status"] == "PENDING" and first["attempts"] == 1 and first["error"]
    assert not endpoint_analysis.process_one(db, settings, Model())
    with db.transaction():
        db._conn.execute("UPDATE endpoint_analyses SET next_attempt=0 WHERE id=?", (job_id,))
    fake = Model()
    assert endpoint_analysis.process_one(db, settings, fake)
    successful = endpoint_analysis.get(db, agent, job_id)
    assert successful["status"] == "COMPLETED" and successful["usage"]["prompt_tokens"] == 120
    proposals = db.list_ai_actions(kind="endpoint_recommendation")
    assert len(proposals) == 1 and proposals[0]["target"]["analysis_id"] == job_id
    assert proposals[0]["target"]["evidence"] == successful["report"]["recommendations"][0]["evidence"]

    invalid = create_job(db, settings, agent, now)
    assert endpoint_analysis.process_one(db, settings, Model(invalid=True))
    assert endpoint_analysis.get(db, agent, invalid)["status"] == "FAILED"
    assert len(db.list_ai_actions()) == 1


@pytest.mark.parametrize("structured", [False, True])
def test_endpoint_worker_passes_configured_report_format(db, settings, monkeypatch, structured):
    agent = register_test_agent(db, "structured")
    now = time.time()
    store_samples(db, agent, [metric(CPU, now - 60, 96)])
    job_id = create_job(db, settings, agent, now)
    settings.llm_structured_outputs = structured
    requests = []

    def chat(llm, messages, *, trace, max_tokens, response_format):
        requests.append(response_format)
        return llm.chat(messages)

    monkeypatch.setattr(endpoint_analysis, "traced_chat", chat)
    assert endpoint_analysis.process_one(db, settings, Model())
    assert len(requests) == 1
    if structured:
        schema = requests[0]["json_schema"]
        assert schema["strict"] and schema["name"] == "endpoint_health"
        assert set(schema["schema"]["required"]) == {"health", "summary", "findings", "correlations", "recommendations"}
    else:
        assert requests[0] is None
    assert endpoint_analysis.get(db, agent, job_id)["status"] == "COMPLETED"


@pytest.mark.parametrize(("exception", "message"), [
    (LLMTruncated, "سقف توکن خروجی"),
    (LLMStructuredUnsupported, "قالب ساختارمند"),
])
def test_endpoint_worker_explains_provider_output_failures(db, settings, exception, message):
    agent = register_test_agent(db, "provider-error")
    now = time.time()
    store_samples(db, agent, [metric(CPU, now - 60, 96)])
    job_id = create_job(db, settings, agent, now)

    class Provider(Model):
        def chat(self, messages):
            raise exception("synthetic provider failure")

    assert endpoint_analysis.process_one(db, settings, Provider())
    job = endpoint_analysis.get(db, agent, job_id)
    assert job["status"] == "FAILED" and message in job["error"] and job["report"] is None
    assert db.list_ai_actions(kind="endpoint_recommendation") == []


def test_expired_claim_reassigns_before_dispatch_and_fences_stale_completion(db, settings):
    agent = register_test_agent(db, "retry")
    now = time.time()
    job_id = create_job(db, settings, agent, now)
    claim = endpoint_analysis._claim(db, settings, now)
    assert claim["id"] == job_id
    resumed = endpoint_analysis._claim(db, settings, now + settings.llm_timeout_seconds * 2 + 121)
    assert resumed["id"] == job_id and resumed["attempts"] == 2
    assert not endpoint_analysis._save(db, claim, status="FAILED")
    assert endpoint_analysis._save(db, resumed, status="ANALYZING")
    assert endpoint_analysis._claim(db, settings, now + settings.llm_timeout_seconds * 4 + 242) is None
    assert endpoint_analysis.get(db, agent, job_id)["status"] == "FAILED"


def test_insufficient_data_produces_unknown_without_a_model_call(db, settings):
    agent = register_test_agent(db, "no-telemetry")
    job_id = create_job(db, settings, agent, time.time())
    fake = Model()
    assert endpoint_analysis.process_one(db, settings, fake)
    details = endpoint_analysis.get(db, agent, job_id)
    assert details["health"] == "unknown" and fake.calls == 0
    assert details["evidence"]["security_scope"] and details["report"]["findings"] == []


def test_real_background_worker_and_actions_api(settings, monkeypatch):
    from netagent import main

    fake = Model()
    monkeypatch.setattr(main, "LLMClient", lambda _: fake)
    settings.llm_enabled = settings.ai_analysis_enabled = True
    settings.admin_api_token = ADMIN_TOKEN
    settings.ai_analysis_poll_seconds = 0.05
    app = main.create_app(settings, start_monitor=False)
    with TestClient(app) as client:
        db = app.state.db
        agent, credential = enroll(client)
        other = register_test_agent(db, "other-agent")
        now = time.time()
        store_samples(db, agent, [metric(CPU, now - 60, 96)])
        route = f"/api/admin/v1/agents/{agent}/analyses"
        body = {"hours": 1, "request_key": str(uuid4())}
        assert client.post(route, json=body, headers={"Authorization": f"Bearer {credential}"}).status_code in (401, 403)
        assert client.post(route, headers=admin_headers(), json={**body, "start_epoch": 1}).status_code == 422
        response = client.post(route, json=body, headers=admin_headers())
        assert response.status_code == 202
        job_id = response.json()["id"]
        assert client.post(route, json=body, headers=admin_headers()).json()["id"] == job_id
        assert client.get(f"/api/admin/v1/agents/{other}/analyses/{job_id}", headers=admin_headers()).status_code == 404
        for _ in range(80):
            detail = client.get(f"{route}/{job_id}", headers=admin_headers()).json()
            if detail["status"] == "COMPLETED":
                break
            time.sleep(0.05)
        assert detail["status"] == "COMPLETED", detail
        history = client.get(route, headers=admin_headers()).json()
        assert history["mode"] == "disabled" and history["worker_enabled"]
        assert history["items"][0]["summary"] == detail["report"]["summary"]
        assert history["items"][0]["first_finding"] == detail["report"]["findings"][0]["title"]
        assert "report" not in history["items"][0] and "evidence" not in history["items"][0]
        assert client.get(f"/api/admin/v1/agents/{other}/analyses", headers=admin_headers()).json()["items"] == []
        actions = "/api/admin/v1/ai-actions"
        response = client.get(actions + "?kind=endpoint_recommendation&status=OBSERVED&limit=1", headers=admin_headers()).json()
        assert not response["has_more"]
        recommendation = response["items"][0]
        assert recommendation["target"]["agent_id"] == agent
        assert client.post(f"{actions}/{recommendation['action_id']}/approve").status_code == 401
        approve = client.post(f"{actions}/{recommendation['action_id']}/approve", headers=admin_headers())
        assert approve.status_code == 200 and approve.json()["status"] == "APPROVED"
        assert approve.json()["target"]["execution"] == "manual"
        assert "result" not in approve.json()

        second = create_job(db, settings, agent, time.time())
        for _ in range(80):
            if endpoint_analysis.get(db, agent, second)["status"] == "COMPLETED":
                break
            time.sleep(0.05)
        actions_page = client.get(actions + "?limit=1", headers=admin_headers()).json()
        assert actions_page["has_more"]
        action_id = actions_page["items"][0]["action_id"]
        rejected = client.post(f"{actions}/{action_id}/reject", headers=admin_headers())
        assert rejected.status_code == 200 and rejected.json()["status"] == "REJECTED"
        assert len(client.get(actions + "?offset=1&limit=1", headers=admin_headers()).json()["items"]) == 1
        assert fake.calls == 2


def test_manual_analysis_reports_worker_and_model_availability(full_client, db, monkeypatch):
    agent = register_test_agent(db, "worker-status")
    route = f"/api/admin/v1/agents/{agent}/analyses"
    body = {"hours": 24, "request_key": str(uuid4())}
    assert full_client.get(route).status_code == 401
    disabled = full_client.get(route, headers=admin_headers()).json()
    assert disabled["worker_enabled"] is False and disabled["worker_unavailable_reason"]
    assert full_client.post(route, headers=admin_headers(), json=body).status_code == 503

    cached = {"ok": False, "detail": "model_not_found"}
    probe = SimpleNamespace(last_connection_status=lambda: cached,
                            connection_status=lambda: pytest.fail("a cached observation requires no provider call"))
    monkeypatch.setattr(full_client.app.state, "ai_worker", object())
    monkeypatch.setattr(full_client.app.state, "llm", probe)
    unavailable = full_client.get(route, headers=admin_headers()).json()
    assert unavailable["worker_enabled"] is True and "پیدا نشد" in unavailable["worker_unavailable_reason"]
    assert full_client.post(route, headers=admin_headers(), json=body).status_code == 503
    assert endpoint_analysis.list_jobs(db, agent, 15, 0)[0] == []

    cached.update(ok=True, detail="ready")
    assert full_client.post(route, headers=admin_headers(), json=body).status_code == 202


def test_heartbeat_gap_timeline_is_owned_and_range_filtered(full_client, db):
    agent, token = enroll(full_client)
    url = "/api/agent/v1/heartbeat"
    headers = {"Authorization": f"Bearer {token}"}
    assert full_client.post(url, json={}, headers=headers).status_code == 200
    now = time.time()
    with db.transaction():
        db._conn.execute("UPDATE endpoint_agents SET last_heartbeat_epoch=? WHERE id=?", (now - 400, agent))
    assert full_client.post(url, json={}, headers=headers).status_code == 200
    job = {"id": "fixture", "agent_id": agent, "start_epoch": now - 600, "end_epoch": now + 2, "agent_status": "active"}
    result = collect(db, job, 180)
    gaps = [row for row in result["evidence"] if row["type"] == "heartbeat_gap"]
    assert len(gaps) == 1 and gaps[0]["stale_at"] == pytest.approx(now - 220)
    job.update(start_epoch=now + 1, end_epoch=now + 2)
    assert not [row for row in collect(db, job, 180)["evidence"] if row["type"] == "heartbeat_gap"]


def test_thirty_day_performance_exposes_retained_spikes_and_agent_scope(full_client, db, settings):
    agent = register_test_agent(db, "charts")
    other = register_test_agent(db, "charts-other")
    now = time.time()
    old = int((now - 15 * 86400) // 3600) * 3600
    disk = "system.disk.filesystem.used_percent"
    store_samples(db, agent, [metric(CPU, old + 12, 99), metric(CPU, old + 45, 1),
                              metric(disk, old + 13, 92, resource_type="filesystem", resource_name="/")])
    store_samples(db, other, [metric(CPU, old + 13, 100)])
    materialize(db, settings, now)
    housekeeping(db, settings, now)
    path = f"/api/dashboard/v1/agents/{agent}/performance?hours=720&points=24"
    assert full_client.get(path).status_code == 401
    body = full_client.get(path, headers=admin_headers()).json()
    assert body["hours"] == 720 and body["filesystem_history_name"] == "/"
    assert [point["utilization"] for point in body["cpu"]["history"]] == [50]
    assert [point["utilization_peak"] for point in body["cpu"]["history"]] == [99]
    assert [point["used_percent"] for point in body["filesystem_history"]] == [92]


def test_additive_upgrade_backfills_existing_numeric_data_without_rebuilding(tmp_path, settings, monkeypatch):
    from netagent.migrations import MIGRATIONS

    path = tmp_path / "legacy.sqlite"
    with monkeypatch.context() as mp:
        for version in sorted(MIGRATIONS):
            if version >= "018":
                mp.delitem(MIGRATIONS, version)
        old = Database(path)
        agent = register_test_agent(old, "existing-agent")
        store = SqliteMetricStore(old)
        now = time.time()
        samples = [metric(CPU, now - 60, 54)]
        store.ingest_agent_delivery(samples, agent_id=agent, delivery_id="existing-receipt")
        sid = series(store, agent)
        old.propose_ai_action(action_id="legacy-proposal", kind="run_investigation", rationale="existing",
                              target={}, dedupe_key="legacy")
        old.close()

    db = Database(path)
    try:
        assert SqliteMetricStore(db).ingest_agent_delivery(samples, agent_id=agent, delivery_id="existing-receipt")["duplicate"]
        assert db.get_ai_action("legacy-proposal")["status"] == "OBSERVED"
        assert materialize(db, settings, now) == 1
        assert read_window(db, sid, now - 3600, now)[0][0][1]["maximum"] == 54
        with db.read_connection() as sql:
            assert not sql.execute("PRAGMA foreign_key_check").fetchall()
    finally:
        db.close()
