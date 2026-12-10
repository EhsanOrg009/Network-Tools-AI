"""Regression coverage for bounded provider dispatch and dashboard reads."""

import json
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from netagent.agent.llm_client import LLMClient, LLMStreamInterrupted, LLMTimeout
from netagent.database import Database
from netagent.migrations import MIGRATIONS
from netagent.services.ai_analysis import AlertAnalysisWorker
from tests.conftest import admin_headers
from tests.fake_completion import fake_completion
from tests.test_security_ai_controls import ingest, request


def test_expired_budget_after_dispatch_preparation_prevents_provider_call(settings):
    llm = LLMClient.__new__(LLMClient)
    llm._settings = settings
    settings.llm_first_content_timeout_seconds = 0.1
    create = Mock()
    fake_completion(llm, create)

    def prepare_dispatch():
        time.sleep(0.15)

    with pytest.raises(LLMTimeout) as failure:
        llm.chat_stream([], call_started_cb=prepare_dispatch)
    assert failure.value.kind == "first_token_deadline"
    assert not failure.value.cooldown
    create.assert_not_called()


def test_stream_cannot_replace_truncation_with_success(settings):
    llm = LLMClient.__new__(LLMClient)
    llm._settings = settings
    chunks = [
        SimpleNamespace(choices=[SimpleNamespace(delta=SimpleNamespace(content=content), finish_reason=finish)])
        for content, finish in [('{"summary":"partial"}', "length"), (None, "stop")]
    ]
    fake_completion(llm, lambda **_: chunks)
    with pytest.raises(LLMStreamInterrupted):
        llm.chat_stream([])
    assert llm.last_finish_reason == "length"


def test_busy_model_leaves_alert_unsubmitted_and_retryable(db, settings):
    aid = ingest(db)
    request(db, aid)
    llm = LLMClient(settings)
    create = Mock()
    fake_completion(llm, create)
    try:
        with llm._generation_lock:
            assert AlertAnalysisWorker(db, settings, llm).process_one()
        row = db.get_alert_analysis(aid)
        assert row["status"] == "PENDING"
        assert row["provider_failures"] == 0
        assert db._conn.execute("SELECT dispatched FROM alert_analyses WHERE alert_id=?", (aid,)).fetchone()[0] == 0
        activity = db.list_ai_activity()[0][0]
        assert activity["sent_at"] is None
        create.assert_not_called()
    finally:
        llm.close()


def test_compact_alert_page_keeps_totals_and_uses_two_queries(full_client, db, caplog):
    first, second = ingest(db, 1, severity=2), ingest(db, 2, severity=2)
    ingest(db, 3, severity=1)
    with db.transaction():
        db._conn.execute("UPDATE alerts SET ts_epoch=100, metadata_json='{}' WHERE id IN (?,?)", (first, second))
    client = full_client
    headers = admin_headers()
    filters = {"limit": 1, "offset": 1, "severity": 2, "include_summary": True}
    full = client.get("/api/alerts", params=filters, headers=headers).json()
    with caplog.at_level("INFO", logger="uvicorn.error.netagent.performance"):
        compact = client.get("/api/alerts", params={**filters, "compact": True}, headers=headers)
    assert compact.status_code == 200
    assert full["items"][0].pop("metadata_json") == "{}"
    assert compact.json() == full
    assert full["items"][0]["id"] == first
    assert full["total"] == 2 and full["severity_counts"] == [{"severity": 2, "count": 2}]
    timing = json.loads(caplog.records[-1].message)
    assert timing["queries"] == 2 and timing["bytes"] == len(compact.content)
    assert timing["correlation_id"] == compact.headers["x-request-id"]


def test_dashboard_alert_indexes_apply_to_existing_data(tmp_path, monkeypatch):
    path = tmp_path / "existing.sqlite"
    with monkeypatch.context() as scope:
        scope.delitem(MIGRATIONS, "016_dashboard_alert_queries")
        db = Database(path)
        ingest(db)
        before = db.query_alerts()
        db.close()
    db = Database(path)
    try:
        assert db.query_alerts() == before
        with db._lock:
            plan = [row[3] for row in db._conn.execute(
                "EXPLAIN QUERY PLAN SELECT * FROM alerts WHERE severity=2 ORDER BY ts_epoch DESC,id DESC LIMIT 50"
            )]
            group_plan = [row[3] for row in db._conn.execute(
                "EXPLAIN QUERY PLAN SELECT signature_id,signature,severity,count(*) FROM alerts "
                "GROUP BY signature_id,signature,severity"
            )]
        assert any("idx_alerts_severity_ts" in item for item in plan)
        assert any("idx_alerts_signature_details" in item for item in group_plan)
        assert all("TEMP B-TREE" not in item for item in plan + group_plan)
    finally:
        db.close()


def test_event_stats_read_uses_wal_while_writer_is_open(full_client, db):
    with ThreadPoolExecutor(max_workers=1) as executor:
        with db.transaction():
            ingest(db)
            future = executor.submit(full_client.get, "/api/dashboard/v1/event-stats", headers=admin_headers())
            response = future.result(timeout=3)
            assert response.status_code == 200 and response.json()["alerts"]["total"] == 0
    committed = full_client.get("/api/dashboard/v1/event-stats", headers=admin_headers())
    assert committed.status_code == 200 and committed.json()["alerts"]["total"] == 1


def test_agent_endpoint_does_not_duplicate_x_request_id_header(full_client, caplog):
    from tests.conftest import agent_headers, enroll

    _, token = enroll(full_client)
    sent_id = "agentcorr0123456789abcdef01234567"
    with caplog.at_level("INFO", logger="uvicorn.error.netagent.performance"):
        res = full_client.get(
            "/api/agent/v1/tasks/next",
            headers={**agent_headers(token), "X-Request-ID": sent_id},
        )
    assert res.status_code == 200
    assert res.headers.get_list("x-request-id") == [sent_id]
    timing = json.loads(caplog.records[-1].message)
    assert timing["correlation_id"] == sent_id


def test_30_day_endpoint_performance_with_active_counters_succeeds(full_client):
    from tests.conftest import agent_headers, enroll

    agent_id, token = enroll(full_client, capabilities=("inventory", "metrics"))
    now = time.time()
    for step, (rx, rd) in enumerate(((1000.0, 2000.0), (2000.0, 5000.0))):
        ts = now - 30 + step * 10
        meta = {
            "collection_status": "available",
            "monotonic_seconds": 100.0 + step * 10,
            "counter_epoch": "boot1",
            "counter_value_decimal": str(int(rx if step else rx)),
        }
        r = full_client.post(
            "/api/agent/v1/metrics",
            headers=agent_headers(token),
            json={
                "delivery_id": f"met_720h_{step}",
                "samples": [
                    {
                        "metric_key": "network.interface.rx_bytes",
                        "resource_type": "interface",
                        "resource_name": "eth0",
                        "value_numeric": rx,
                        "ts_epoch": ts,
                        "metadata": {**meta, "counter_value_decimal": str(int(rx))},
                    },
                    {
                        "metric_key": "system.disk.io.read_bytes",
                        "resource_type": "disk",
                        "resource_name": "sda",
                        "value_numeric": rd,
                        "ts_epoch": ts,
                        "metadata": {**meta, "counter_value_decimal": str(int(rd))},
                    },
                ],
            },
        )
        assert r.status_code == 200, r.text
    perf = full_client.get(
        f"/api/dashboard/v1/agents/{agent_id}/performance?hours=720",
        headers=admin_headers(),
    )
    assert perf.status_code == 200, perf.text
    body = perf.json()
    assert body["interfaces"][0]["rx_rate_bps"] == pytest.approx(800.0)
    assert body["disks"][0]["read_bytes_per_sec"] == pytest.approx(300.0)


def test_read_connection_pool_reuses_connections_and_closes_cleanly(tmp_path):
    database = Database(tmp_path / "pooled.sqlite3")
    try:
        with database.read_connection() as first:
            first_id = id(first)
            assert first.in_transaction
        assert database._read_pool.qsize() == 1
        with database.read_connection() as second:
            assert id(second) == first_id
    finally:
        database.close()
    assert database._read_pool.qsize() == 0


def test_export_report_reflects_pending_enrollment_penalty_matching_overview(full_client):
    reg = full_client.post(
        "/api/agent/v1/register",
        json={
            "request_id": "9f2c41ba07c34d5e8a1b2c3d4e5f6071",
            "identity_key_hash": "a" * 64,
            "hostname": "pending-box",
            "platform": {"os_family": "Linux"},
            "agent_version": "1.1.0",
            "claimed_ips": ["192.168.1.50"],
        },
    )
    assert reg.status_code == 200
    ov = full_client.get("/api/dashboard/v1/overview", headers=admin_headers()).json()
    rep = full_client.get("/api/dashboard/v1/export-report", headers=admin_headers()).json()
    assert ov["security_score"]["score"] == rep["security_posture"]["score"]
    assert rep["summary"]["agents"]["pending_approval"] == 1


def test_orchestrator_enforces_max_total_tool_output_bytes(db, settings):
    from netagent.agent.orchestrator import Orchestrator

    settings.llm_enabled = True
    settings.max_tool_calls_per_investigation = 5
    settings.max_total_tool_output_bytes = 4096
    calls = []

    class BudgetLLM:
        def chat(self, messages, **kwargs):
            calls.append(len(messages))
            if any("سهمیه فراخوانی ابزار" in m["content"] for m in messages[-1:]):
                return json.dumps({
                    "final": True,
                    "report": {
                        "summary": "گزارش نهایی پس از پر شدن بودجه خروجی",
                        "observed_facts": ["مشاهده ثبت شد"],
                        "evidence": ["ev"],
                        "possible_explanations": ["فرضیه"],
                        "confidence": {"level": "low", "explanation": "بودجه محدود"},
                        "next_steps": ["بررسی دستی"],
                        "limitations": [],
                    },
                }, ensure_ascii=False)
            return json.dumps({"action": {"tool": "arp_info", "args": {"ip": "192.168.1.10"}}})

    orch = Orchestrator(db, settings, BudgetLLM())  # type: ignore[arg-type]
    orch.registry["arp_info"].available = lambda _s: True
    orch.registry["arp_info"].run = lambda *a, **k: {"ok": True, "tool": "arp_info", "blob": "x" * 5000}
    report, meta = orch.run({"target_ip": "192.168.1.10", "database_stats": {}})
    assert meta["tool_calls_count"] == 1
    assert meta["output_budget_exceeded"] is True
    assert len(calls) == 2
    assert any("سقف حجم کل خروجی ابزارها" in lim for lim in report.limitations)


def test_batch_alert_analysis_proposes_followup_for_high_importance(db, settings):
    settings.ai_analysis_batch_size = 2
    db.set_security_ai_auto(True, actor="admin")
    first, second = ingest(db, 1, severity=1), ingest(db, 2, severity=1)

    class BatchHighLLM:
        model = "fixture"
        last_finish_reason = "stop"
        last_usage = None

        def chat(self, messages, **kwargs):
            return json.dumps({
                "results": [
                    {
                        "alert_id": aid,
                        "summary": "هشدار مهم",
                        "importance": "high",
                        "evidence": ["sig"],
                        "anomaly_likelihood": "high",
                        "confidence": "medium",
                        "recommendation": "بررسی میزبان مقصد",
                        "memories_used": [],
                    }
                    for aid in (first, second)
                ]
            }, ensure_ascii=False)

    assert AlertAnalysisWorker(db, settings, BatchHighLLM()).process_one()  # type: ignore[arg-type]
    actions = db.list_ai_actions()
    proposed_alerts = {a["target"]["alert_id"] for a in actions}
    assert {first, second} <= proposed_alerts
