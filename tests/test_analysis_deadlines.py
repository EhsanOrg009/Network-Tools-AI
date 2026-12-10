"""Exercise the real SDK, sockets, queue fencing and the public dashboard read paths."""

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
from openai import APITimeoutError

from netagent.agent.llm_client import (
    LLMClient, LLMContextTooLong, LLMPermanentError, LLMRateLimited, LLMTimeout,
)
from netagent.database import Database
from netagent.services.ai_analysis import AlertAnalysisWorker
from netagent.services.job_control import JobCancelled, JobContext, current_job
from tests.conftest import admin_headers
from tests.fake_completion import fake_completion
from tests.test_ai_analysis import FakeLLM
from tests.test_security_ai_controls import ingest, request


@contextmanager
def provider(scenario):
    received, disconnected = threading.Event(), threading.Event()
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            calls.append(1)
            self.rfile.read(int(self.headers["Content-Length"]))
            if isinstance(scenario, tuple):
                code, detail = scenario
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Retry-After", "25")
                self.end_headers()
                self.wfile.write(json.dumps({"error": {"message": detail}}).encode())
                return
            if scenario != "headers":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                if scenario == "partial":
                    self.wfile.write(b'data: {"choices":[{"index":0,"delta":{"content":"{"}}]}\n\n')
                elif scenario == "whitespace":
                    self.wfile.write(b'data: {"choices":[{"index":0,"delta":{"content":"   "}}]}\n\n')
                elif scenario == "reasoning":
                    self.wfile.write(b'data: {"choices":[{"index":0,"delta":{"reasoning":"private"}}]}\n\n')
                self.wfile.flush()
            received.set()
            self.connection.settimeout(4)
            try:
                if self.connection.recv(1) == b"":
                    disconnected.set()
            except ConnectionResetError:
                disconnected.set()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/v1", received, disconnected, calls
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)


@pytest.mark.parametrize(("scenario", "phase"), [
    ("headers", "request"), ("empty", "first_token"), ("reasoning", "first_token"),
    ("whitespace", "first_token"), ("partial", "stream"),
])
def test_deadline_wakes_a_silent_socket_and_closes_it(settings, db, scenario, phase, caplog):
    with provider(scenario) as (url, received, disconnected, calls):
        settings.llm_base_url = url
        settings.llm_timeout_seconds = 1.25
        settings.llm_first_content_timeout_seconds = 0.6
        aid = ingest(db)
        job = request(db, aid)
        llm = LLMClient(settings)
        try:
            with caplog.at_level("INFO", logger="uvicorn.error.netagent.llm"):
                assert AlertAnalysisWorker(db, settings, llm).process_one()
            assert received.is_set() and disconnected.wait(1)
            assert len(calls) == 1
            row = db.get_alert_analysis(aid)
            assert row["status"] == ("FAILED" if scenario == "partial" else "PENDING")
            assert row["summary"] is None and row["job_id"] == job["job_id"]
            assert db.claim_next_alert_analysis() is None
            activity = db.list_ai_activity()[0][0]
            assert activity["status"] == "TIMEOUT"
            assert activity["streaming"] == 1
            metric = next(json.loads(r.message) for r in caplog.records if r.name.endswith("netagent.llm"))
            assert metric["timeout_type"].startswith(phase + ":") and metric["duration_ms"] < 2300
            assert metric["timeout_phase"] == phase
            assert (metric["headers_ms"] is None) == (scenario == "headers")
            assert (metric["first_chunk_ms"] is not None) == (scenario in ("partial", "reasoning", "whitespace"))
            assert metric["job_id"] == job["job_id"] and metric["retry_count"] == 0
            assert (metric["first_token_ms"] is not None) == (scenario == "partial")
            assert "private" not in caplog.text
        finally:
            llm.close()


def test_cancelling_nonstream_request_closes_connection_and_releases_slot(settings):
    with provider("headers") as (url, received, disconnected, calls):
        settings.llm_base_url = url
        llm = LLMClient(settings)
        cancel = threading.Event()

        def run():
            token = current_job.set(JobContext(cancel))
            try:
                return llm.chat([])
            finally:
                current_job.reset(token)

        try:
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(run)
                assert received.wait(2)
                cancel.set()
                with pytest.raises(JobCancelled):
                    future.result(timeout=2)
            assert disconnected.wait(1) and calls == [1]
            assert llm._generation_lock.acquire(blocking=False)
            llm._generation_lock.release()
        finally:
            llm.close()


@pytest.mark.parametrize(("code", "body", "kind"), [
    (401, "bad access credential", LLMPermanentError), (403, "access denied", LLMPermanentError),
    (400, "maximum context length", LLMContextTooLong), (429, "slow down", LLMRateLimited),
])
def test_provider_rejections_persist_safe_diagnoses_and_retry_policy(settings, db, code, body, kind):
    secret = "unit-secret-never-log"
    with provider((code, body + " " + secret)) as (url, _, _, calls):
        settings.llm_base_url = url
        aid = ingest(db)
        request(db, aid)
        llm = LLMClient(settings)
        try:
            worker = AlertAnalysisWorker(db, settings, llm)
            assert worker.process_one()
            row = db.get_alert_analysis(aid)
            assert row["error"].startswith(kind.__name__)
            assert secret not in row["error"] and secret not in db.list_ai_activity()[0][0]["error"]
            assert not worker.process_one() and calls == [1]
            if code == 429:
                assert row["status"] == "PENDING" and row["next_retry_epoch"] >= time.time() + 23
            else:
                assert row["status"] == "FAILED" and row["attempts"] == 1
        finally:
            llm.close()


@pytest.mark.parametrize("cause", [httpx.ConnectTimeout, httpx.ReadTimeout, httpx.WriteTimeout, httpx.PoolTimeout])
def test_sdk_timeout_retains_transport_phase_without_provider_text(settings, cause):
    llm = LLMClient(settings)

    def timed_out(**kwargs):
        raise APITimeoutError(request=httpx.Request("POST", "http://fixture")) from cause("private-url")

    fake_completion(llm, timed_out)
    try:
        with pytest.raises(LLMTimeout, match="request: " + cause.__name__) as error:
            llm.chat([])
        assert "private" not in str(error.value)
        assert (llm.cooldown_remaining > 0) == (cause in (httpx.ReadTimeout, httpx.WriteTimeout))
    finally:
        llm.close()


def test_recovered_alert_refuses_stale_claim_and_duplicate_completion(db):
    aid = ingest(db)
    request(db, aid)
    first = db.claim_next_alert_analysis()
    db.recover_processing_analyses(delay_seconds=0)
    second = db.claim_next_alert_analysis()
    assert first["claim"] != second["claim"]
    values = dict(analysis={"summary": "complete"}, model="fixture", prompt_version="test")
    assert not db.complete_alert_analysis(aid, claim=first["claim"], **values)
    db.fail_alert_analysis(aid, claim=first["claim"], error="obsolete")
    assert db.get_alert_analysis(aid)["status"] == "PROCESSING"
    assert db.complete_alert_analysis(aid, claim=second["claim"], **values)
    assert not db.complete_alert_analysis(aid, claim=second["claim"], **values)


def test_dashboard_reads_during_generation_and_constant_query_count(full_client, db, settings, caplog):
    entered, release = threading.Event(), threading.Event()
    ids = [ingest(db, n) for n in range(1, 52)]
    request(db, ids[0])

    class Held(FakeLLM):
        calls = 0

        def connection_status(self):
            pytest.fail("page read contacted provider")

        def chat(self, messages, **kw):
            self.calls += 1
            entered.set()
            assert release.wait(10)
            return super().chat(messages)

    llm = Held()
    full_client.app.state.llm = llm
    worker = AlertAnalysisWorker(db, settings, llm)
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(worker.process_one)
        try:
            assert entered.wait(2)
            with caplog.at_level("INFO", logger="uvicorn.error.netagent.performance"):
                for path in ("dashboard/v1/overview", "dashboard/v1/healthz", "admin/v1/security-ai",
                             "admin/v1/ai-activity/summary", "admin/v1/intelligence/subjects?kind=INCIDENT",
                             "investigations", "admin/v1/agents"):
                    assert full_client.get("/api/" + path, headers=admin_headers()).status_code == 200
                page = full_client.get("/api/alerts?limit=50&offset=1&include_analyses=true", headers=admin_headers())
                by_id = full_client.get("/api/admin/v1/ai-analyses?alert_ids=" + ",".join(map(str, ids)), headers=admin_headers())
            assert by_id.json()["items"][0]["status"] == "PROCESSING"
            assert page.json()["total"] == 51 and len(page.json()["items"]) == 50
            metrics = [json.loads(r.message) for r in caplog.records if r.name.endswith("netagent.performance")]
            assert metrics[-1]["queries"] == 2 and metrics[-1]["bytes"] == len(by_id.content)
            assert metrics[-1]["correlation_id"] == by_id.headers["x-request-id"]
            assert "alert_ids" not in str(metrics)
            assert next(m for m in metrics if m["route"].endswith("healthz"))["queries"] == 0
            assert llm.calls == 1 and not future.done()
        finally:
            release.set()
        assert future.result(timeout=2)
    assert db.get_alert_analysis(ids[0])["status"] == "COMPLETED"


def test_last_analysis_query_uses_additive_index(db):
    for sql in ("SELECT MAX(analyzed_at) FROM alert_analyses",
                "SELECT error FROM alert_analyses WHERE error IS NOT NULL ORDER BY analyzed_at DESC LIMIT 1"):
        plan = [r[3] for r in db._conn.execute("EXPLAIN QUERY PLAN " + sql)]
        assert any("idx_analysis_finished" in step for step in plan)
        assert not any("TEMP B-TREE" in step for step in plan)


def test_global_agent_directory_sort_filter_and_page(full_client, db):
    from tests.conftest import register_test_agent
    for name in ("z-last", "a-first", "b-second"):
        register_test_agent(db, name)
    common = "/api/admin/v1/agents?sort=hostname&include_revoked=true&limit=1"
    first, second = [full_client.get(common + f"&offset={offset}", headers=admin_headers()).json() for offset in (0, 1)]
    assert first["total"] == second["total"] == first["counts"]["total"] == 3
    assert first["items"][0]["id"] != second["items"][0]["id"]
    filtered = full_client.get(common + "&search=second", headers=admin_headers()).json()
    assert filtered["total"] == 1 and filtered["items"][0]["id"] == "b-second"


def test_exhausted_provider_cycle_cannot_rearm_forever(db):
    aid = ingest(db)
    request(db, aid)
    for _ in range(2):
        row = db.claim_next_alert_analysis(max_attempts=1)
        assert row
        db.defer_alert_analysis(aid, claim=row["claim"], delay_seconds=0, max_attempts=1,
                                error="LLMUnavailable: provider connection failure")
        db.retry_provider_analyses(max_attempts=1)
    assert db.claim_next_alert_analysis(max_attempts=1) is None
    assert db.get_alert_analysis(aid)["status"] == "FAILED"


def test_upgrade_and_restart_preserve_completed_results_and_fence_unknown_dispatch(tmp_path, monkeypatch):
    from netagent.migrations import MIGRATIONS

    path = tmp_path / "legacy.sqlite3"
    with monkeypatch.context() as old_version:
        old_version.delitem(MIGRATIONS, "015_analysis_reliability")
        old = Database(path)
        try:
            a, b = ingest(old, 1), ingest(old, 2)
            completed, interrupted = request(old, a), request(old, b)
            with old.transaction():
                old._conn.execute("UPDATE alert_analyses SET status='COMPLETED',summary='preserved' WHERE alert_id=?", (a,))
                old._conn.execute("UPDATE alert_analyses SET status='PROCESSING' WHERE alert_id=?", (b,))
        finally:
            old.close()
    for _ in range(2):
        db = Database(path)
        try:
            db.recover_processing_analyses(delay_seconds=0)
            assert db.get_meta("migration:015_analysis_reliability") == "applied"
            result = db.get_alert_analysis(a)
            assert (result["status"], result["summary"], result["job_id"]) == ("COMPLETED", "preserved", completed["job_id"])
            failed = db.get_alert_analysis(b)
            assert failed["status"] == "FAILED" and failed["job_id"] == interrupted["job_id"]
            assert "unknown" in failed["error"] and db.claim_next_alert_analysis() is None
            assert db._conn.execute("PRAGMA foreign_key_check").fetchall() == []
        finally:
            db.close()


def test_restart_after_dispatch_requires_explicit_retry_and_closes_trace(db):
    from netagent.services.ai_activity import ActivityTrace

    aid = ingest(db)
    request(db, aid)
    row = db.claim_next_alert_analysis()
    db.mark_alert_dispatch([aid], row["claim"])
    trace = ActivityTrace(db, task_type="alert_analysis", model="fixture", refs=[{"alert_id": aid}])
    trace.first_token(25, streaming=True)
    db.interrupt_ai_activity()
    db.recover_processing_analyses(delay_seconds=0)
    assert db.get_alert_analysis(aid)["status"] == "FAILED" and db.claim_next_alert_analysis() is None
    record = db.get_ai_activity(trace.request_id)
    assert record["status"] == "FAILED" and record["duration_ms"] is None
    assert request(db, aid)["job_id"] != row["job_id"]
