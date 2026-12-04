"""Reliability regressions using temp state and in-process API transport."""

import base64
from concurrent.futures import ThreadPoolExecutor
from email.message import Message
import json
from pathlib import Path
import socket
import ssl
import time
from unittest.mock import MagicMock, Mock
import urllib.error

import pytest

import endpoint_agent as endpoint
from netagent.database import Database
from netagent.services.tasks import dispatch_task
from scripts.benchmark_endpoint import png_fixture
from tests.conftest import admin_headers, agent_headers, enroll


def make_agent(tmp_path, *flags, agent_id=None, token=None):
    path = tmp_path / "endpoint.json"
    if agent_id and not path.exists():
        state = endpoint.State(path)
        state.data.update(agent_id=agent_id, agent_token=token)
        state.save()
    return endpoint.EndpointAgent(endpoint.build_parser().parse_args(
        ["run", "--server-url", "https://test.invalid", "--state-file", str(path), *flags]
    ))


class ApiTransport:
    def __init__(self, client, token=None):
        self.client = client
        self.agent_token = token
        self.calls = []
        self.lose_response_at = None

    def request(self, method, path, payload=None, auth=True):
        self.calls.append((method, path, payload))
        response = self.client.request(method, path, json=payload,
                                       headers=agent_headers(self.agent_token) if auth else {})
        if path == self.lose_response_at:
            self.lose_response_at = None
            raise endpoint.ApiError(0, category="read_timeout")
        if response.status_code >= 400:
            raise endpoint.ApiError(response.status_code)
        return response.json()


def test_announce_and_claim_response_loss_recover_after_restarts(full_client, db, tmp_path, monkeypatch):
    monkeypatch.setattr(endpoint, "collect_interfaces", lambda: ([], None))
    connection = ApiTransport(full_client)
    first = make_agent(tmp_path)
    first.client = connection
    connection.lose_response_at = "/api/agent/v1/register"
    with pytest.raises(endpoint.ApiError, match="read_timeout"):
        first.self_register()
    saved = endpoint.State(first.state.path).load().data
    request_id, key = saved["auto_request_id"], saved["auto_identity_key"]
    assert db.count_enrollment_requests(status="PENDING_APPROVAL") == 1

    approval = full_client.post(f"/api/admin/v1/enrollment-requests/{request_id}/approve", headers=admin_headers())
    assert approval.status_code == 200
    second = make_agent(tmp_path)
    second.client = connection
    connection.lose_response_at = f"/api/agent/v1/register/{request_id}/claim"
    with pytest.raises(endpoint.ApiError):
        second.poll_registration()
    assert db.get_enrollment_request(request_id)["status"] == "ENROLLED"
    assert connection.calls[0][2]["identity_key_hash"] == connection.calls[1][2]["identity_key_hash"]
    assert connection.calls[1][2]["request_id"] == request_id
    assert connection.calls[2][2]["identity_key"] == key

    third = make_agent(tmp_path)
    third.client = connection
    assert third.poll_registration() == 0
    assert connection.calls[-1][2] == connection.calls[2][2]
    assert len(db.list_agents()) == 1
    assert full_client.get("/api/agent/v1/tasks/next", headers=agent_headers(third.state.agent_token)).status_code == 200


def test_registration_lifecycle_classifies_transient_and_permanent_failures(tmp_path, monkeypatch, caplog):
    agent = make_agent(tmp_path)
    attempt = Mock(side_effect=[endpoint.ApiError(0, category="connection_refused"), endpoint.ApiError(403)])
    monkeypatch.setattr(agent, "poll_registration", attempt)
    wait = Mock(return_value=False)
    monkeypatch.setattr(agent._stop, "wait", wait)
    assert agent.run() == 2
    assert attempt.call_count == 2
    wait.assert_called_once()
    assert agent._instance_lock_file is None
    assert "connection_refused" in caplog.text and "forbidden" in caplog.text


@pytest.mark.parametrize(("failure", "category", "retryable"), [
    (urllib.error.URLError(socket.gaierror()), "dns_resolution", True),
    (urllib.error.URLError(ConnectionRefusedError()), "connection_refused", True),
    (urllib.error.URLError(TimeoutError()), "connect_timeout", True),
    (TimeoutError(), "read_timeout", True),
    (urllib.error.URLError(ssl.SSLCertVerificationError()), "tls_certificate", False),
])
def test_transport_error_categories(failure, category, retryable):
    client = endpoint.ApiClient("https://test.invalid", "secret-token")
    client._opener.open = Mock(side_effect=failure)
    with pytest.raises(endpoint.ApiError) as caught:
        client.request("GET", "/api/agent/v1/tasks/next")
    assert caught.value.category == category and caught.value.retryable is retryable


@pytest.mark.parametrize(("status", "category", "retryable"), [
    (401, "authentication", False), (403, "forbidden", False), (404, "not_found", False),
    (409, "conflict", False), (413, "payload_too_large", False), (422, "validation", False),
    (429, "rate_limited", True), (503, "server_error", True),
])
def test_http_categories_and_retry_after(status, category, retryable, caplog):
    headers = Message()
    headers["Retry-After"] = "31"
    headers["X-Request-ID"] = "endpoint-test-correlation"
    client = endpoint.ApiClient("https://test.invalid", "secret-token")
    client._opener.open = Mock(side_effect=urllib.error.HTTPError(client.base, status, "secret-detail", headers, None))
    with caplog.at_level("DEBUG", logger="netagent.endpoint"), pytest.raises(endpoint.ApiError) as caught:
        client.request("POST", "/api/agent/v1/heartbeat", payload={"identity_key": "secret-key"})
    assert caught.value.status == status
    assert caught.value.category == category and caught.value.retryable is retryable
    assert caught.value.retry_after == 31
    assert endpoint.retry_delay(3, 20, caught.value.retry_after) == 31
    assert "endpoint-test-correlation" in caplog.text and "secret" not in caplog.text


@pytest.mark.parametrize(("body", "headers", "failure"), [
    (b"garbage", {}, "invalid_json"), (b"[]", {}, "invalid_response_shape"),
    (b"{}", {"Content-Length": "3"}, "incomplete_response"),
    (b"x" * 9, {}, "response_too_large"), (b"{}", {"Content-Length": "9"}, "response_too_large"),
    (TimeoutError(), {}, "read_timeout"),
])
def test_response_validation(body, headers, failure, monkeypatch):
    client = endpoint.ApiClient("https://test.invalid")
    response = MagicMock(status=200, headers=headers)
    response.__enter__.return_value = response
    if isinstance(body, Exception):
        response.read.side_effect = body
    else:
        response.read.return_value = body
    client._opener.open = Mock(return_value=response)
    monkeypatch.setattr(endpoint, "MAX_RESPONSE_BYTES", 8)
    with pytest.raises(endpoint.ApiError) as caught:
        client.request("GET", "/healthz", auth=False)
    assert caught.value.category == failure


def test_jitter_stays_within_configured_delay(monkeypatch):
    values = []
    monkeypatch.setattr(endpoint.random, "uniform", lambda left, right: values.append((left, right)) or left)
    assert [endpoint.retry_delay(attempt, 9) for attempt in (1, 2, 3, 10)] == [1, 2, 4, 4.5]
    assert values == [(1, 2), (2, 4), (4, 8), (4.5, 9)]


def test_inventory_and_traffic_retry_keep_timestamps_and_do_not_refresh_heartbeat(full_client, db, tmp_path):
    agent_id, token = enroll(full_client)
    agent = make_agent(tmp_path, "--enable-traffic", agent_id=agent_id, token=token)
    agent.client = ApiTransport(full_client, token)
    agent._snapshot_receipts = True
    spool = agent._ensure_spool()
    collected = time.time() - 45
    original_heartbeat = db.get_agent(agent_id)["last_heartbeat_epoch"]
    fixtures = {"inventory": {"hostname": "fixture"}, "traffic": {
        "interfaces": [{"interface": "Ethernet", "rx_bytes": 500, "tx_bytes": 1000}]}}
    try:
        for kind, body in fixtures.items():
            spool.put_snapshot(agent_id, kind, {**body, "collected_at_epoch": collected})
            agent.client.lose_response_at = f"/api/agent/v1/{kind}"
            agent._send_snapshot(kind, spool)
        spool.close()
        fresh = make_agent(tmp_path, "--enable-traffic")
        fresh.client = ApiTransport(full_client, token)
        fresh._snapshot_receipts = True
        spool = fresh._ensure_spool()
        with spool.db:
            spool.db.execute("UPDATE snapshot_outbox SET next_retry_epoch=0")
        for kind in fixtures:
            fresh._send_snapshot(kind, spool)
        assert spool.db.execute("SELECT count(*) FROM snapshot_outbox").fetchone()[0] == 0
        inventory = db.list_inventory_history(agent_id)
        assert len(inventory) == 1
        assert inventory[0]["inventory"]["collected_at_epoch"] == collected
        traffic = db.list_traffic_samples(agent_id)
        assert len(traffic) == 1
        assert traffic[0]["epoch"] == collected
        assert db.get_agent(agent_id)["last_heartbeat_epoch"] == original_heartbeat
    finally:
        spool.close()


@pytest.mark.parametrize("png", [b"", b"invalid", b"\x89PNG"])
def test_windows_screenshot_rejects_invalid_images_and_cleans_files(monkeypatch, png):
    paths = []
    def powershell(argv, *, timeout, env):
        path = Path(env["NETAGENT_CAPTURE_FILE"])
        paths.append(path)
        path.write_bytes(png)
        return 0, "", ""
    monkeypatch.setattr(endpoint, "IS_WINDOWS", True)
    monkeypatch.setattr(endpoint, "_run_cmd", powershell)
    assert endpoint.capture_screen({}, 30)["ok"] is False
    assert not paths[0].parent.exists()


def test_windows_screenshot_larger_than_command_stdout_cap_and_artifact_retry(full_client, db, tmp_path, monkeypatch):
    settings = full_client.app.state.settings
    monkeypatch.setattr(settings, "allow_admin_screenshot", True)
    png = png_fixture()
    assert len(png) > 256 * 1024
    paths = []
    def powershell(argv, *, timeout, env):
        assert "CopyFromScreen" in argv[-1] and "ToBase64String" not in argv[-1]
        assert argv[-1].index("SetThreadDpiAwarenessContext") < argv[-1].index("::VirtualScreen")
        path = Path(env["NETAGENT_CAPTURE_FILE"])
        paths.append(path)
        path.write_bytes(png)
        return 0, "", ""
    monkeypatch.setattr(endpoint, "IS_WINDOWS", True)
    monkeypatch.setattr(endpoint, "_run_cmd", powershell)
    assert not endpoint.capture_screen({}, 30, max_bytes=64 * 1024)["ok"]
    assert not paths[-1].parent.exists()

    agent_id, token = enroll(full_client, capabilities=("screenshot", "task_signing_v2"))
    agent = make_agent(tmp_path, "--allow-screenshot", agent_id=agent_id, token=token)
    agent.client = transport = ApiTransport(full_client, token)
    screenshot_url = f"/api/admin/v1/agents/{agent_id}/screenshot"
    requested = full_client.post(screenshot_url, headers=admin_headers())
    task_id = requested.json()["task_id"]
    assert full_client.post(screenshot_url, headers=admin_headers()).json()["task_id"] == task_id
    assert full_client.get("/api/agent/v1/tasks/next?signing_key_id=none", headers=agent_headers(token)).json()["task"] is None
    agent._signing_protocol_known = True
    agent._refresh_signing_key({"task_signing_protocol": 2, "task_signing_key_id": "fixture"})
    message = full_client.get(f"/api/agent/v1/tasks/next?signing_key_id={agent.signing_key_id}",
                              headers=agent_headers(token)).json()["task"]
    agent._execute_task_message(message)
    row = agent.spool.due(agent_id, lane="screenshots")[0]
    data = json.loads(row["payload_json"])
    assert base64.b64decode(data["result"]["data_base64"]) == png
    assert len(data["result"]["data_base64"]) == 4 * ((len(png) + 2) // 3)
    assert not paths[-1].parent.exists()

    transport.lose_response_at = f"/api/agent/v1/tasks/{task_id}/result"
    agent.deliver_results("screenshots")
    result = db.get_task(task_id)
    assert "data_base64" not in result["result"]
    assert result["status"] == "succeeded" and result["result_metadata"]["width"] == 512
    agent.spool.close()
    fresh = make_agent(tmp_path, "--allow-screenshot")
    fresh.client = ApiTransport(full_client, token)
    spool = fresh._ensure_spool()
    with spool.db:
        spool.db.execute("UPDATE results SET next_retry_epoch=0")
    fresh.deliver_results("screenshots")
    assert fresh.client.calls[-1][2]["result_id"] == row["result_id"]
    assert not spool.due(agent_id, lane="screenshots")
    spool.close()
    assert full_client.get(f"{screenshot_url}/{task_id}", headers=admin_headers()).content == png
    assert full_client.get(f"{screenshot_url}/{task_id}", headers=agent_headers(token)).status_code == 401
    for url in (f"/api/admin/v1/tasks?agent_id={agent_id}", f"/api/admin/v1/tasks/{task_id}?compact=true"):
        response = full_client.get(url, headers=admin_headers())
        assert response.status_code == 200 and "data_base64" not in response.text and len(response.content) < 4000


def test_legacy_artifact_retrieval_and_compact_list(full_client, db):
    agent_id, _ = enroll(full_client)
    task_id = "legacy_screenshot_task"
    db.create_task(task_id=task_id, agent_id=agent_id, type="screen_capture", params={}, ttl_seconds=300)
    db.claim_next_task(agent_id, allowed_types=["screen_capture"])
    png = png_fixture(256, 256)
    db.complete_task(task_id, ok=True, result={"data_base64": base64.b64encode(png).decode()},
                     max_result_bytes=6 * 1024 * 1024)
    response = full_client.get("/api/admin/v1/tasks", headers=admin_headers())
    assert "data_base64" not in response.text
    assert full_client.get(f"/api/admin/v1/agents/{agent_id}/screenshot/{task_id}", headers=admin_headers()).content == png


def test_lost_poll_response_replays_same_claim_and_expiration_is_bounded(db, settings):
    agent_id = "fixture"
    now = time.time()
    for index in range(5):
        db.create_task(task_id=f"expired_{index}", agent_id=agent_id, type="inventory_collection",
                       params={}, ttl_seconds=60)
    with db.transaction():
        db._conn.execute("UPDATE agent_tasks SET expiry_epoch=? WHERE id LIKE 'expired_%'", (now - 10,))
    first = db.create_task(task_id="first", agent_id=agent_id, type="inventory_collection", params={}, priority=1)
    second = db.create_task(task_id="second", agent_id=agent_id, type="inventory_collection", params={}, priority=2)
    agent = {"id": agent_id, "capabilities": ["inventory"]}
    with ThreadPoolExecutor(max_workers=2) as pool:
        messages = list(pool.map(lambda _: dispatch_task(db, settings, agent, poll_id="a" * 32), range(2)))
    assert [m["task_id"] for m in messages] == [first["id"], first["id"]]
    assert db.get_task(first["id"])["attempt"] == 1
    assert dispatch_task(db, settings, agent, poll_id="b" * 32)["task_id"] == second["id"]
    assert db.get_task("expired_0")["status"] == "pending"
    assert db.expire_due_tasks(now, limit=2) == 2
    assert db.expire_due_tasks(now, limit=2) == 2
    assert db.expire_due_tasks(now, limit=2) == 1


def test_console_framing_preserves_state_and_utf8_without_trailing_newlines():
    session = endpoint.ConsoleSession("fixture")
    try:
        session.start()
        assert session.ready.wait(3)
        result = session.execute("import sys; value = 40; print('آزمون', end=''); sys.stderr.write('stderr'); value + 2", 2)
        assert result["ok"] and result["result_repr"] == "42"
        assert result["stdout"] == "آزمون" and result["stderr"] == "stderr"
        failed = session.execute("raise ValueError('cell failure')", 2)
        assert not failed["ok"] and "cell failure" in failed["stderr"]
        assert session.execute("value + 3", 2)["result_repr"] == "43"
        bounded = session.execute("print('x' * 200000, end='')", 2)
        assert bounded["ok"] and bounded["truncated"] and len(bounded["stdout"]) == 64 * 1024
        assert session.execute("import time; time.sleep(20)", 1)["timed_out"]
        assert session.execute("value", 1)["session_lost"]
    finally:
        session.kill()


def test_console_commands_are_claimed_in_order_and_queued_cancel_does_not_kill(full_client):
    agent_id, token = enroll(full_client, capabilities=("console",))
    auth = agent_headers(token)
    admin = admin_headers()
    route = "/api/agent/v1/tasks/next"
    session = full_client.post(f"/api/admin/v1/agents/{agent_id}/console/sessions",
                               headers=admin, json={"agent_id": agent_id}).json()
    base = f"/api/admin/v1/console/sessions/{session['id']}"
    assert full_client.post(f"{base}/commands", headers=admin, json={"code": "pass"}).status_code == 400
    start_id = full_client.get(route, headers=auth).json()["task"]["task_id"]
    full_client.post(f"/api/agent/v1/tasks/{start_id}/result", headers=auth, json={"ok": True, "result": {"ok": True}})
    first, second = [full_client.post(f"{base}/commands", headers=admin, json={"code": str(i)}).json()
                     for i in range(2)]
    claim = full_client.get(route, headers=auth).json()["task"]
    assert claim["params"]["command_id"] == first["id"]
    assert full_client.get(route, headers=auth).json()["task"] is None
    cancelled = full_client.post(f"{base}/commands/{second['id']}/cancel", headers=admin)
    assert cancelled.json()["status"] == "cancelled"
    assert full_client.get(route + "?control_only=true", headers=auth).json()["task"] is None
    assert full_client.get(f"{base}?after_seq=1", headers=admin).json()["commands"][0]["id"] == second["id"]


def test_additive_endpoint_migration_keeps_legacy_rows(tmp_path, monkeypatch):
    from netagent.migrations import MIGRATIONS
    path = tmp_path / "upgrade.sqlite3"
    with monkeypatch.context() as scoped:
        scoped.delitem(MIGRATIONS, "017_endpoint_task_delivery")
        old = Database(path)
        with old.transaction():
            old._conn.execute(
                "INSERT INTO agent_tasks(id,agent_id,type,status,created_at,created_epoch,result_json) "
                "VALUES('task','agent','inventory_collection','succeeded','fixture',?,?)", (time.time(), '{"fixture":1}'),
            )
        old.close()
    upgraded = Database(path)
    try:
        assert upgraded.get_task("task")["result"] == {"fixture": 1}
        assert upgraded.get_meta("migration:017_endpoint_task_delivery") == "applied"
        plan = upgraded._conn.execute(
            "EXPLAIN QUERY PLAN SELECT id FROM agent_tasks WHERE agent_id=? AND status='pending' "
            "ORDER BY priority,created_epoch,id LIMIT 1", ("agent",),
        ).fetchall()
        assert any("idx_endpoint_task_pending" in row[3] for row in plan)
    finally:
        upgraded.close()


def test_slow_screenshot_and_heartbeat_do_not_block_other_deliveries(full_client, tmp_path, monkeypatch):
    import threading

    agent_id, token = enroll(full_client)
    agent = make_agent(tmp_path, agent_id=agent_id, token=token)
    spool = agent._ensure_spool()
    agent._submit_result("normal", True, {"value": 42}, None)
    agent._submit_result("large", True, {"value": "image fixture"}, None, lane="screenshots")
    spool.put_metrics(agent_id, [{"metric_key": "system.cpu.utilization_percent", "value_numeric": 25}])
    entered, release = threading.Event(), threading.Event()
    normal, metrics = threading.Event(), threading.Event()
    monkeypatch.setattr(agent, "_inventory_worker", lambda: None)

    def request(method, path, payload=None):
        if path in {"/api/agent/v1/tasks/large/result", "/api/agent/v1/heartbeat"}:
            entered.set()
            release.wait(5)
            raise endpoint.ApiError(0, category="read_timeout")
        if path.endswith("/metrics"):
            metrics.set()
            return {"ack": {"agent_id": agent_id, "delivery_id": payload["delivery_id"], "status": "stored"}}
        if path.endswith("/normal/result"):
            normal.set()
            return {"ack": {"agent_id": agent_id, "task_id": "normal", "result_id": payload["result_id"],
                            "status": "stored"}}
        return {"task": None}

    monkeypatch.setattr(agent, "_quick_ips", list)
    agent.client = Mock(request=request)
    agent._periodic = True
    try:
        agent._start_workers()
        assert entered.wait(2)
        assert normal.wait(2) and metrics.wait(2)
        assert agent.poll_and_execute_task() is False
    finally:
        release.set()
        agent.shutdown(timeout=3)
    assert agent.spool is None and agent._workers == []


def test_screenshot_backpressure_leaves_capacity_for_normal_and_control(tmp_path):
    spool = endpoint.ResultSpool(tmp_path / "state", max_pending=8, max_bytes=12 * 1024 * 1024)
    reserve = endpoint.NORMAL_RESULT_RESERVATION_BYTES
    try:
        assert spool.begin("large", "agent")
        assert not spool.has_screenshot_capacity()
        for index in range(6):
            assert spool.begin(f"small-{index}", "agent", reserve=reserve)
        assert not spool.has_capacity(reserve)
        assert spool.begin("control", "agent", reserve=reserve, control=True)
        assert not spool.has_capacity(reserve, control=True)
    finally:
        spool.close()
