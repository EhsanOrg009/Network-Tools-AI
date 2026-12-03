"""Repeatable Endpoint Agent API benchmark over ASGI and a temporary WAL database."""

from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import random
import statistics
import struct
import sys
import tempfile
import time
from unittest.mock import patch
import zlib


def png_fixture(width=512, height=512):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    rng = random.Random(365)
    rows = b"".join(b"\0" + rng.randbytes(width * 3) for _ in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">2I5B", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def distribution(samples):
    ordered = sorted(samples)
    return {
        "median_ms": round(statistics.median(ordered) * 1000, 3),
        "p95_ms": round(ordered[max(0, (95 * len(ordered) + 99) // 100 - 1)] * 1000, 3),
    }


def sample(operation, rounds):
    times, sizes = [], []
    for index in range(rounds):
        started = time.perf_counter()
        response = operation(index)
        times.append(time.perf_counter() - started)
        if response is not None:
            response.raise_for_status()
            sizes.append(len(response.content))
    return {**distribution(times), **({"median_response_bytes": int(statistics.median(sizes))} if sizes else {})}


def seed_history(db, agents, rows_per_agent):
    now = time.time()
    iso = datetime.fromtimestamp(now - 300, timezone.utc).isoformat()
    with db.transaction():
        db._conn.executemany(
            "INSERT INTO agent_tasks(id,agent_id,type,status,created_at,created_epoch,expiry_epoch) "
            "VALUES(?,?, 'inventory_collection',?,?,?,?)",
            ((f"old_{agent}_{row}", agent, "succeeded", iso, now - 300 + row / rows_per_agent, now - 200)
             for agent in agents for row in range(rows_per_agent)),
        )
        # Applicable pending tasks age out while the idle poller considers a
        # separate agent. Future pending rows make a full expiration probe costly.
        db._conn.executemany(
            "INSERT INTO agent_tasks(id,agent_id,type,status,created_at,created_epoch,expiry_epoch) "
            "VALUES(?,?, 'inventory_collection','pending',?,?,?)",
            ((f"future_{agent}_{row}", agent, iso, now - 300, now + 3600)
             for agent in agents for row in range(30)),
        )
    return now, iso


def benchmark(root, count, rounds, rows_per_agent):
    from fastapi.testclient import TestClient
    import endpoint_agent
    from netagent.config import Settings
    from netagent.main import create_app
    from netagent.security import hash_secret

    cfg = Settings(
        database_path=root / "endpoint.sqlite3", llm_enabled=False, enable_monitor=False,
        monitoring_scheduler_enabled=False, allow_auto_registration=True,
        registration_rate_limit_per_hour=1000, admin_api_token="bench-admin-token-" + "0" * 32,
        task_signing_key="bench-signing-key-" + "0" * 32, allow_admin_screenshot=True,
        allow_admin_python_console=True, _env_file=None,
    )
    admin = {"Authorization": "Bearer " + cfg.admin_api_token}
    app = create_app(cfg, start_monitor=False)
    db = app.state.db
    agents = [f"bench_agent_{index}" for index in range(count)]
    headers = {}
    for agent in [*agents, "idle"]:
        token = f"bench-agent-token-{agent}"
        headers[agent] = {"Authorization": f"Bearer {token}"}
        db.create_agent(
            agent_id=agent, hostname=agent, platform="Windows", token_hash=hash_secret(token),
            agent_version="bench", origin="fixture", heartbeat_interval=30,
            capabilities=["inventory", "screenshot", "console", "task_signing_v2"],
        )
    now, iso = seed_history(db, agents, rows_per_agent)
    target = agents[0]
    auth = headers[target]
    agent_base, admin_base = "/api/agent/v1", "/api/admin/v1"
    results = {}
    png = png_fixture()
    encoded = base64.b64encode(png).decode("ascii")
    heartbeat = {"agent_version": "bench", "hostname": target, "platform": {"os_family": "Windows"},
                 "claimed_ips": ["192.0.2.20"], "capabilities": ["inventory", "screenshot", "console", "task_signing_v2"]}
    inventory = {"hostname": target, "platform": {"os_family": "Windows"},
                 "interfaces": [{"name": "Ethernet", "ipv4": ["192.0.2.20"],
                                 "connected_networks": ["192.0.2.0/24"]}],
                 "optional_stats": {"fixture": "x" * 4096}}
    traffic = {"interfaces": [{"interface": "Ethernet", "rx_bytes": 12000, "tx_bytes": 8000}],
               "connections": [{"local": "192.0.2.20:54321", "remote": "192.0.2.15:443", "state": "ESTAB"}]}
    metrics = {"samples": [{"metric_key": "system.cpu.utilization_percent", "value_numeric": 42.0,
                            "ts_epoch": now - 1} for _ in range(10)]}
    upload = {"ok": True, "result": {"ok": True, "format": "png", "data_base64": encoded, "size_bytes": len(png)}}
    with TestClient(app) as client:
        def post(path, body, agent=auth):
            return client.post(agent_base + path, headers=agent, json=body)

        def get_admin(path):
            return client.get(admin_base + path, headers=admin)

        def create_shot():
            response = client.post(f"{admin_base}/agents/{target}/screenshot", headers=admin)
            response.raise_for_status()
            task_id = response.json()["task_id"]
            # Select exactly this measurement's task. Its dispatch overhead
            # is measured separately from the binary upload.
            with db.transaction():
                db._conn.execute("UPDATE agent_tasks SET status='dispatched', dispatched_at=? WHERE id=?", (iso, task_id))
            return task_id

        for index in range(12):
            post(f"/tasks/{create_shot()}/result", {**upload, "result_id": f"setup_screenshot_{index:04d}"}).raise_for_status()
        shot = create_shot()
        post(f"/tasks/{shot}/result", {**upload, "result_id": "benchmark_screenshot_example"}).raise_for_status()

        def registration(index):
            return post("/register", {"request_id": f"{count*10000+index:032x}",
                                      "identity_key_hash": hashlib.sha256(f"{count}-{index}".encode()).hexdigest(),
                                      "hostname": "bench-new"}, {})

        results["register"] = sample(registration, rounds)
        for route, body in [("heartbeat", heartbeat), ("inventory", inventory), ("metrics", metrics), ("traffic", traffic)]:
            results[route] = sample(lambda _, p=route, b=body: post("/" + p, b), rounds)
            results[route]["request_bytes"] = len(json.dumps(body, separators=(",", ":")).encode())

        results["idle_task_poll"] = sample(
            lambda _: client.get(agent_base + "/tasks/next", headers=headers["idle"]), rounds,
        )
        workers = min(count, 8)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            auths = [headers[agent] for agent in agents]
            started = time.perf_counter()
            concurrent = list(pool.map(lambda hdr: client.get(agent_base + "/tasks/next", headers=hdr), auths))
            for response in concurrent:
                response.raise_for_status()
            results["concurrent_poll"] = {"agents": count, "parallelism": workers,
                                          "total_ms": round((time.perf_counter() - started) * 1000, 3)}

        def new_diagnostic(index):
            db.create_task(task_id=f"fresh_{index}", agent_id="idle", type="inventory_collection",
                           params={}, origin="bench", created_by="bench", priority=0, ttl_seconds=600, timeout_seconds=30)

        for index in range(rounds):
            new_diagnostic(index)
        results["task_dispatch"] = sample(
            lambda _: client.get(agent_base + "/tasks/next", headers=headers["idle"]), rounds,
        )
        results["result_upload"] = sample(
            lambda index: post(f"/tasks/fresh_{index}/result",
                               {"result_id": f"bench_diagnostic_{index:04d}", "ok": True, "result": {"value": 42}},
                               headers["idle"]), rounds,
        )

        screenshot_uploads = []
        for index in range(rounds):
            task_id = create_shot()
            started = time.perf_counter()
            response = post(f"/tasks/{task_id}/result", {**upload, "result_id": f"bench_screenshot_{index:04d}"})
            screenshot_uploads.append(time.perf_counter() - started)
            response.raise_for_status()
        results["screenshot_upload"] = distribution(screenshot_uploads)
        results["screenshot_upload"]["png_bytes"] = len(png)
        results["screenshot_upload"]["base64_bytes"] = len(encoded)
        results["screenshot_retrieve"] = sample(lambda _: get_admin(f"/agents/{target}/screenshot/{shot}"), rounds)
        results["task_list"] = sample(lambda _: get_admin(f"/tasks?agent_id={target}&limit=50"), rounds)
        results["screenshot_status"] = sample(lambda _: get_admin(f"/tasks/{shot}?compact=true"), rounds)
        results["agent_list"] = sample(lambda _: get_admin("/agents?limit=100"), rounds)
        results["agent_detail_default"] = sample(lambda _: get_admin(f"/agents/{target}?inventory=true"), rounds)
        results["agent_detail_latest"] = sample(
            lambda _: get_admin(f"/agents/{target}?inventory=true&inventory_history=false"), rounds,
        )
        results["agent_performance"] = sample(
            lambda _: client.get(f"/api/dashboard/v1/agents/{target}/performance?include_history=false", headers=admin),
            rounds,
        )

        with db.transaction():
            db._conn.executemany(
                "INSERT INTO agent_tasks(id,agent_id,type,status,created_at,created_epoch,expiry_epoch) "
                "VALUES(?, 'idle', 'inventory_collection', 'pending',?,?,?)",
                ((f"expired_{row}", iso, now - 300, now - 200) for row in range(512)),
            )
        times = []
        processed = calls = 0
        while True:
            started = time.perf_counter()
            expired = db.expire_due_tasks()
            times.append(time.perf_counter() - started)
            calls += 1
            processed += expired
            if not expired:
                break
        results["expire_512"] = {"total_ms": round(sum(times) * 1000, 3), "largest_call_ms": round(max(times) * 1000, 3),
                                 "calls_including_final_empty": calls, "rows": processed}
        due_index = db._conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_endpoint_task_due'"
        ).fetchone()
        expiry_from = "agent_tasks INDEXED BY idx_endpoint_task_due" if due_index else "agent_tasks"
        for name, query, params in [
            ("task_history", "SELECT id,created_epoch FROM agent_tasks WHERE agent_id=? ORDER BY created_epoch DESC LIMIT 50", (target,)),
            ("task_claim", "SELECT id FROM agent_tasks WHERE agent_id=? AND status='pending' AND expiry_epoch>? "
             "ORDER BY priority,created_epoch,id LIMIT 1", (target, now)),
            ("task_expiration", f"SELECT id FROM {expiry_from} WHERE status IN ('pending','dispatched') AND expiry_epoch IS NOT NULL "
             "AND expiry_epoch<=? ORDER BY expiry_epoch,id LIMIT 64", (now,)),
            ("agent_order", "SELECT id FROM endpoint_agents ORDER BY last_heartbeat_epoch DESC LIMIT 100", ()),
            ("console_sessions", "SELECT id FROM console_sessions WHERE agent_id=? ORDER BY created_epoch DESC LIMIT 50", (target,)),
        ]:
            results.setdefault("query_plans", {})[name] = [row[3] for row in db._conn.execute("EXPLAIN QUERY PLAN " + query, params)]

    command_times, startup_times = [], []
    for index in range(min(rounds, 12)):
        session = endpoint_agent.ConsoleSession(f"benchmark_{index}")
        started = time.perf_counter()
        try:
            session.start()
            if not session.ready.wait(5):
                raise RuntimeError("interpreter startup timed out")
            startup_times.append(time.perf_counter() - started)
            started = time.perf_counter()
            outcome = session.execute("value = 40; value + 2", 2)
            command_times.append(time.perf_counter() - started)
            if outcome.get("result_repr") != "42":
                raise RuntimeError("interpreter did not return a result")
        finally:
            session.kill()
    results["console_process_start_linux"] = distribution(startup_times)
    results["console_cell_linux"] = distribution(command_times)

    def mock_capture(argv, **kwargs):
        env = kwargs.get("env") or {}
        if "NETAGENT_CAPTURE_FILE" in env:
            Path(env["NETAGENT_CAPTURE_FILE"]).write_bytes(png)
            return 0, "", ""
        return 0, encoded[:256 * 1024], ""

    started = time.perf_counter()
    with patch.object(endpoint_agent, "IS_WINDOWS", True), patch.object(endpoint_agent, "_run_cmd", mock_capture):
        simulated = endpoint_agent.capture_screen({}, 30)
    results["windows_capture_mock"] = {"duration_ms": round((time.perf_counter() - started) * 1000, 3),
                                       "expected_bytes": len(png), "captured_bytes": simulated.get("size_bytes"),
                                       "complete_png": base64.b64decode(simulated.get("data_base64", "")) == png}
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--agents", type=int, nargs="+", default=[1, 16, 100])
    parser.add_argument("--rounds", type=int, default=20)
    parser.add_argument("--history-per-agent", type=int, default=250)
    args = parser.parse_args()
    repo = args.repo.resolve()
    sys.path[:0] = [str(repo), str(repo / "src")]
    with tempfile.TemporaryDirectory(prefix="netagent-endpoint-bench-") as directory:
        root = Path(directory)
        os.environ["DATABASE_PATH"] = str(root / "import.sqlite3")
        os.environ["LLM_ENABLED"] = "false"
        os.chdir(root)
        report = {str(count): benchmark(root / str(count), count, args.rounds, args.history_per_agent)
                  for count in args.agents}
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
