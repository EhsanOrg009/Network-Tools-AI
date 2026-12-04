"""Isolated browser QA server. All evidence and model responses are synthetic.

Run with uv run python scripts/serve_dashboard_fixture.py. Never uses the
operator's database, credentials, EVE file, or Ollama generation endpoint.
"""
import json
import os
import secrets
import threading
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal
import tempfile

state = Path(tempfile.mkdtemp(prefix="netagent-dashboard-qa-"))
# Importing netagent.main also constructs its module-level ASGI app. Use
# an empty private working directory so even that app cannot read .env.
os.chdir(state)
os.environ["DATABASE_PATH"] = str(state / "import.sqlite3")
os.environ["TASK_SIGNING_V2_KEY_PATH"] = str(state / "import-signing.key")

from netagent.main import create_app
from netagent.config import Settings
from netagent.security import hash_secret
from netagent.collectors.suricata import parse_eve_line, store_event
from netagent.services.ai_analysis import AlertAnalysisWorker


class FixtureLLM:
    model = "synthetic-browser-test"

    def __init__(self):
        self.endpoint_ready = threading.Event()
        self.endpoint_ready.set()
        self.fail_endpoint = False

    def connection_status(self):
        return {"ok": True, "detail": "synthetic_fixture"}

    def chat(self, messages, **kwargs):
        if messages[0]["content"].startswith("Assess the health of an endpoint"):
            if not self.endpoint_ready.wait(15) or self.fail_endpoint:
                return "{}"
            evidence = json.loads(messages[-1]["content"])
            start, end = evidence["requested_interval"]
            metric = next(row for row in evidence["evidence"] if row["type"] == "metric" and row["summary"]["count"])
            return json.dumps({"health": "warning", "summary": "QA endpoint evidence reviewed.", "correlations": [],
                "recommendations": [], "findings": [{"title": "QA resource finding", "category": "data_quality",
                    "kind": "observation", "severity": "info", "description": "Collected fixture metrics are available.",
                    "evidence": [metric["ref"]], "start": start, "end": end, "confidence": "high",
                    "possible_causes": [], "next_steps": [], "needs_more_data": False}]})
        if "defensive monitoring analyst" in messages[0]["content"]:
            evidence = json.loads(messages[-1]["content"])["evidence"]
            return json.dumps({"summary": "شواهد آزمایشی رخداد بررسی شد.", "observed_facts": ["ثبت امضا روی حسگر آزمایشی"],
                "hypotheses": [], "alternative_hypotheses": [], "severity_assessment": "نیازمند بررسی مدیر",
                "confidence": "unknown", "evidence_alert_ids": [evidence["samples"][0]["alert_id"]],
                "investigation_steps": ["بازبینی شواهد اصلی"], "suggested_remediation": [],
                "missing_information": ["هویت دستگاه"], "change_since_previous": "ارزیابی شواهد نسخهٔ جاری"})
        return json.dumps({"summary": "تحلیل آزمایشی: تطابق قانون در شواهد این رویداد دیده شد.",
                           "importance": "medium", "evidence": ["دادهٔ ساختگی آزمون مرورگر"],
                           "anomaly_likelihood": "low", "confidence": "medium",
                           "recommendation": "بازبینی زمینهٔ سرویس و ادامهٔ پایش."})


token = secrets.token_urlsafe(32)
settings = Settings(_env_file=None, database_path=state / "fixture.sqlite3",
                    task_signing_v2_key_path=state / "signing.key", task_signing_key="synthetic-browser-qa-key", admin_api_token=token,
                    suricata_eve_path=state / "eve.json", llm_enabled=False, enable_monitor=False,
                    monitor_cidrs="192.0.2.0/24", llm_model=FixtureLLM.model,
                    ai_analysis_poll_seconds=1, task_signing_allow_legacy=False)
app = create_app(settings, start_monitor=False)
db = app.state.db
now = datetime.now(timezone.utc)
for i in range(1, 126):
    stamp = now - timedelta(minutes=126 - i)
    payload = {"timestamp": stamp.isoformat(), "event_type": "alert", "flow_id": i,
               "src_ip": f"192.0.2.{i % 40 + 1}", "dest_ip": "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
               "src_port": 51000 + i, "dest_port": 443, "proto": "TCP", "app_proto": "tls",
               "alert": {"signature": ["ET POLICY Unusual TLS Client Handshake", "ET SCAN Potential Network Scan", "SURICATA TLS Certificate Validation", "DNS Query to Uncommon Domain"][i % 4],
                         "signature_id": 2100000 + i % 4, "severity": i % 4 + 1, "action": "allowed"}}
    raw = json.dumps(payload)
    if i == 1:
        payload["alert"]["signature"] = "QA archived event 100%_rule"
        raw = json.dumps(payload)
    event, error = parse_eve_line(raw)
    assert error is None
    store_event(db, event, raw)

for i, platform in enumerate(["Windows", "Linux", "Linux", "macOS"], 1):
    aid = f"agt_qa_{i}"
    agent_token = secrets.token_urlsafe(32)
    capabilities = ["inventory_collection", "connectivity_diagnostic"]
    if i == 2:
        capabilities.extend(("screenshot", "task_signing_v2"))
        (state / "agent-token").write_text(agent_token)
        (state / "agent-token").chmod(0o600)
    hostname = ["workstation-finance-01", "gateway-observability-01", "very-long-endpoint-hostname-in-network-operations.example.test", "design-station-04"][i - 1]
    db.create_agent(agent_id=aid, token_hash=hash_secret(agent_token), hostname=hostname,
                    platform=platform, agent_version="qa-fixture", origin="browser-test", heartbeat_interval=30,
                    capabilities=capabilities)
    db.agent_heartbeat(aid, claimed_ips=[f"192.0.2.{i + 10}"])
    db.store_inventory(aid, {"hostname": hostname, "os_name": platform, "os_version": "test", "arch": "x86_64",
                            "interfaces": [{"name": "eth0", "ipv4": [f"192.0.2.{i + 10}"], "ipv6": [], "mac": "02:00:00:00:00:01", "up": True, "prefixlen": 24}],
                            "routes": [], "dns_servers": ["192.0.2.1"], "services": []})
    db.record_network_observations(aid, [{"interface": "eth0", "cidr": "192.0.2.0/24", "classification": "private", "connected": True}])
    if i == 3:
        with db.transaction():
            last = now - timedelta(hours=2)
            db._conn.execute("UPDATE endpoint_agents SET last_heartbeat_at=?, last_heartbeat_epoch=? WHERE id=?",
                             (last.isoformat(), last.timestamp(), aid))
    db.upsert_host(f"192.0.2.{i + 10}", hostname=hostname)

# Deterministic observations relative to fixture startup, through the real MetricStore.
def seed_performance(agent_id, anchor, lag):
    run = str(int(anchor.timestamp() * 1_000_000))
    db.store_inventory(agent_id, {"os_name": "Linux", "monitored_services": ["sshd", "chronyd"],
        "interfaces": [{"name": name, "ifindex": index, "ipv4": [f"192.0.2.{index}"], "ipv6": [],
                        "classification": kind, "mac": f"02:00:00:00:00:{index:02x}"}
                       for name, index, kind in [("eth0", 2, "ethernet"), ("wg0", 3, "vpn")]]})
    store = app.state.metric_store
    for step, offset in enumerate([-7200, -7170, *range(-600, 0, 30), -2]):
        epoch = anchor.timestamp() + offset - lag
        samples = []

        def add(key, value, kind="host", identifier="", **metadata):
            meta = {"os": "linux", "collection_status": "available", **metadata}
            samples.append({"metric_key": key, "resource_type": kind, "resource_name": identifier,
                            "ts_epoch": epoch, "metadata": meta,
                            "value_text" if isinstance(value, str) else "value_numeric": value})

        cpu = [22, 28, 47, 38, 63, 51, 36, 42][step % 8]
        ram = [51, 54, 60, 58, 55, 53][step % 6]
        add("system.cpu.utilization", cpu)
        add("system.cpu.logical_cores", 2)
        add("system.cpu.iowait_percent", 3)
        add("system.cpu.load", 0.75)
        if step == 0:
            add("system.cpu.load15", 0.5)  # A stale individual gauge on the online agent.
        for core in range(2):
            add("system.cpu.core.utilization_percent", cpu + 2 * core, "cpu", f"cpu{core}")
        for key, value in {"total": 16 * 2**30, "used_bytes": (16 * 2**30 * ram) // 100,
                           "available": 16 * 2**30 - (16 * 2**30 * ram) // 100, "used_percent": ram}.items():
            add("system.memory." + key, value)
        for key in ("total_bytes", "used_bytes", "free_bytes", "used_percent"):
            add("system.swap." + key, None if key == "used_percent" else 0, collection_status="not_configured")
        for index, (device, mount, used) in enumerate([("sda", "/", 56), ("sdb", "/srv", 93)], 1):
            for field, value in {"total_bytes": 100 * 2**30, "used_bytes": used * 2**30,
                                 "available_bytes": (100-used) * 2**30, "used_percent": used}.items():
                add("system.disk.filesystem." + field, value, "filesystem", f"fs:{index:024x}",
                    display_name=mount, device="/dev/" + device, fstype="ext4")
            for field, rate in [("read_bytes", 8192), ("write_bytes", 4096), ("read_ops_total", 8), ("write_ops_total", 4)]:
                add("system.disk.io." + field, (10000 + offset) * rate * index, "disk", f"disk:{device}",
                    display_name=device, counter_epoch=run, monotonic_seconds=10000 + offset)
        for index, name in enumerate(["eth0", "wg0"], 2):
            identity = {"display_name": name, "ifindex": index}
            for field, rate in [("rx_bytes", 1024), ("tx_bytes", 512), ("rx_packets", 6), ("tx_packets", 4),
                                ("rx_errors_total", 0), ("tx_errors_total", 0), ("rx_dropped_total", 1), ("tx_dropped_total", 0)]:
                add("network.interface." + field, (10000 + offset) * rate * index, "interface", f"if:{name}",
                    **identity, counter_epoch=run, monotonic_seconds=10000 + offset)
            for field in ("admin_state", "oper_state"):
                add("network.interface." + field, "up", "interface", f"if:{name}", **identity)
            if name == "eth0":
                add("network.interface.link_speed_bps", 1_000_000_000, "interface", f"if:{name}", **identity, link_speed_reliable=True)
        add("system.service.status", "RUNNING", "service", "sshd")
        for category in ("cpu", "memory", "filesystem", "disk_io", "network", "service"):
            add("system.collector.status", "available", "collector", category)
        add("system.collector.status", "permission_denied", "collector", "sensor", collection_status="permission_denied",
            reason="fixture sensor access denied")
        add("system.collector.status", "not_configured", "collector", "swap", collection_status="not_configured")
        store.ingest_agent_delivery(samples, agent_id=agent_id, delivery_id=f"fixture-{run}-{step}",
                                    allowed_services=["sshd", "chronyd"])

db.create_enrollment_request(request_id="enr_qa", identity_key_hash=hash_secret(secrets.token_urlsafe(32)),
                             hostname="new-office-endpoint", platform={"os_family": "Windows", "arch": "x86_64"},
                             agent_version="qa", claimed_ips=["192.0.2.90"], mac="02:00:00:00:00:90", gateway="192.0.2.1", ttl_seconds=3600)
db.record_audit(actor="browser-qa", action="qa.fixture_created", target="isolated-test-store")
model = FixtureLLM()
worker = AlertAnalysisWorker(db, settings, model)
app.state.llm = model
app.state.ai_worker = worker
lifespan = app.router.lifespan_context


@asynccontextmanager
async def qa_lifespan(application):
    async with lifespan(application):
        worker.start()
        try:
            yield
        finally:
            assert worker.stop()


app.router.lifespan_context = qa_lifespan

# Fixture-only ingestion endpoint for checking ON/OFF against a running worker.
from fastapi import Depends
from netagent.api.admin_routes import admin_access


@app.post("/__qa__/performance", dependencies=[Depends(admin_access)])
def prepare_performance():
    anchor = datetime.now(timezone.utc)
    db.agent_heartbeat("agt_qa_1", claimed_ips=["192.0.2.11"])
    db.agent_heartbeat("agt_qa_2", claimed_ips=["192.0.2.12"])
    seed_performance("agt_qa_2", anchor, 0)
    seed_performance("agt_qa_3", anchor, 2 * 3600)
    return {"ready": True}


@app.post("/__qa__/endpoint/{action}", dependencies=[Depends(admin_access)])
def endpoint_fixture(action: Literal["seed", "hold", "release", "fail", "disable", "enable"]):
    if action == "seed":
        prepare_performance()
        model.endpoint_ready.set()
        model.fail_endpoint = False
        settings.allow_admin_screenshot = True
        anchor = datetime.now(timezone.utc).timestamp() - 2
        for index in range(6):
            db.insert_traffic_samples("agt_qa_2", [{"interface": "eth0", "rx_bytes": index * 8192,
                "tx_bytes": index * 4096, "connections": [
                    {"local": "192.0.2.12:55000", "remote": "198.51.100.8:443", "state": "ESTAB"},
                ]}], collected_epoch=anchor - (5 - index) * 30)
        with db.transaction():
            db._conn.execute("UPDATE agent_traffic_samples SET ts='09:02' WHERE agent_id=? AND epoch=?",
                             ("agt_qa_2", anchor - 90))
    elif action == "hold":
        model.endpoint_ready.clear()
    elif action == "release":
        model.endpoint_ready.set()
    elif action == "fail":
        model.fail_endpoint = True
    elif action == "disable":
        app.state.ai_worker = None
    elif action == "enable":
        app.state.ai_worker = worker
    return {"ready": True}


@app.post("/__qa__/intelligence", dependencies=[Depends(admin_access)])
def seed_intelligence():
    anchor = datetime.now(timezone.utc).isoformat()
    for i in range(7):
        raw = json.dumps({"timestamp": anchor, "event_type": "alert", "flow_id": 4200+i,
            "in_iface": "qa0", "sensor_name": "qa-sensor", "src_ip": "192.0.2.41", "dest_ip": "198.51.100.8",
            "src_port": 49000+i, "dest_port": 443, "proto": "TCP", "app_proto": "tls", "direction": "outbound",
            "alert": {"signature_id": 4242 if i<6 else 4343, "signature": "QA repeated TLS" if i<6 else "QA second indicator",
                      "category": "Fixture", "severity": 1, "action": "allowed"}})
        event, error = parse_eve_line(raw)
        assert not error
        store_event(db, event, raw)
    return {"ready": True}


@app.post("/__qa__/event", dependencies=[Depends(admin_access)])
def qa_event():
    current = datetime.now(timezone.utc).isoformat()
    raw = json.dumps({"timestamp": current, "event_type": "alert", "flow_id": secrets.randbits(48),
                      "src_ip": "192.0.2.42", "dest_ip": "192.0.2.1", "proto": "TCP",
                      "alert": {"signature": "Synthetic QA event", "signature_id": 2999999,
                                "severity": 2, "action": "allowed"}})
    event, error = parse_eve_line(raw)
    assert not error
    store_event(db, event, raw)
    return {"alert_id": db.query_alerts(limit=1)[0][0]["id"]}

(state / "token").write_text(token)
(state / "token").chmod(0o600)
Path(os.environ.get("DASHBOARD_QA_STATE_PATH", "/tmp/netagent-dashboard-qa-state")).write_text(str(state))

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8765, log_level="warning")
