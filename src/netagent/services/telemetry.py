"""Bounded, read-only endpoint views using the existing MetricStore and inventory."""

from __future__ import annotations

import math
import re
import time
from datetime import datetime, timezone
from typing import Any

from netagent.config import Settings
from netagent.database import Database
from netagent.services.agents import agent_public_view
from netagent.services.endpoint_history import MAX_HOURS, history_points
from netagent.services.endpoint_catalog import CATEGORIES, ENDPOINT_ITEMS, configured_services
from netagent.services.metric_store import MetricStore, counter_rates

TELEMETRY_CATEGORIES = CATEGORIES


def _iso_from_epoch(epoch):
    if epoch is None:
        return None
    return datetime.fromtimestamp(float(epoch), tz=timezone.utc).isoformat(timespec="microseconds")


def compute_counter_rates(samples):
    """Compatibility entry point; rate semantics are owned by MetricStore."""
    return counter_rates(samples)


def _series_map_by_resource(series, prefix_or_keys):
    result = {}
    for row in series:
        key = row["metric_key"]
        if (key.startswith(prefix_or_keys) if isinstance(prefix_or_keys, str) else key in prefix_or_keys):
            result.setdefault(row.get("resource_name") or "", {})[key] = row
    return result


def _metric_view(key, row, item, *, now, online, operating_system):
    definition = ENDPOINT_ITEMS.get(key, {})
    metadata = (row or {}).get("metadata") or {}
    epoch = (row or {}).get("last_epoch")
    interval = getattr(item, "interval_seconds", definition.get("interval_seconds", 60))
    stale = epoch is None or now-epoch > max(30, interval*3)
    raw_status = metadata.get("collection_status", "available")
    supported = definition.get("metadata", {}).get("os", [])
    if item is not None and not item.enabled:
        raw_status = "not_configured"
    elif operating_system and supported and operating_system not in supported:
        raw_status = "unsupported"
    elif epoch is None:
        raw_status = "never_collected"
    elif (row or {}).get("last_value_numeric") is None and (row or {}).get("last_value_text") is None and raw_status == "available":
        raw_status = "unavailable"
    if metadata.get("resource_active") is False and raw_status == "available":
        raw_status = "unavailable"
    status = raw_status
    if raw_status == "available":
        status = "agent_offline" if not online else ("stale" if stale else "available")
    return {"key": key, "value_numeric": (row or {}).get("last_value_numeric") if raw_status == "available" or raw_status == "not_configured" else None,
            "value_text": (row or {}).get("last_value_text"), "unit": getattr(item, "unit", definition.get("unit")),
            "status": status, "raw_status": raw_status, "stale": stale, "agent_offline": not online,
            "last_seen_at": _iso_from_epoch(epoch), "last_success_at": _iso_from_epoch((row or {}).get("last_success_epoch")),
            "interval_seconds": interval, "reason": metadata.get("reason"), "metadata": metadata}


def build_agent_telemetry_bundle(db: Database, metric_store: MetricStore, settings: Settings, agent_id: str, *,
                                 hours: int = 24, now_epoch: float | None = None, points: int = 240,
                                 include_history: bool = True,
                                 interface_resource: str | None = None, disk_resource: str | None = None,
                                 traffic_only: bool = False) -> dict[str, Any] | None:
    agent = db.get_agent(agent_id)
    if agent is None:
        return None
    if (not 1 <= hours <= 168 and hours != MAX_HOURS) or not 2 <= points <= 1000:
        raise ValueError("bounded hours/points required")
    now = float(now_epoch if now_epoch is not None else time.time())
    if not math.isfinite(now):
        raise ValueError("invalid observation time")
    start = now-hours*3600
    agent_status = agent_public_view(agent, settings)["status"]
    online = agent_status == "active"
    family = str(agent.get("platform") or "").lower()
    operating_system = "windows" if "win" in family else ("linux" if "linux" in family else None)
    catalog = {item.key: item for item in metric_store.list_items()}
    series = metric_store.query_series(agent_id=agent_id, resource_type="interface" if traffic_only else None, limit=8193)
    truncated = len(series) > 8192
    series = series[:8192]
    # Agent push identity has no host_ip; unrelated administrator host series
    # cannot replace the endpoint's native latest values in this view.
    series = [row for row in series if row.get("host_ip") is None and row["metric_key"] in ENDPOINT_ITEMS
              and row["resource_type"] == ENDPOINT_ITEMS[row["metric_key"]]["resource_type"]]
    last_epoch = max((row["last_epoch"] for row in series if row.get("last_epoch") is not None), default=None)
    last_success = max((row["last_success_epoch"] for row in series if row.get("last_success_epoch") is not None), default=None)
    freshness = "agent_offline" if not online else ("never_collected" if last_epoch is None else
                ("stale" if now-last_epoch > max(30, min((row.get("interval_seconds") or 60 for row in series), default=60)*3) else "fresh"))
    inventory_record = db.get_latest_inventory(agent_id) or {}
    inventory = inventory_record.get("inventory") or {}
    inventory_interfaces = [row for row in inventory.get("interfaces", []) if isinstance(row, dict) and row.get("name")][:64]

    def view(key, row=None):
        return _metric_view(key, row, catalog.get(key), now=now, online=online, operating_system=operating_system)

    series_ids = {(row["metric_key"], row["resource_name"]): row["id"] for row in series}
    history_truncated = False

    def history(mapping, resource_name=""):
        nonlocal history_truncated
        if not include_history:
            return []
        result = {}
        for key, field in mapping:
            series_id = series_ids.get((key, resource_name))
            if series_id is None:
                continue
            rows, capped = history_points(db, series_id, start, now, points, interval=settings.agent_metrics_interval_seconds)
            history_truncated |= capped
            for row in rows:
                record = result.setdefault(row["bucket"], {
                    "ts": row["ts"], "ts_epoch": row["ts_epoch"], **{f: None for _, f in mapping}
                })
                if row["ts_epoch"] >= record["ts_epoch"]:
                    record.update(ts=row["ts"], ts_epoch=row["ts_epoch"])
                record[field] = row["average"]
                record[field + "_peak"] = row["maximum"]
        return [result[bucket] for bucket in sorted(result)]

    def resources(prefix_or_keys, resource_type, fields, limit):
        grouped = _series_map_by_resource([r for r in series if r["resource_type"] == resource_type], prefix_or_keys)
        resources = []
        for identifier, rows in grouped.items():
            if not identifier:
                continue
            latest = max(rows.values(), key=lambda row: row["last_epoch"] if row.get("last_epoch") is not None else -math.inf)
            meta = latest.get("metadata") or {}
            metrics = {key: view(key, rows.get(key)) for field, key in fields}
            resources.append({"resource_id": identifier, "name": meta.get("display_name") or identifier,
                **{field: metrics[key]["value_text" if catalog.get(key) and catalog[key].data_type == "state" else "value_numeric"] for field, key in fields},
                "metrics": metrics, "metadata": meta, "last_seen_at": _iso_from_epoch(latest.get("last_epoch")),
                "last_success_at": _iso_from_epoch(max((r["last_success_epoch"] for r in rows.values() if r.get("last_success_epoch") is not None), default=None)),
                "stale": all(metric["stale"] for metric in metrics.values()), "resource_active": meta.get("resource_active", True)})
        resources.sort(key=lambda row: (not row["resource_active"], row["stale"], row["name"], row["resource_id"]))
        return resources[:limit], len(resources) > limit

    rate_since = max(start, now - 168 * 3600)
    batched_rates: dict[int, float | None] | None = None
    if hasattr(metric_store, "latest_counter_rates"):
        counter_keys = {
            "network.interface.rx_bytes", "network.interface.tx_bytes",
            *(
                ()
                if traffic_only
                else (
                    "system.disk.io.read_bytes", "system.disk.io.write_bytes",
                    "system.disk.io.read_ops_total", "system.disk.io.write_ops_total",
                    "system.disk.io.busy_time_ms_total",
                )
            ),
        }
        candidate_ids = [
            row["id"] for row in series
            if row["metric_key"] in counter_keys and row.get("resource_name")
        ]
        batched_rates = metric_store.latest_counter_rates(
            candidate_ids, since_epoch=rate_since, until_epoch=now
        )

    def latest_rate(key, identifier):
        if batched_rates is not None:
            sid = series_ids.get((key, identifier))
            return batched_rates.get(sid) if sid is not None else None
        rates = metric_store.query_counter_rates(metric_key=key, agent_id=agent_id, resource_name=identifier,
                                                 since_epoch=rate_since, until_epoch=now, points=2)
        return rates[-1]["rate_per_sec"] if rates else None

    interface_fields = (("rx_bytes_total", "network.interface.rx_bytes"), ("tx_bytes_total", "network.interface.tx_bytes"),
                        ("rx_packets_total", "network.interface.rx_packets"), ("tx_packets_total", "network.interface.tx_packets"),
                        *((field, "network.interface."+field) for field in ("rx_errors_total", "tx_errors_total", "rx_dropped_total", "tx_dropped_total")),
                        ("errors_total", "network.interface.errors"), ("drops_total", "network.interface.drops"),
                        ("link_speed_bps", "network.interface.link_speed_bps"), ("link_speed_mbps", "network.interface.link_speed"),
                        ("oper_state", "network.interface.oper_state"), ("admin_state", "network.interface.admin_state"))
    interfaces, interface_truncated = resources("network.interface.", "interface", interface_fields, 64)
    matched_inventory = set()
    for interface in interfaces:
        meta = interface["metadata"]
        match = next((row for row in inventory_interfaces if
            (meta.get("interface_guid") and str(row.get("interface_guid", "")).strip("{}").lower() == str(meta["interface_guid"]).strip("{}").lower()) or
            (meta.get("ifindex") is not None and row.get("ifindex") == meta["ifindex"])), None)
        match = match or next((row for row in inventory_interfaces if row["name"] == interface["name"]), {})
        if match:
            matched_inventory.add(match["name"])
        interface.update(mac=match.get("mac"), ipv4=match.get("ipv4") or [], ipv6=match.get("ipv6") or [],
                         classification=match.get("classification"), inventory_collected_at=inventory_record.get("collected_at"))
        for field, key in (("rx_rate_bps", "network.interface.rx_bytes"), ("tx_rate_bps", "network.interface.tx_bytes")):
            rate = latest_rate(key, interface["resource_id"]) if interface["metrics"][key]["raw_status"] == "available" else None
            interface[field] = rate*8 if rate is not None else None
        if interface["link_speed_bps"] is None and interface["link_speed_mbps"] is not None:
            interface["link_speed_bps"] = interface["link_speed_mbps"]*1_000_000
        if interface["link_speed_mbps"] is None and interface["link_speed_bps"] is not None:
            interface["link_speed_mbps"] = interface["link_speed_bps"]/1_000_000
        speed = interface["link_speed_bps"]
        directions_known = interface["rx_rate_bps"] is not None and interface["tx_rate_bps"] is not None
        traffic_fresh = all(not interface["metrics"][key]["stale"] for key in ("network.interface.rx_bytes", "network.interface.tx_bytes"))
        peak = max(interface["rx_rate_bps"], interface["tx_rate_bps"]) if directions_known else None
        speed_metrics = (interface["metrics"]["network.interface.link_speed_bps"], interface["metrics"]["network.interface.link_speed"])
        speed_fresh = any(metric["raw_status"] == "available" and not metric["stale"] and (metric.get("metadata") or {}).get("link_speed_reliable") is True for metric in speed_metrics)
        interface["bandwidth_utilization_percent"] = peak*100/speed if online and traffic_fresh and peak is not None and speed and speed_fresh and 0 <= peak <= speed else None
    for row in inventory_interfaces:
        if row["name"] not in matched_inventory and len(interfaces) < 64:
            interfaces.append({"resource_id": None, "name": row["name"], **{field: None for field, key in interface_fields},
                "metrics": {key: view(key) for field, key in interface_fields}, "mac": row.get("mac"), "ipv4": row.get("ipv4") or [],
                "ipv6": row.get("ipv6") or [], "classification": row.get("classification"), "rx_rate_bps": None, "tx_rate_bps": None,
                "bandwidth_utilization_percent": None, "last_seen_at": None, "last_success_at": None, "stale": True, "resource_active": True, "metadata": {}})

    metric_interfaces = [row for row in interfaces if row["resource_id"]]
    selected_interface = interface_resource or next((row["resource_id"] for row in metric_interfaces if row["resource_active"]), None)
    if interface_resource and not any(row["resource_id"] == interface_resource for row in metric_interfaces):
        raise ValueError("unknown interface resource for this agent")
    interface_history = history((("network.interface.rx_bytes", "rx_bytes_per_sec"), ("network.interface.tx_bytes", "tx_bytes_per_sec")), selected_interface) if selected_interface else []
    for row in interface_history:
        row.update(interface=selected_interface, rx_rate_bps_peak=8*row["rx_bytes_per_sec_peak"] if row.get("rx_bytes_per_sec_peak") is not None else None,
                   tx_rate_bps_peak=8*row["tx_bytes_per_sec_peak"] if row.get("tx_bytes_per_sec_peak") is not None else None,
                   rx_rate_bps=row["rx_bytes_per_sec"]*8 if row["rx_bytes_per_sec"] is not None else None,
                   tx_rate_bps=row["tx_bytes_per_sec"]*8 if row["tx_bytes_per_sec"] is not None else None)
    network_view = {
        "agent_id": agent_id, "agent_status": agent_status, "hours": hours, "points": points,
        "generated_at": _iso_from_epoch(now), "interfaces": interfaces,
        "interface_history": interface_history, "interface_history_resource": selected_interface,
    }
    if traffic_only:
        return {**network_view, "history_truncated": history_truncated}

    host_rows = {row["metric_key"]: row for row in series if row["resource_type"] == "host" and not row["resource_name"]}
    host_metrics = {key: view(key, host_rows.get(key)) for key, definition in ENDPOINT_ITEMS.items() if definition["resource_type"] == "host"}
    uptime = inventory.get("uptime_seconds")
    if host_metrics["system.uptime_seconds"]["raw_status"] == "never_collected" and isinstance(uptime, (int, float)) and not isinstance(uptime, bool) and math.isfinite(uptime) and uptime >= 0:
        epoch = inventory.get("collected_at_epoch")
        try:
            epoch = float(epoch) if epoch is not None else datetime.fromisoformat(inventory_record["collected_at"]).timestamp()
            if not math.isfinite(epoch):
                raise ValueError("invalid inventory timestamp")
        except (KeyError, TypeError, ValueError):
            epoch = None
        if epoch is not None:
            metric = view("system.uptime_seconds", {"last_epoch": epoch, "last_success_epoch": epoch,
                "last_value_numeric": uptime, "metadata": {"collection_status": "available", "source": "inventory"}})
            metric["interval_seconds"] = settings.agent_inventory_interval_seconds
            metric["stale"] = now-epoch > max(30, settings.agent_inventory_interval_seconds*3)
            metric["status"] = "agent_offline" if not online else ("stale" if metric["stale"] else "available")
            host_metrics["system.uptime_seconds"] = metric

    collector_rows = _series_map_by_resource(series, {"system.collector.status"})
    collector_statuses = {}
    for category in CATEGORIES:
        row = collector_rows.get(category, {}).get("system.collector.status")
        metric = view("system.collector.status", row)
        state = (row or {}).get("last_value_text")
        if row and state:
            metric["raw_status"] = state
            metric["status"] = ("agent_offline" if not online else "stale") if state == "available" and (not online or metric["stale"]) else state
        elif any(r["metric_key"] in ENDPOINT_ITEMS and ENDPOINT_ITEMS[r["metric_key"]]["metadata"]["category"] == category for r in series):
            relevant = [r for r in series if r["metric_key"] in ENDPOINT_ITEMS and ENDPOINT_ITEMS[r["metric_key"]]["metadata"]["category"] == category]
            latest = max(relevant, key=lambda row: row.get("last_epoch") or -math.inf)
            metric = view(latest["metric_key"], latest)
        collector_statuses[category] = metric

    filesystems, fs_truncated = resources("system.disk.filesystem.", "filesystem", tuple((field, "system.disk.filesystem."+field)
        for field in ("total_bytes", "used_bytes", "available_bytes", "used_percent")), 64)
    disks, disk_truncated = resources("system.disk.io.", "disk", (
        ("read_bytes_total", "system.disk.io.read_bytes"), ("write_bytes_total", "system.disk.io.write_bytes"),
        *((field, "system.disk.io."+field) for field in ("read_ops_total", "write_ops_total", "read_time_ms_total", "write_time_ms_total", "busy_time_ms_total"))), 64)

    for disk in disks:
        for field, key in (("read_bytes_per_sec", "system.disk.io.read_bytes"), ("write_bytes_per_sec", "system.disk.io.write_bytes"),
                           ("read_iops", "system.disk.io.read_ops_total"), ("write_iops", "system.disk.io.write_ops_total")):
            disk[field] = latest_rate(key, disk["resource_id"]) if disk["metrics"][key]["raw_status"] == "available" else None
        busy = latest_rate("system.disk.io.busy_time_ms_total", disk["resource_id"]) if disk["metrics"]["system.disk.io.busy_time_ms_total"]["raw_status"] == "available" else None
        disk["busy_percent"] = busy/10 if busy is not None and 0 <= busy <= 1000 else None

    services, service_truncated = resources({"system.service.status", "system.service.enabled"}, "service",
        (("state", "system.service.status"), ("enabled", "system.service.enabled")), 32)
    service_allowlist = set(configured_services(getattr(settings, "agent_monitored_services", "")) + configured_services(inventory.get("monitored_services", [])))
    if operating_system == "windows":
        service_allowlist = {name.lower() for name in service_allowlist}
    for service in services:
        service["configured"] = service["resource_id"] in service_allowlist
        if not service["configured"]:
            service["resource_active"] = False
    sensors, sensor_truncated = resources({"system.sensor.temperature_celsius"}, "sensor",
        (("temperature_celsius", "system.sensor.temperature_celsius"),), 32)
    cores, core_truncated = resources({"system.cpu.core.utilization_percent"}, "cpu",
        (("utilization_percent", "system.cpu.core.utilization_percent"),), 256)
    cores.sort(key=lambda row: int(re.search(r"(\d+)$", row["name"])[1]) if re.search(r"(\d+)$", row["name"]) else 999999)

    root = next((row for row in filesystems if row["name"] in {"/", "C:"} and row["resource_active"]), None)
    aliases = dict(cpu_utilization_percent="system.cpu.utilization", cpu_idle_percent="system.cpu.idle_percent",
        cpu_iowait_percent="system.cpu.iowait_percent", cpu_load1="system.cpu.load", cpu_load5="system.cpu.load5", cpu_load15="system.cpu.load15",
        cpu_logical_cores="system.cpu.logical_cores", processor_queue_length="system.cpu.processor_queue_length", uptime_seconds="system.uptime_seconds",
        memory_total_bytes="system.memory.total", memory_available_bytes="system.memory.available", memory_used_bytes="system.memory.used_bytes",
        memory_used_percent="system.memory.used_percent", swap_total_bytes="system.swap.total_bytes", swap_used_bytes="system.swap.used_bytes",
        swap_free_bytes="system.swap.free_bytes", swap_used_percent="system.swap.used_percent")
    summary_metrics = {field: host_metrics[key] for field, key in aliases.items()}
    summary = {field: metric["value_numeric"] for field, metric in summary_metrics.items()}
    summary.update(primary_filesystem_name=root["name"] if root else None, primary_filesystem_used_percent=root["used_percent"] if root else None)

    selected_disk = disk_resource or next((row["resource_id"] for row in disks if row["resource_active"]), None)
    if disk_resource and not any(row["resource_id"] == disk_resource for row in disks):
        raise ValueError("unknown disk resource for this agent")
    disk_history = history((("system.disk.io.read_bytes", "read_bytes_per_sec"), ("system.disk.io.write_bytes", "write_bytes_per_sec")), selected_disk) if selected_disk else []

    filesystem = root or next((row for row in filesystems if row["resource_active"]), None)
    filesystem_history = history((("system.disk.filesystem.used_percent", "used_percent"),),
                                 filesystem["resource_id"]) if filesystem else []
    return {**network_view, "freshness": freshness,
            "last_collected_at": _iso_from_epoch(last_epoch), "last_collected_epoch": last_epoch,
            "last_successful_collection_at": _iso_from_epoch(last_success),
            "metrics_interval_seconds": settings.agent_metrics_interval_seconds, "collector_statuses": collector_statuses,
            "summary": summary, "summary_metrics": summary_metrics,
            "cpu": {"cores": cores, "history": history((("system.cpu.utilization", "utilization"), ("system.cpu.idle_percent", "idle"),
                                                         ("system.cpu.iowait_percent", "iowait"), ("system.cpu.load", "load1")))},
            "memory": {"history": history((("system.memory.used_percent", "memory_used_percent"), ("system.swap.used_percent", "swap_used_percent"),
                                           ("system.memory.used_bytes", "memory_used_bytes"), ("system.memory.available", "memory_available_bytes")))},
            "filesystems": filesystems, "filesystem_history": filesystem_history,
            "filesystem_history_name": filesystem["name"] if filesystem else None, "disks": disks, "disk_history": disk_history, "disk_history_resource": selected_disk,
            "services": services, "configured_services": sorted(service_allowlist), "sensors": sensors,
            "truncated": truncated or fs_truncated or disk_truncated or interface_truncated or service_truncated or sensor_truncated or core_truncated,
            "history_truncated": history_truncated,
            "history_sampling": "sample_average_and_peak; UTC hourly rollups and bounded raw observations"}
