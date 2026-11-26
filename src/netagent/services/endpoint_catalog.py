"""Native endpoint definitions for the existing Metric Item catalog.

Legacy foundation keys keep their units and identity; no alias series are
introduced for the suggested spelling of an already registered metric.
This module contains configuration, not another Metric Item abstraction.
"""

from __future__ import annotations

import json
import re

SERVICE_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9@._:-]{0,127}\Z")
CATEGORIES = ("cpu", "memory", "swap", "filesystem", "disk_io", "network", "service", "sensor")
DEFAULT_INTERVALS = dict(cpu=15, memory=30, swap=30, filesystem=60, disk_io=15, network=15, service=30, sensor=60)
COLLECTOR_STATES = ("available", "unavailable", "unsupported", "permission_denied", "error", "not_configured")
RESOURCE_LIMITS = dict(cpu=512, interface=128, disk=128, filesystem=128, service=64, sensor=64, collector=16)


def configured_services(raw: str | list[str]) -> list[str]:
    values = raw if isinstance(raw, list) else (raw or "").split(",")
    names = []
    for value in values:
        if not isinstance(value, str):
            raise ValueError("service identifiers must be strings")
        name = value.strip()
        if not name:
            continue
        if not SERVICE_IDENTIFIER.fullmatch(name):
            raise ValueError("invalid monitored service identifier")
        if name not in names:
            names.append(name)
        if len(names) > 32:
            raise ValueError("at most 32 services may be monitored")
    return names


# key, human name, description, unit, resource type, category, supported OSes.
_ROWS = [
    ("system.cpu.utilization", "مصرف پردازنده", "Busy CPU time excluding idle and Linux iowait, from valid cumulative deltas", "percent", "host", "cpu", "linux windows"),
    ("system.cpu.core.utilization_percent", "مصرف هسته پردازنده", "Per logical core CPU utilization; native Windows groups up to 64 processors", "percent", "cpu", "cpu", "linux windows"),
    ("system.cpu.logical_cores", "تعداد هسته‌های منطقی", "Number of logical processors exposed to the endpoint", "count", "host", "cpu", "linux windows"),
    ("system.cpu.idle_percent", "بیکاری پردازنده", "Idle CPU time only; Linux iowait is reported separately", "percent", "host", "cpu", "linux windows"),
    ("system.cpu.iowait_percent", "انتظار I/O پردازنده", "Linux CPU iowait delta; decreases invalidate the observation", "percent", "host", "cpu", "linux"),
    ("system.cpu.load", "میانگین بار یک دقیقه‌ای", "Linux runnable/uninterruptible load average over one minute", "load", "host", "cpu", "linux"),
    ("system.cpu.load5", "میانگین بار پنج دقیقه‌ای", "Linux five minute load average", "load", "host", "cpu", "linux"),
    ("system.cpu.load15", "میانگین بار پانزده دقیقه‌ای", "Linux fifteen minute load average", "load", "host", "cpu", "linux"),
    ("system.cpu.processor_queue_length", "طول صف پردازنده", "Windows processor queue length, optional CIM provider; not load average", "count", "host", "cpu", "windows"),
    ("system.uptime_seconds", "مدت روشن بودن سیستم", "Elapsed time since OS boot", "seconds", "host", "cpu", "linux windows"),
    ("system.memory.total", "کل حافظه RAM", "Total physical memory in bytes", "bytes", "host", "memory", "linux windows"),
    ("system.memory.available", "حافظه در دسترس", "Physical memory available for allocation; old Linux estimates are labelled", "bytes", "host", "memory", "linux windows"),
    ("system.memory.used_bytes", "حافظه مصرفی", "Total physical memory minus available memory", "bytes", "host", "memory", "linux windows"),
    ("system.memory.used_percent", "درصد مصرف RAM", "100 * (total - available) / total physical memory", "percent", "host", "memory", "linux windows"),
    ("system.swap.total_bytes", "ظرفیت Swap یا Pagefile", "Linux configured swap or Windows allocated pagefiles (MiB provider precision)", "bytes", "host", "swap", "linux windows"),
    ("system.swap.used_bytes", "Swap مصرفی", "Linux used swap or Windows CurrentUsage pagefiles", "bytes", "host", "swap", "linux windows"),
    ("system.swap.free_bytes", "Swap آزاد", "Configured swap/pagefile capacity minus current usage", "bytes", "host", "swap", "linux windows"),
    ("system.swap.used_percent", "درصد مصرف Swap", "Used/configured swap; unavailable for zero configured capacity", "percent", "host", "swap", "linux windows"),
    ("system.disk.filesystem.total_bytes", "ظرفیت فایل‌سیستم", "Filesystem total capacity; one resource per mount/volume", "bytes", "filesystem", "filesystem", "linux windows"),
    ("system.disk.filesystem.used_bytes", "فضای مصرفی فایل‌سیستم", "Total capacity minus free blocks, including privileged free space", "bytes", "filesystem", "filesystem", "linux windows"),
    ("system.disk.filesystem.available_bytes", "فضای قابل استفاده", "Capacity available to the collecting account; excludes reserved blocks/quotas", "bytes", "filesystem", "filesystem", "linux windows"),
    ("system.disk.filesystem.used_percent", "درصد مصرف فایل‌سیستم", "Used/total filesystem capacity; unavailable at zero capacity", "percent", "filesystem", "filesystem", "linux windows"),
    ("system.disk.io.read_bytes", "بایت خوانده‌شده از دیسک", "Cumulative completed read bytes; Linux diskstats sectors are 512 bytes", "bytes", "disk", "disk_io", "linux windows"),
    ("system.disk.io.write_bytes", "بایت نوشته‌شده روی دیسک", "Cumulative completed write bytes, no partition/whole-disk double count", "bytes", "disk", "disk_io", "linux windows"),
    ("system.disk.io.read_ops_total", "عملیات خواندن دیسک", "Cumulative completed read operations", "count", "disk", "disk_io", "linux windows"),
    ("system.disk.io.write_ops_total", "عملیات نوشتن دیسک", "Cumulative completed write operations", "count", "disk", "disk_io", "linux windows"),
    ("system.disk.io.read_time_ms_total", "زمان خواندن دیسک", "Cumulative Linux read time in milliseconds", "ms", "disk", "disk_io", "linux"),
    ("system.disk.io.write_time_ms_total", "زمان نوشتن دیسک", "Cumulative Linux write time in milliseconds", "ms", "disk", "disk_io", "linux"),
    ("system.disk.io.busy_time_ms_total", "زمان مشغولی دیسک", "Linux diskstats busy milliseconds; derived utilization is approximate", "ms", "disk", "disk_io", "linux"),
    ("network.interface.rx_bytes", "بایت دریافت‌شده", "Cumulative per-interface received bytes", "bytes", "interface", "network", "linux windows"),
    ("network.interface.tx_bytes", "بایت ارسال‌شده", "Cumulative per-interface transmitted bytes", "bytes", "interface", "network", "linux windows"),
    ("network.interface.rx_packets", "بسته دریافت‌شده", "Cumulative per-interface received packets", "packets", "interface", "network", "linux windows"),
    ("network.interface.tx_packets", "بسته ارسال‌شده", "Cumulative per-interface transmitted packets", "packets", "interface", "network", "linux windows"),
    ("network.interface.rx_errors_total", "خطای دریافت", "Cumulative received packet errors, if exposed", "count", "interface", "network", "linux windows"),
    ("network.interface.tx_errors_total", "خطای ارسال", "Cumulative transmitted packet errors, if exposed", "count", "interface", "network", "linux windows"),
    ("network.interface.rx_dropped_total", "بسته حذف‌شده در دریافت", "Cumulative receive discards/drops, if exposed", "count", "interface", "network", "linux windows"),
    ("network.interface.tx_dropped_total", "بسته حذف‌شده در ارسال", "Cumulative transmit discards/drops, if exposed", "count", "interface", "network", "linux windows"),
    ("network.interface.errors", "مجموع خطاهای رابط", "RX plus TX errors, only when both are known", "count", "interface", "network", "linux windows"),
    ("network.interface.drops", "مجموع حذف بسته رابط", "RX plus TX drops, only when both are known", "count", "interface", "network", "linux windows"),
    ("network.interface.link_speed", "سرعت پیوند به Mbps", "Legacy nominal link speed in Mbps; unknown speeds are unavailable", "mbps", "interface", "network", "linux windows"),
    ("network.interface.link_speed_bps", "سرعت پیوند به bps", "Reliable nominal link capacity; no default speed is assumed", "bps", "interface", "network", "linux windows"),
    ("network.interface.oper_state", "وضعیت عملیاتی رابط", "OS operational state; unknown never means down", "state", "interface", "network", "linux windows"),
    ("network.interface.admin_state", "وضعیت اداری رابط", "Read-only OS administrative state", "state", "interface", "network", "linux windows"),
    ("system.service.status", "وضعیت سرویس", "Allowlisted service state only; no control or process enumeration", "state", "service", "service", "linux windows"),
    ("system.service.enabled", "راه‌اندازی سرویس", "Configured service startup state; static/manual/unknown stay distinct", "state", "service", "service", "linux windows"),
    ("system.sensor.temperature_celsius", "دمای حسگر", "Optional readable thermal/hwmon sensor; no privileged tools", "celsius", "sensor", "sensor", "linux"),
    ("system.collector.status", "وضعیت جمع‌آورنده", "Capability and collection result for each configured native category", "state", "collector", "collector", "linux windows"),
]


def _definition(row):
    key, name, description, unit, resource_type, category, operating_systems = row
    counter = ".io." in key or (key.startswith("network.interface.") and unit in ("bytes", "packets", "count"))
    data_type = "state" if unit == "state" else ("counter" if counter else "numeric")
    validation = {"min": -50 if unit == "celsius" else 0}
    if unit in {"bytes", "count", "packets"}:
        validation["integer"] = True
    if unit == "percent":
        validation["max"] = 100
    elif unit == "celsius":
        validation["max"] = 150
    elif counter:
        validation["max"] = 2**64 - 1
    if key == "system.cpu.logical_cores":
        validation.update(min=1, max=4096)
    states = {
        "system.collector.status": COLLECTOR_STATES,
        "system.service.status": ("RUNNING", "STOPPED", "START_PENDING", "STOP_PENDING", "UNKNOWN", "UNAVAILABLE"),
        "system.service.enabled": ("enabled", "enabled-runtime", "disabled", "static", "masked", "indirect", "manual", "unknown", "unavailable"),
        "network.interface.oper_state": ("up", "down", "unknown", "dormant", "notpresent", "lowerlayerdown", "testing"),
        "network.interface.admin_state": ("up", "down", "unknown"),
    }
    if key in states:
        validation["states"] = list(states[key])
    return dict(key=key, name=name, description=description, data_type=data_type, unit=unit,
                collection_source="agent_push", interval_seconds=DEFAULT_INTERVALS.get(category, 30),
                resource_type=resource_type, metadata=dict(category=category, os=operating_systems.split(),
                semantics="state" if data_type == "state" else ("counter" if counter else "gauge"),
                endpoint_native=True, validation=validation))


ENDPOINT_ITEMS = {row[0]: _definition(row) for row in _ROWS}


def seed_endpoint_items(connection):
    """Add missing items and metadata, preserving administrator type/unit/cadence."""
    for definition in ENDPOINT_ITEMS.values():
        connection.execute("""INSERT OR IGNORE INTO metric_items
            (key,name,description,data_type,unit,collection_source,interval_seconds,enabled,
             resource_type,metadata_json,created_at,updated_at)
            VALUES(?,?,?,?,?,?,?,1,?,?,datetime('now'),datetime('now'))""",
            tuple(definition[k] for k in ("key", "name", "description", "data_type", "unit", "collection_source", "interval_seconds", "resource_type")) +
            (json.dumps(definition["metadata"]),))
        row = connection.execute("SELECT metadata_json FROM metric_items WHERE key=?", (definition["key"],)).fetchone()
        existing = json.loads(row[0]) if row[0] else {}
        metadata = {**definition["metadata"], **existing}
        # Correct the supplied native semantics while preserving unrelated metadata.
        metadata["validation"] = {**definition["metadata"]["validation"], **existing.get("validation", {})}
        metadata["endpoint_native"] = True
        connection.execute("UPDATE metric_items SET metadata_json=? WHERE key=?",
                           (json.dumps(metadata), definition["key"]))
