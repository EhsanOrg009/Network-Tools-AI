"""Bounded historical summaries for the native endpoint Metric Store."""

from __future__ import annotations

import json
import math
import sqlite3
from datetime import datetime, timezone
from typing import Any

from netagent.config import Settings

from netagent.database import Database
from netagent.services.endpoint_catalog import ENDPOINT_ITEMS

HOUR = 3600
MAX_HOURS = 720
NATIVE_NUMERIC = {key: item for key, item in ENDPOINT_ITEMS.items() if item["data_type"] != "state"}
# Both clauses are shared by scheduled and administrator-confirmed housekeeping.
SUMMARIZED_SAMPLE = """source='agent' AND EXISTS (
    SELECT 1 FROM endpoint_metric_rollups r
    WHERE r.series_id=metric_samples.series_id
      AND r.bucket<=metric_samples.ts_epoch AND r.bucket>metric_samples.ts_epoch-3600)
    AND id <= (SELECT sample_id FROM endpoint_metric_progress WHERE id=1)"""
NATIVE_NUMERIC_SAMPLE = """source='agent' AND EXISTS (
    SELECT 1 FROM metric_series ms JOIN metric_items mi ON mi.key=ms.metric_key
    WHERE ms.id=metric_samples.series_id AND ms.agent_id IS NOT NULL AND ms.host_ip IS NULL
      AND ms.resource_type=mi.resource_type AND ms.metric_key IN (%s))""" % ",".join(
    "'" + key + "'" for key in NATIVE_NUMERIC
)

METRIC_PURGE_ELIGIBILITY = f"NOT ({NATIVE_NUMERIC_SAMPLE}) OR ({SUMMARIZED_SAMPLE})"

# Per-hour mergeable 5-percentage-point histogram. Non-percent series retain exact extrema.
PERCENT_BUCKETS = 21


def utc(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def bucket_start(epoch: float) -> int:
    return math.floor(epoch / HOUR) * HOUR


def _empty() -> dict[str, Any]:
    return dict(samples=0, count=0, total=0.0, minimum=None, maximum=None,
                min_at=None, peak_at=None, peak_id=None, histogram=None)


def add_value(summary: dict, value: float | None, epoch: float, sample_id: int, percent: bool) -> None:
    summary["samples"] += 1
    if value is None or not math.isfinite(value) or abs(value) > 1e100:
        return
    summary["count"] += 1
    summary["total"] += value
    if summary["minimum"] is None or value < summary["minimum"]:
        summary.update(minimum=value, min_at=epoch)
    if summary["maximum"] is None or value > summary["maximum"]:
        summary.update(maximum=value, peak_at=epoch, peak_id=sample_id)
    if percent:
        if summary["histogram"] is None:
            summary["histogram"] = [0] * PERCENT_BUCKETS
        summary["histogram"][min(PERCENT_BUCKETS - 1, max(0, int(value / 5)))] += 1


def merge_summary(target: dict, row: dict) -> None:
    for key in ("samples", "count", "total"):
        target[key] += row[key]
    if row["minimum"] is not None and (target["minimum"] is None or row["minimum"] < target["minimum"]):
        target.update(minimum=row["minimum"], min_at=row["min_at"])
    if row["maximum"] is not None and (target["maximum"] is None or row["maximum"] > target["maximum"]):
        target.update(maximum=row["maximum"], peak_at=row["peak_at"], peak_id=row["peak_id"])
    if row["histogram"] is not None:
        base = target["histogram"] or [0] * PERCENT_BUCKETS
        target["histogram"] = [a + b for a, b in zip(base, row["histogram"], strict=True)]


def describe(summary: dict) -> dict:
    count = summary["count"]
    result = {key: summary[key] for key in ("samples", "count", "minimum", "maximum", "min_at", "peak_at", "peak_id")}
    result["average"] = summary["total"] / count if count else None
    result["p95_upper"] = None
    running = 0
    for index, amount in enumerate(summary["histogram"] or []):
        running += amount
        if running >= math.ceil(count * 0.95):
            result["p95_upper"] = min(100, (index + 1) * 5)
            break
    return result


def read_window(db: Database, series_id: int, start: float, end: float, *, limit: int = 1500,
                rollups: bool = True, interval: int = 60) -> tuple[list[tuple[float, dict]], bool]:
    """Use full UTC hours when available and bounded raw samples for other hours.

    A partially requested hour can require raw observations that have aged out.
    Callers own the range and report the coverage and any read cap.
    """
    from netagent.services.metric_store import counter_rates

    first_hour = math.ceil(start / HOUR) * HOUR
    last_hour = bucket_start(end)
    with db.read_connection() as sql:
        definition = sql.execute(
            "SELECT metric_key FROM metric_series WHERE id=?", (series_id,)
        ).fetchone()
        if definition is None or definition["metric_key"] not in NATIVE_NUMERIC:
            return [], False
        item = NATIVE_NUMERIC[definition["metric_key"]]
        counter = item["data_type"] == "counter"
        percent = item["unit"] == "percent"
        finished = sql.execute("""SELECT bucket,samples,count,total,minimum,maximum,min_at,peak_at,peak_id,histogram
              FROM endpoint_metric_rollups WHERE series_id=? AND bucket>=? AND bucket<?
              ORDER BY bucket""", (series_id, first_hour, last_hour)).fetchall() if rollups else []
        # Use up to three index ranges. In the middle, only pending samples and
        # hours still awaiting their first materialized observation need raw reads.
        windows = [(start, end)]
        if rollups and first_hour < last_hour:
            windows = [(start, first_hour), (first_hour, last_hour), (last_hour, end)]
        raw = []
        for lo, hi in windows:
            if len(raw) > limit:
                break
            middle = rollups and first_hour < last_hour and lo == first_hour and hi == last_hour
            remaining = limit + 1 - len(raw)
            if middle and finished:
                # Retention can remove old rollups while installations retaining
                # raw indefinitely still have older samples before the first hour.
                earliest = finished[0]["bucket"]
                if earliest > lo:
                    raw.extend(_raw_rows(sql, series_id, lo, earliest, remaining))
                    remaining = limit + 1 - len(raw)
                pending = sql.execute("SELECT sample_id FROM endpoint_metric_progress WHERE id=1").fetchone()[0]
                if remaining and pending < sql.execute("SELECT COALESCE(MAX(id),0) FROM metric_samples").fetchone()[0]:
                    raw.extend(sql.execute("""SELECT id,ts_epoch,value_numeric,metadata_json
                        FROM metric_samples WHERE series_id=? AND id>? AND source='agent'
                        AND ts_epoch>=? AND ts_epoch<? ORDER BY id LIMIT ?""",
                        (series_id, pending, earliest, hi, remaining)).fetchall())
                continue
            raw.extend(_raw_rows(sql, series_id, lo, hi, remaining))
        truncated = len(raw) > limit
        raw = sorted(raw[:limit], key=lambda row: (row["ts_epoch"], row["id"]))
        rate_rows = []
        if counter and raw:
            # Include the real predecessor of each portion before deriving a
            # rate. Never bridge raw boundaries over already summarized hours.
            last_seen = None
            item_interval = sql.execute("""SELECT mi.interval_seconds FROM metric_series ms
                JOIN metric_items mi ON mi.key=ms.metric_key WHERE ms.id=?""", (series_id,)).fetchone()[0]
            max_gap = max(180, interval * 3, item_interval * 3)
            for row in raw:
                if last_seen is None or row["ts_epoch"] - last_seen > max_gap or (
                    rollups and bucket_start(last_seen) != bucket_start(row["ts_epoch"])
                ):
                    predecessor = sql.execute("""SELECT id,ts_epoch,value_numeric,metadata_json
                        FROM metric_samples WHERE series_id=? AND source='agent' AND ts_epoch<?
                        AND ts_epoch>=? ORDER BY ts_epoch DESC,id DESC LIMIT 1""",
                        (series_id, row["ts_epoch"], row["ts_epoch"] - max_gap)).fetchone()
                    if predecessor is not None:
                        rate_rows.append(predecessor)
                rate_rows.append(row)
                last_seen = row["ts_epoch"]
    points = [(row["bucket"], {**dict(row), "histogram": json.loads(row["histogram"]) if row["histogram"] else None})
              for row in finished]
    decoded = {row["ts_epoch"]: {**dict(row), "metadata": json.loads(row["metadata_json"] or "{}")} for row in (rate_rows or raw)}
    rates = {point["ts_epoch"]: point["rate_per_sec"] for point in counter_rates(list(decoded.values()))
             if point.get("dt", math.inf) <= max_gap} if counter and raw else {}
    unique_raw = {row["ts_epoch"]: row for row in raw}
    for epoch, row in unique_raw.items():
        value = rates.get(epoch) if counter else numeric_value(row["value_numeric"], decoded[epoch]["metadata"])
        stats = _empty()
        add_value(stats, value, epoch, row["id"], percent)
        points.append((epoch, stats))
    return sorted(points, key=lambda pair: pair[0]), truncated


def _raw_rows(sql, series_id, start, end, limit):
    return sql.execute("""SELECT id,ts_epoch,value_numeric,metadata_json
        FROM metric_samples WHERE series_id=? AND source='agent' AND ts_epoch>=? AND ts_epoch<?
        ORDER BY ts_epoch DESC,id DESC LIMIT ?""", (series_id, start, end, limit)).fetchall()


def numeric_value(value: float | None, metadata: dict) -> float | None:
    if metadata.get("collection_status", "available") in {"available", "not_configured"} and metadata.get("resource_active", True):
        return value
    return None


def history_points(db: Database, series_id: int, start: float, end: float, points: int, *, interval: int) -> tuple[list[dict], bool]:
    rows, truncated = read_window(db, series_id, start, end, limit=1500, rollups=end - start > 2 * HOUR, interval=interval)
    width = (end - start) / (points - 1)
    grouped: dict[int, dict] = {}
    for epoch, stats in rows:
        bucket = min(points - 1, int((epoch - start) / width))
        record = grouped.setdefault(bucket, {"ts_epoch": epoch, "stats": _empty()})
        record["ts_epoch"] = max(record["ts_epoch"], epoch)
        merge_summary(record["stats"], stats)
    return ([{"bucket": bucket, "ts_epoch": row["ts_epoch"], "ts": utc(row["ts_epoch"]), **describe(row["stats"])}
             for bucket, row in sorted(grouped.items())], truncated)


def _save_rollups(sql: sqlite3.Connection, summaries: dict[tuple[int, int], dict]) -> None:
    for (series_id, hour), summary in summaries.items():
        previous = sql.execute("""SELECT samples,count,total,minimum,maximum,min_at,peak_at,peak_id,histogram
            FROM endpoint_metric_rollups WHERE series_id=? AND bucket=?""", (series_id, hour)).fetchone()
        if previous is not None:
            merge_summary(summary, {**dict(previous), "histogram": json.loads(previous["histogram"] or "null")})
        sql.execute("""INSERT OR REPLACE INTO endpoint_metric_rollups
            (series_id,bucket,samples,count,total,minimum,maximum,min_at,peak_at,peak_id,histogram)
            VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (series_id, hour, *(summary[k] for k in (
                "samples", "count", "total", "minimum", "maximum", "min_at", "peak_at", "peak_id")),
             json.dumps(summary["histogram"]) if summary["histogram"] else None))


def materialize(db: Database, settings: Settings, now: float) -> int:
    """A durable append cursor and a short write transaction bound each pass."""
    from netagent.services.endpoint_anomalies import Detector
    from netagent.services.metric_store import counter_rates

    detector = Detector(db, settings, now)
    sql = db._conn
    summaries: dict[tuple[int, int], dict] = {}
    tails: dict[int, dict | None] = {}
    with db.transaction():
        progress = sql.execute("SELECT sample_id FROM endpoint_metric_progress WHERE id=1").fetchone()[0]
        rows = sql.execute("""SELECT s.*,ms.metric_key,ms.agent_id,ms.host_ip,ms.resource_type,ms.resource_name,
                   mi.interval_seconds FROM metric_samples s JOIN metric_series ms ON ms.id=s.series_id
                   JOIN metric_items mi ON mi.key=ms.metric_key
                   WHERE s.id>? ORDER BY s.id LIMIT ?""", (progress, settings.endpoint_history_batch)).fetchall()
        for row in rows:
            series_id, epoch, key = row["series_id"], row["ts_epoch"], row["metric_key"]
            item = ENDPOINT_ITEMS.get(key)
            if (item is None or not row["agent_id"] or row["host_ip"] is not None or
                    row["source"] != "agent" or row["resource_type"] != item["resource_type"]):
                continue
            metadata = json.loads(row["metadata_json"] or "{}")
            value = numeric_value(row["value_numeric"], metadata)
            max_gap = max(180, 3 * settings.agent_metrics_interval_seconds, 3 * row["interval_seconds"])
            if item["data_type"] == "counter":
                if series_id not in tails:
                    previous = sql.execute("SELECT observation FROM endpoint_metric_tails WHERE series_id=?", (series_id,)).fetchone()
                    tails[series_id] = json.loads(previous["observation"]) if previous else None
                previous = tails[series_id]
                current = {"id": row["id"], "ts_epoch": epoch, "value_numeric": value,
                           "metadata": {k: metadata[k] for k in ("monotonic_seconds", "counter_epoch",
                                        "counter_value_decimal", "collection_status") if k in metadata}}
                value = None
                if previous is None or epoch > previous["ts_epoch"]:
                    if previous is not None and epoch - previous["ts_epoch"] <= max_gap:
                        rate = counter_rates([previous, current])[-1]
                        if rate.get("dt", math.inf) <= max_gap:
                            value = rate["rate_per_sec"]
                    tails[series_id] = current
            if item["data_type"] != "state":
                summary = summaries.setdefault((series_id, bucket_start(epoch)), _empty())
                add_value(summary, value, epoch, row["id"], item["unit"] == "percent")
            if settings.endpoint_anomalies_enabled and now - max(900, max_gap) <= epoch <= now:
                detector.observe(row, value, metadata, max_gap)
        _save_rollups(sql, summaries)
        sql.executemany("INSERT OR REPLACE INTO endpoint_metric_tails(series_id,observation) VALUES(?,?)",
                        ((series_id, json.dumps(tail)) for series_id, tail in tails.items() if tail is not None))
        if rows:
            sql.execute("UPDATE endpoint_metric_progress SET sample_id=? WHERE id=1", (rows[-1]["id"],))
    return len(rows)


def housekeeping(db: Database, settings: Settings, now: float) -> None:
    """Delete only raw rows already represented in a rollup."""
    batch = settings.endpoint_history_batch
    sql = db._conn
    with db.transaction():
        if settings.endpoint_raw_days:
            cursor = sql.execute("SELECT sweep_epoch,sweep_id FROM endpoint_metric_progress WHERE id=1").fetchone()
            cutoff = now - settings.endpoint_raw_days * 86400
            candidates = sql.execute("""SELECT ts_epoch,id FROM metric_samples
                WHERE (ts_epoch,id)>(?,?) AND ts_epoch<? ORDER BY ts_epoch,id LIMIT ?""",
                (*cursor, cutoff, batch)).fetchall()
            if candidates:
                end_epoch, end_id = candidates[-1]
                sql.execute(f"""DELETE FROM metric_samples WHERE (ts_epoch,id)>(?,?) AND (ts_epoch,id)<=(?,?)
                    AND ({SUMMARIZED_SAMPLE})""", (*cursor, end_epoch, end_id))
            if len(candidates) < batch:
                end_epoch, end_id = -1e18, 0
            sql.execute("UPDATE endpoint_metric_progress SET sweep_epoch=?,sweep_id=? WHERE id=1", (end_epoch, end_id))
        cutoff = bucket_start(now - max(settings.endpoint_rollup_days, settings.endpoint_raw_days) * 86400)
        preserve_raw = """AND NOT EXISTS (SELECT 1 FROM metric_samples s WHERE s.series_id=r.series_id
            AND s.ts_epoch>=r.bucket AND s.ts_epoch<r.bucket+3600 AND s.source='agent')""" if settings.endpoint_raw_days else ""
        sql.execute(f"""WITH oldest AS MATERIALIZED (
            SELECT bucket,series_id FROM endpoint_metric_rollups WHERE bucket<? ORDER BY bucket,series_id LIMIT ?)
            DELETE FROM endpoint_metric_rollups WHERE (series_id,bucket) IN
            (SELECT r.series_id,r.bucket FROM oldest r WHERE 1=1 {preserve_raw})""", (cutoff, batch))
