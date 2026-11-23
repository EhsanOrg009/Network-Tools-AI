"""Extensible Metric Engine and Storage Abstraction.

Supports generic metric definitions (items), resource-specific series, and
timestamped typed metric samples (numeric, counter, rate, state, text).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import math
import re
import sqlite3
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Protocol, Sequence

from netagent.database import Database

log = logging.getLogger("netagent.metrics")

METRIC_DATA_TYPES = {"numeric", "counter", "rate", "gauge", "state", "text"}
_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,99}\Z")


class MetricDeliveryConflict(ValueError):
    """An acknowledged delivery ID was reused with different samples."""


class MetricBatchRejected(ValueError):
    """An idempotent batch is all-or-nothing, including validation."""

    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("; ".join(errors))


def _metadata_json(metadata: dict[str, Any]) -> str | None:
    if not isinstance(metadata, dict):
        raise ValueError("metadata must be an object")
    encoded = json.dumps(metadata, ensure_ascii=False, allow_nan=False)
    if len(encoded.encode("utf-8")) > 16 * 1024:
        raise ValueError("metadata exceeds 16 KiB")
    return encoded if metadata else None


def _validate_key(key: str) -> None:
    if not isinstance(key, str) or not _KEY.fullmatch(key):
        raise ValueError("invalid metric_key")


def _finite_number(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise ValueError(f"{name} must be a finite number")
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"{name} must be a finite number")
    return number


def _now_utc() -> tuple[str, float]:
    now = datetime.now(timezone.utc)
    return now.isoformat(timespec="microseconds"), now.timestamp()


def _parse_ts(ts: str | None = None, epoch: float | None = None) -> tuple[str, float]:
    supplied_epoch = _finite_number(epoch, "ts_epoch") if epoch is not None else None
    if ts is not None:
        try:
            dt = datetime.fromisoformat(ts)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            else:
                dt = dt.astimezone(timezone.utc)
            parsed_epoch = dt.timestamp()
            if supplied_epoch is not None and abs(parsed_epoch - supplied_epoch) > 0.000001:
                raise ValueError("timestamp and ts_epoch disagree")
            return dt.isoformat(timespec="microseconds"), parsed_epoch
        except (TypeError, ValueError, OverflowError, OSError) as exc:
            raise ValueError("invalid or conflicting sample timestamp") from exc
    if supplied_epoch is not None:
        try:
            dt = datetime.fromtimestamp(supplied_epoch, tz=timezone.utc)
        except (ValueError, OverflowError, OSError) as exc:
            raise ValueError("ts_epoch is outside the supported datetime range") from exc
        return dt.isoformat(timespec="microseconds"), supplied_epoch
    return _now_utc()


@dataclass
class MetricItem:
    key: str
    name: str
    description: str | None = None
    data_type: str = "numeric"
    unit: str | None = None
    collection_source: str = "agent_push"
    interval_seconds: int = 60
    enabled: bool = True
    resource_type: str = "host"
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: str | None = None
    updated_at: str | None = None


@dataclass
class MetricSeries:
    id: int
    metric_key: str
    agent_id: str | None = None
    host_ip: str | None = None
    resource_type: str = "host"
    resource_name: str = ""
    first_seen_at: str = ""
    last_seen_at: str = ""
    last_epoch: float | None = None
    last_value_numeric: float | None = None
    last_value_text: str | None = None


@dataclass
class MetricSampleInput:
    metric_key: str
    resource_type: str = "host"
    resource_name: str = ""
    value: Any = None
    value_numeric: float | None = None
    value_text: str | None = None
    timestamp: str | None = None
    ts_epoch: float | None = None
    source: str = "agent"
    metadata: dict[str, Any] = field(default_factory=dict)
    agent_id: str | None = None
    host_ip: str | None = None


@dataclass
class IngestionResult:
    stored: int = 0
    series_updated: int = 0
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "stored": self.stored,
            "series_updated": self.series_updated,
            "errors": self.errors,
            "server_time_epoch": time.time(),
        }


class MetricStore(Protocol):
    """Storage boundary for metric definitions, series, and samples."""

    def register_item(self, item: MetricItem) -> MetricItem: ...
    def get_item(self, key: str) -> MetricItem | None: ...
    def list_items(self, enabled_only: bool = False, resource_type: str | None = None) -> list[MetricItem]: ...
    def update_item(self, key: str, **kwargs) -> MetricItem | None: ...
    def ingest_agent_delivery(
        self, samples: Sequence[dict[str, Any]], *, agent_id: str,
        delivery_id: str | None = None,
    ) -> dict[str, Any]: ...
    def get_or_create_series(
        self,
        metric_key: str,
        agent_id: str | None = None,
        host_ip: str | None = None,
        resource_type: str = "host",
        resource_name: str = "",
    ) -> MetricSeries: ...
    def ingest_samples(
        self,
        samples: Sequence[MetricSampleInput | dict[str, Any]],
        default_agent_id: str | None = None,
        default_host_ip: str | None = None,
        default_source: str = "agent",
    ) -> IngestionResult: ...
    def query_samples(
        self,
        metric_key: str | None = None,
        agent_id: str | None = None,
        host_ip: str | None = None,
        resource_name: str | None = None,
        since_epoch: float | None = None,
        until_epoch: float | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]: ...
    def query_series(
        self,
        agent_id: str | None = None,
        metric_key: str | None = None,
        resource_type: str | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]: ...


class SqliteMetricStore:
    """Production implementation of MetricStore backed by NetworkTools-ai's Database."""

    def __init__(self, db: Database):
        self.db = db

    def register_item(self, item: MetricItem) -> MetricItem:
        _validate_key(item.key)
        if not isinstance(item.name, str) or not 1 <= len(item.name) <= 100:
            raise ValueError("metric name must contain 1..100 characters")
        if item.data_type not in METRIC_DATA_TYPES:
            raise ValueError("unsupported metric data_type")
        if not 1 <= item.interval_seconds <= 86400:
            raise ValueError("metric interval must be between 1 and 86400 seconds")
        if not item.resource_type or len(item.resource_type) > 64:
            raise ValueError("invalid resource_type")
        now_iso, _ = _now_utc()
        created = item.created_at or now_iso
        updated = now_iso
        meta_json = _metadata_json(item.metadata)
        with self.db.transaction():
            previous = self.get_item(item.key)
            if previous and (previous.data_type != item.data_type or previous.unit != item.unit):
                history = self.db._conn.execute(
                    "SELECT 1 FROM metric_series WHERE metric_key=? AND last_epoch IS NOT NULL LIMIT 1", (item.key,),
                ).fetchone()
                if history:
                    raise ValueError("metric data_type and unit cannot change after sample history has been accepted")
            self.db._conn.execute(
                """
                INSERT INTO metric_items(
                    key, name, description, data_type, unit, collection_source,
                    interval_seconds, enabled, resource_type, metadata_json,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    name = excluded.name,
                    description = excluded.description,
                    data_type = excluded.data_type,
                    unit = excluded.unit,
                    collection_source = excluded.collection_source,
                    interval_seconds = excluded.interval_seconds,
                    enabled = excluded.enabled,
                    resource_type = excluded.resource_type,
                    metadata_json = excluded.metadata_json,
                    updated_at = excluded.updated_at
                """,
                (
                    item.key, item.name, item.description, item.data_type,
                    item.unit, item.collection_source, item.interval_seconds,
                    1 if item.enabled else 0, item.resource_type, meta_json,
                    created, updated,
                ),
            )
        return self.get_item(item.key) or item

    def get_item(self, key: str) -> MetricItem | None:
        with self.db._lock:
            row = self.db._conn.execute(
                "SELECT * FROM metric_items WHERE key = ?", (key,)
            ).fetchone()
        if not row:
            return None
        meta = json.loads(row["metadata_json"]) if row["metadata_json"] else {}
        return MetricItem(
            key=row["key"],
            name=row["name"],
            description=row["description"],
            data_type=row["data_type"],
            unit=row["unit"],
            collection_source=row["collection_source"],
            interval_seconds=int(row["interval_seconds"]),
            enabled=bool(row["enabled"]),
            resource_type=row["resource_type"],
            metadata=meta,
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def list_items(
        self, enabled_only: bool = False, resource_type: str | None = None
    ) -> list[MetricItem]:
        query = "SELECT * FROM metric_items WHERE 1=1"
        params: list[Any] = []
        if enabled_only:
            query += " AND enabled = 1"
        if resource_type:
            query += " AND resource_type = ?"
            params.append(resource_type)
        query += " ORDER BY key ASC"
        with self.db._lock:
            rows = self.db._conn.execute(query, params).fetchall()
        result = []
        for row in rows:
            meta = json.loads(row["metadata_json"]) if row["metadata_json"] else {}
            result.append(
                MetricItem(
                    key=row["key"],
                    name=row["name"],
                    description=row["description"],
                    data_type=row["data_type"],
                    unit=row["unit"],
                    collection_source=row["collection_source"],
                    interval_seconds=int(row["interval_seconds"]),
                    enabled=bool(row["enabled"]),
                    resource_type=row["resource_type"],
                    metadata=meta,
                    created_at=row["created_at"],
                    updated_at=row["updated_at"],
                )
            )
        return result

    def update_item(self, key: str, **kwargs) -> MetricItem | None:
        item = self.get_item(key)
        if not item:
            return None
        now_iso, _ = _now_utc()
        allowed = {
            "name", "description", "data_type", "unit", "collection_source",
            "interval_seconds", "enabled", "resource_type", "metadata"
        }
        for k, v in kwargs.items():
            if k in allowed:
                setattr(item, k, v)
        item.updated_at = now_iso
        return self.register_item(item)

    def get_or_create_series(
        self,
        metric_key: str,
        agent_id: str | None = None,
        host_ip: str | None = None,
        resource_type: str = "host",
        resource_name: str = "",
    ) -> MetricSeries:
        _validate_key(metric_key)
        if agent_id is not None and (not isinstance(agent_id, str) or not agent_id or len(agent_id) > 128):
            raise ValueError("invalid agent_id")
        if host_ip is not None:
            host_ip = str(ipaddress.ip_address(host_ip))
        resource_type = resource_type or "host"
        if not isinstance(resource_type, str) or len(resource_type) > 64:
            raise ValueError("invalid resource_type")
        norm_res_name = str(resource_name or "").strip()
        if len(norm_res_name) > 256:
            raise ValueError("resource_name exceeds 256 characters")
        now_iso, _ = _now_utc()
        with self.db.transaction():
            row = self.db._conn.execute(
                """
                SELECT * FROM metric_series
                WHERE metric_key = ?
                  AND ((agent_id IS NULL AND ? IS NULL) OR agent_id = ?)
                  AND ((host_ip IS NULL AND ? IS NULL) OR host_ip = ?)
                  AND resource_type = ?
                  AND resource_name = ?
                """,
                (metric_key, agent_id, agent_id, host_ip, host_ip, resource_type, norm_res_name),
            ).fetchone()
            if row:
                return MetricSeries(
                    id=row["id"],
                    metric_key=row["metric_key"],
                    agent_id=row["agent_id"],
                    host_ip=row["host_ip"],
                    resource_type=row["resource_type"],
                    resource_name=row["resource_name"],
                    first_seen_at=row["first_seen_at"],
                    last_seen_at=row["last_seen_at"],
                    last_epoch=float(row["last_epoch"]) if row["last_epoch"] is not None else None,
                    last_value_numeric=row["last_value_numeric"],
                    last_value_text=row["last_value_text"],
                )

            # Ensure item exists in catalog; auto-register fallback if not yet defined
            if not self.get_item(metric_key):
                self.register_item(
                    MetricItem(
                        key=metric_key,
                        name=metric_key,
                        description=f"Auto-registered metric {metric_key}",
                        data_type="numeric",
                        resource_type=resource_type or "host",
                    )
                )

            cur = self.db._conn.execute(
                """
                INSERT INTO metric_series(
                    metric_key, agent_id, host_ip, resource_type, resource_name,
                    first_seen_at, last_seen_at, last_epoch
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    metric_key, agent_id, host_ip, resource_type or "host",
                    norm_res_name, now_iso, now_iso, None,
                ),
            )
            series_id = cur.lastrowid
            return MetricSeries(
                id=series_id,
                metric_key=metric_key,
                agent_id=agent_id,
                host_ip=host_ip,
                resource_type=resource_type or "host",
                resource_name=norm_res_name,
                first_seen_at=now_iso,
                last_seen_at=now_iso,
                last_epoch=None,
            )

    @staticmethod
    def _typed_value(item: MetricItem, sample: MetricSampleInput) -> tuple[float | None, str | None]:
        numeric, text = sample.value_numeric, sample.value_text
        if numeric is None and text is None and sample.value is not None:
            if item.data_type in {"text", "state"}:
                if isinstance(sample.value, bool):
                    numeric = float(sample.value) if item.data_type == "state" else None
                    text = "true" if sample.value else "false"
                elif isinstance(sample.value, (str, int, float)):
                    text = str(sample.value)
                else:
                    raise ValueError("text/state value must be a scalar")
            else:
                numeric = _finite_number(sample.value, "value")
        if numeric is not None:
            numeric = _finite_number(numeric, "value_numeric")
        if text is not None and (not isinstance(text, str) or len(text) > 4096):
            raise ValueError("value_text must be a string of at most 4096 characters")
        if item.data_type in {"numeric", "counter", "rate", "gauge"} and text is not None:
            raise ValueError("a numeric metric cannot accept value_text")
        if item.data_type == "text" and numeric is not None:
            raise ValueError("a text metric cannot accept value_numeric")
        if item.data_type == "counter" and numeric is not None and numeric < 0:
            raise ValueError("a counter cannot be negative")
        return numeric, text

    def ingest_samples(
        self,
        samples: Sequence[MetricSampleInput | dict[str, Any]],
        default_agent_id: str | None = None,
        default_host_ip: str | None = None,
        default_source: str = "agent",
    ) -> IngestionResult:
        result = IngestionResult()
        if not samples:
            return result

        series_cache: dict[tuple[str, str | None, str | None, str, str], MetricSeries] = {}
        updated_series: set[int] = set()

        with self.db.transaction():
            for idx, raw in enumerate(samples):
                try:
                    if isinstance(raw, MetricSampleInput):
                        item_input = raw
                    elif isinstance(raw, dict):
                        item_input = MetricSampleInput(
                            metric_key=str(raw.get("metric_key") or ""),
                            resource_type=str(raw.get("resource_type") or "host"),
                            resource_name=str(raw.get("resource_name") or ""),
                            value=raw.get("value"),
                            value_numeric=raw.get("value_numeric"),
                            value_text=raw.get("value_text"),
                            timestamp=raw.get("timestamp"),
                            ts_epoch=raw.get("ts_epoch"),
                            source=str(raw.get("source") or default_source),
                            metadata=raw.get("metadata") or {},
                            agent_id=raw.get("agent_id") or default_agent_id,
                            host_ip=raw.get("host_ip") or default_host_ip,
                        )
                    else:
                        result.errors.append(f"sample[{idx}]: invalid sample type {type(raw)}")
                        continue

                    _validate_key(item_input.metric_key)
                    if default_agent_id is not None and item_input.agent_id not in (None, default_agent_id):
                        raise ValueError("sample belongs to another agent")
                    agent_id = item_input.agent_id or default_agent_id
                    host_ip = item_input.host_ip or default_host_ip
                    if host_ip is not None:
                        host_ip = str(ipaddress.ip_address(host_ip))
                    res_type = item_input.resource_type or "host"
                    res_name = str(item_input.resource_name or "").strip()
                    ts_str, ts_epoch = _parse_ts(item_input.timestamp, item_input.ts_epoch)
                    definition = self.get_item(item_input.metric_key) or MetricItem(
                        key=item_input.metric_key, name=item_input.metric_key,
                        resource_type=res_type,
                    )
                    if not definition.enabled:
                        raise ValueError("metric item is disabled")
                    val_num, val_txt = self._typed_value(definition, item_input)
                    meta_json = _metadata_json(item_input.metadata)
                    source = item_input.source or default_source
                    if not isinstance(source, str) or not 1 <= len(source) <= 64:
                        raise ValueError("invalid sample source")

                    # An invalid sample must not leave an auto-registered item,
                    # an empty series, or a half-written latest-value cache.
                    with self.db.transaction():
                        cache_key = (item_input.metric_key, agent_id, host_ip, res_type, res_name)
                        series = series_cache.get(cache_key)
                        if series is None:
                            series = self.get_or_create_series(
                                item_input.metric_key, agent_id=agent_id, host_ip=host_ip,
                                resource_type=res_type, resource_name=res_name,
                            )
                        self.db._conn.execute(
                            """
                            INSERT INTO metric_samples(
                                series_id, ts, ts_epoch, value_numeric, value_text,
                                source, metadata_json
                            ) VALUES (?, ?, ?, ?, ?, ?, ?)
                            """,
                            (series.id, ts_str, ts_epoch, val_num, val_txt, source, meta_json),
                        )

                        # NULL denotes no accepted sample, even if the series
                        # was created later. Equal timestamps use the last
                        # accepted submission; older values only enter history.
                        updated = self.db._conn.execute(
                            """
                            UPDATE metric_series
                            SET last_seen_at = ?, last_epoch = ?,
                                last_value_numeric = ?, last_value_text = ?
                            WHERE id = ?
                              AND (last_epoch IS NULL OR last_epoch <= ?)
                            """,
                            (ts_str, ts_epoch, val_num, val_txt, series.id, ts_epoch),
                        )
                    series_cache[cache_key] = series
                    if updated.rowcount:
                        updated_series.add(series.id)
                    result.stored += 1
                except (ValueError, TypeError, OverflowError, sqlite3.IntegrityError) as exc:
                    log.warning("error ingesting sample %s: %s", idx, exc)
                    result.errors.append(f"sample[{idx}]: {exc}")

            result.series_updated = len(updated_series)

        return result

    def ingest_agent_delivery(
        self, samples: Sequence[dict[str, Any]], *, agent_id: str,
        delivery_id: str | None = None,
    ) -> dict[str, Any]:
        """Bind telemetry to its credential and acknowledge a batch atomically.

        A compact receipt survives sample retention and lost HTTP responses.
        Unkeyed callers retain the generic per-sample error contract.
        """
        bound = [{**sample, "agent_id": agent_id, "host_ip": None, "source": "agent"}
                 for sample in samples]
        if delivery_id is None:
            return self.ingest_samples(bound, default_agent_id=agent_id).to_dict()
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", delivery_id):
            raise ValueError("invalid delivery_id")
        digest = hashlib.sha256(json.dumps(
            bound, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")).hexdigest()
        duplicate = False
        with self.db.transaction():
            receipt = self.db._conn.execute(
                "SELECT payload_sha256, result_json FROM metric_delivery_receipts "
                "WHERE agent_id = ? AND delivery_id = ?", (agent_id, delivery_id),
            ).fetchone()
            if receipt:
                if receipt["payload_sha256"] != digest:
                    raise MetricDeliveryConflict("delivery_id was already used with different samples")
                outcome = json.loads(receipt["result_json"])
                duplicate = True
            else:
                result = self.ingest_samples(bound, default_agent_id=agent_id)
                if result.errors:
                    raise MetricBatchRejected(result.errors)
                outcome = {"stored": result.stored, "series_updated": result.series_updated, "errors": []}
                self.db._conn.execute(
                    "INSERT INTO metric_delivery_receipts(agent_id, delivery_id, payload_sha256, "
                    "result_json, created_epoch) VALUES (?, ?, ?, ?, ?)",
                    (agent_id, delivery_id, digest, json.dumps(outcome), time.time()),
                )
        return {**outcome, "duplicate": duplicate, "server_time_epoch": time.time(),
                "ack": {"status": "stored", "agent_id": agent_id, "delivery_id": delivery_id}}

    def query_samples(
        self,
        metric_key: str | None = None,
        agent_id: str | None = None,
        host_ip: str | None = None,
        resource_name: str | None = None,
        since_epoch: float | None = None,
        until_epoch: float | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        query = """
            SELECT s.id, s.series_id, s.ts, s.ts_epoch, s.value_numeric,
                   s.value_text, s.source, s.metadata_json,
                   ms.metric_key, ms.agent_id, ms.host_ip, ms.resource_type,
                   ms.resource_name
            FROM metric_samples s
            JOIN metric_series ms ON s.series_id = ms.id
            WHERE 1=1
        """
        params: list[Any] = []
        if metric_key:
            query += " AND ms.metric_key = ?"
            params.append(metric_key)
        if agent_id:
            query += " AND ms.agent_id = ?"
            params.append(agent_id)
        if host_ip:
            query += " AND ms.host_ip = ?"
            params.append(host_ip)
        if resource_name is not None:
            query += " AND ms.resource_name = ?"
            params.append(resource_name)
        if since_epoch is not None:
            query += " AND s.ts_epoch >= ?"
            params.append(float(since_epoch))
        if until_epoch is not None:
            query += " AND s.ts_epoch <= ?"
            params.append(float(until_epoch))

        query += " ORDER BY s.ts_epoch DESC, s.id DESC LIMIT ?"
        params.append(max(1, min(int(limit), 5000)))

        with self.db._lock:
            rows = self.db._conn.execute(query, params).fetchall()

        out = []
        for r in rows:
            meta = json.loads(r["metadata_json"]) if r["metadata_json"] else {}
            out.append({
                "id": r["id"],
                "series_id": r["series_id"],
                "metric_key": r["metric_key"],
                "agent_id": r["agent_id"],
                "host_ip": r["host_ip"],
                "resource_type": r["resource_type"],
                "resource_name": r["resource_name"],
                "ts": r["ts"],
                "ts_epoch": float(r["ts_epoch"]),
                "value_numeric": r["value_numeric"],
                "value_text": r["value_text"],
                "source": r["source"],
                "metadata": meta,
            })
        return out

    def query_series(
        self,
        agent_id: str | None = None,
        metric_key: str | None = None,
        resource_type: str | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        query = """
            SELECT ms.*, mi.name AS metric_name, mi.unit, mi.data_type
            FROM metric_series ms
            LEFT JOIN metric_items mi ON ms.metric_key = mi.key
            WHERE 1=1
        """
        params: list[Any] = []
        if agent_id:
            query += " AND ms.agent_id = ?"
            params.append(agent_id)
        if metric_key:
            query += " AND ms.metric_key = ?"
            params.append(metric_key)
        if resource_type:
            query += " AND ms.resource_type = ?"
            params.append(resource_type)

        query += " ORDER BY ms.last_epoch DESC LIMIT ?"
        params.append(max(1, min(int(limit), 2000)))

        with self.db._lock:
            rows = self.db._conn.execute(query, params).fetchall()

        return [dict(r) for r in rows]
