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
from netagent.services.endpoint_catalog import ENDPOINT_ITEMS, RESOURCE_LIMITS, CATEGORIES, COLLECTOR_STATES, SERVICE_IDENTIFIER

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


def counter_rates(samples: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """One counter derivation contract, with explicit gaps and exact uint64 deltas.

    Current agents supply monotonic observation time plus a counter epoch.
    Older samples without either field use their UTC elapsed time and are
    labelled legacy. NULLs, resets, restarts and duplicate timestamps cannot
    accidentally expose an earlier rate as the current observation.
    """
    ordered = {}
    for sample in samples:
        try:
            epoch = _finite_number(sample.get("ts_epoch"), "ts_epoch")
            identifier = int(sample.get("id") or 0)
        except (ValueError, TypeError, OverflowError):
            continue
        if epoch not in ordered or identifier >= int(ordered[epoch].get("id") or 0):
            ordered[epoch] = sample
    previous = None
    result = []
    for epoch, sample in sorted(ordered.items()):
        metadata = sample.get("metadata") or {}
        value = sample.get("value_numeric")
        exact = metadata.get("counter_value_decimal")
        try:
            if exact is not None:
                if not isinstance(exact, str) or not re.fullmatch(r"\d{1,20}", exact):
                    raise ValueError("invalid exact counter")
                number = int(exact)
                if number > 2**64-1:
                    raise ValueError("counter outside uint64")
            else:
                number = _finite_number(value, "counter")
            if value is None or number < 0 or metadata.get("collection_status", "available") not in {"available", "not_configured"}:
                raise ValueError("unavailable counter")
        except (ValueError, TypeError, OverflowError):
            number = None
        point = {"ts": sample.get("ts"), "ts_epoch": epoch, "rate_per_sec": None, "reason": "first_sample", "time_basis": None}
        advance_baseline = True
        if number is None:
            point["reason"] = "unavailable"
            previous = None
        elif previous is not None:
            prev_epoch, prev_number, prev_meta = previous
            current_clock, previous_clock = metadata.get("monotonic_seconds"), prev_meta.get("monotonic_seconds")
            current_generation, previous_generation = metadata.get("counter_epoch"), prev_meta.get("counter_epoch")
            dt = None
            if current_clock is None and previous_clock is None and current_generation is None and previous_generation is None:
                dt, point["time_basis"] = epoch - prev_epoch, "legacy_utc"
            elif current_generation != previous_generation or current_generation is None:
                point["reason"] = "counter_epoch_changed"
            else:
                try:
                    dt = _finite_number(current_clock, "monotonic_seconds") - _finite_number(previous_clock, "monotonic_seconds")
                    point["time_basis"] = "monotonic"
                except (ValueError, TypeError):
                    point["reason"] = "missing_clock"
            delta = number - prev_number
            if delta < 0:
                point["reason"] = "counter_reset"
            elif dt is not None and dt > 0:
                rate = delta / dt
                if math.isfinite(rate):
                    point.update(rate_per_sec=rate, reason=None, delta=delta, dt=dt)
            elif dt is not None:
                point["reason"] = "invalid_elapsed_time"
                advance_baseline = False
        if number is not None and advance_baseline:
            previous = (epoch, number, metadata)
        result.append(point)
    return result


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
    last_success_epoch: float | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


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
        max_series: int = 8192, max_resources: int = 1024,
        allowed_services: Sequence[str] | None = None,
    ) -> dict[str, Any]: ...
    def query_history(self, *, metric_key: str, agent_id: str, resource_name: str,
                      since_epoch: float, until_epoch: float, points: int = 240) -> list[dict[str, Any]]: ...
    def query_counter_rates(self, *, metric_key: str, agent_id: str, resource_name: str,
                            since_epoch: float, until_epoch: float, points: int = 240) -> list[dict[str, Any]]: ...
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
                    last_success_epoch=row["last_success_epoch"],
                    metadata=json.loads(row["last_metadata_json"]) if row["last_metadata_json"] else {},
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
                    metadata = dict(item_input.metadata)
                    raw_value = item_input.value_numeric if item_input.value_numeric is not None else item_input.value
                    if definition.data_type == "counter" and isinstance(raw_value, int) and not isinstance(raw_value, bool) and raw_value > 2**53:
                        metadata.setdefault("counter_value_decimal", str(raw_value))
                    meta_json = _metadata_json(metadata)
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
                                last_value_numeric = ?, last_value_text = ?, last_metadata_json = ?
                            WHERE id = ?
                              AND (last_epoch IS NULL OR last_epoch <= ?)
                            """,
                            (ts_str, ts_epoch, val_num, val_txt, meta_json, series.id, ts_epoch),
                        )
                        if (val_num is not None or val_txt is not None) and metadata.get("collection_status", "available") in {"available", "not_configured"}:
                            self.db._conn.execute("UPDATE metric_series SET last_success_epoch=? WHERE id=? AND (last_success_epoch IS NULL OR last_success_epoch<=?)",
                                                  (ts_epoch, series.id, ts_epoch))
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
        max_series: int = 8192, max_resources: int = 1024,
        allowed_services: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """Bind telemetry to its credential and acknowledge a batch atomically.

        A compact receipt survives sample retention and lost HTTP responses.
        Unkeyed callers retain the generic per-sample error contract.
        """
        bound = [{**sample, "agent_id": agent_id, "host_ip": None, "source": "agent"}
                 for sample in samples]
        if delivery_id is not None and not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", delivery_id):
            raise ValueError("invalid delivery_id")
        digest = hashlib.sha256(json.dumps(
            bound, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")).hexdigest() if delivery_id is not None else None
        duplicate = False
        with self.db.transaction():
            receipt = self.db._conn.execute(
                "SELECT payload_sha256, result_json FROM metric_delivery_receipts "
                "WHERE agent_id = ? AND delivery_id = ?", (agent_id, delivery_id),
            ).fetchone() if delivery_id is not None else None
            if receipt:
                if receipt["payload_sha256"] != digest:
                    raise MetricDeliveryConflict("delivery_id was already used with different samples")
                outcome = json.loads(receipt["result_json"])
                duplicate = True
            else:
                errors = []
                validated = []
                agent = self.db.get_agent(agent_id) or {}
                windows_services = "win" in str(agent.get("platform") or "").lower()
                allowed = {name.lower() if windows_services else name for name in allowed_services} if allowed_services is not None else None
                for index, sample in enumerate(bound):
                    try:
                        if windows_services and sample.get("resource_type") == "service":
                            sample = {**sample, "resource_name": sample.get("resource_name", "").lower()}
                        self._validate_agent_sample(sample)
                        if sample.get("resource_type") == "service" and allowed_services is not None:
                            name = sample.get("resource_name", "")
                            if name not in allowed:
                                previous = self.db._conn.execute("SELECT 1 FROM metric_series WHERE agent_id=? AND resource_type='service' AND resource_name=? LIMIT 1", (agent_id, name)).fetchone()
                                metadata = sample.get("metadata") or {}
                                if not previous or metadata.get("resource_active") is not False or sample.get("value_text") not in {None, "UNAVAILABLE"} or sample.get("value_numeric") is not None:
                                    raise ValueError("service is outside the configured allowlist")
                        validated.append(sample)
                    except (TypeError, ValueError, OverflowError) as exc:
                        errors.append(f"sample[{index}]: {exc}")
                if errors and delivery_id is not None:
                    raise MetricBatchRejected(errors)
                self._validate_agent_cardinality(agent_id, validated, max_series, max_resources)
                result = self.ingest_samples(validated, default_agent_id=agent_id)
                result.errors = errors + result.errors
                if delivery_id is None:
                    return result.to_dict()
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

    def _validate_agent_sample(self, sample: dict[str, Any]) -> None:
        key = sample.get("metric_key")
        _validate_key(key)
        item = self.get_item(key)
        if item is None:
            raise ValueError("unregistered metric key")
        if not item.enabled or item.collection_source != "agent_push":
            raise ValueError("metric is not enabled for agent telemetry")
        native = ENDPOINT_ITEMS.get(key)
        if native and (item.unit, item.data_type, item.resource_type) != (native["unit"], native["data_type"], native["resource_type"]):
            raise ValueError("metric definition is incompatible with its native collector")
        resource_type, name = sample.get("resource_type", "host"), sample.get("resource_name", "")
        if resource_type != item.resource_type:
            raise ValueError("resource type does not match the metric definition")
        if not isinstance(name, str) or name != name.strip() or any(ord(c) < 32 or ord(c) == 127 for c in name):
            raise ValueError("invalid normalized resource identity")
        if resource_type == "host":
            if name:
                raise ValueError("host metrics require an empty resource name")
        elif not name or len(name) > 256 or name in {".", ".."}:
            raise ValueError("a resource-specific metric requires a bounded identity")
        if resource_type in {"interface", "disk", "cpu", "service", "sensor", "collector"} and ("/" in name or "\\" in name):
            raise ValueError("invalid resource identity")
        if resource_type == "service" and not SERVICE_IDENTIFIER.fullmatch(name):
            raise ValueError("invalid service identity")
        if resource_type == "cpu" and (not re.fullmatch(r"cpu\d{1,4}", name) or name != "cpu" + str(int(name[3:]))):
            raise ValueError("invalid CPU core identity")
        if resource_type == "collector" and name not in CATEGORIES:
            raise ValueError("unknown collector category")
        if resource_type == "filesystem" and not (re.fullmatch(r"fs:[a-f0-9]{24}", name) or
            (name.startswith("/") and all(part not in {".", ".."} for part in name.split("/"))) or re.fullmatch(r"[A-Z]:", name)):
            raise ValueError("invalid filesystem identity")
        _, epoch = _parse_ts(sample.get("timestamp"), sample.get("ts_epoch"))
        if epoch > time.time() + 300:
            raise ValueError("sample timestamp is too far in the future")
        value, text = self._typed_value(item, MetricSampleInput(**sample))
        rules = {**(item.metadata.get("validation") or {}), **ENDPOINT_ITEMS.get(key, {}).get("metadata", {}).get("validation", {})}
        if value is not None:
            comparison = value
            exact_counter = (sample.get("metadata") or {}).get("counter_value_decimal")
            if item.data_type == "counter" and isinstance(exact_counter, str) and re.fullmatch(r"\d{1,20}", exact_counter):
                comparison = int(exact_counter)
            if comparison < rules.get("min", -math.inf) or comparison > rules.get("max", math.inf):
                raise ValueError("metric value outside its valid range")
            if (item.data_type == "counter" or rules.get("integer")) and not value.is_integer():
                raise ValueError("metric requires an integer measurement")
        if text is not None and "states" in rules and text not in rules["states"]:
            raise ValueError("invalid metric state")
        metadata = sample.get("metadata") or {}
        _metadata_json(metadata)
        if "collection_status" in metadata and metadata["collection_status"] not in COLLECTOR_STATES:
            raise ValueError("invalid collection status")
        if value is not None and metadata.get("collection_status") in {"unavailable", "unsupported", "permission_denied", "error"}:
            raise ValueError("unavailable measurements cannot carry a numeric value")
        if "resource_active" in metadata and not isinstance(metadata["resource_active"], bool):
            raise ValueError("resource_active must be a boolean")
        if "link_speed_reliable" in metadata and not isinstance(metadata["link_speed_reliable"], bool):
            raise ValueError("link_speed_reliable must be a boolean")
        if "monotonic_seconds" in metadata and _finite_number(metadata["monotonic_seconds"], "monotonic_seconds") < 0:
            raise ValueError("negative monotonic observation time")
        if "counter_epoch" in metadata and (not isinstance(metadata["counter_epoch"], str) or not re.fullmatch(r"[A-Za-z0-9_:.-]{1,128}", metadata["counter_epoch"])):
            raise ValueError("invalid counter epoch")
        if "counter_value_decimal" in metadata:
            exact = metadata["counter_value_decimal"]
            if item.data_type != "counter" or not isinstance(exact, str) or not re.fullmatch(r"\d{1,20}", exact) or int(exact) > 2**64-1 or value != float(int(exact)):
                raise ValueError("invalid exact counter metadata")

    def _validate_agent_cardinality(self, agent_id, samples, max_series, max_resources):
        new_series = {(s["metric_key"], s.get("resource_type", "host"), s.get("resource_name", "")) for s in samples}
        new_resources = {(s[1], s[2]) for s in new_series if s[1] != "host"}
        existing_rows = self.db._conn.execute(
            "SELECT metric_key, resource_type, resource_name, host_ip FROM metric_series WHERE agent_id=?",
            (agent_id,),
        ).fetchall()
        series_count = len(existing_rows)
        existing_native_series = {
            (r["metric_key"], r["resource_type"], r["resource_name"])
            for r in existing_rows
            if not r["host_ip"]
        }
        missing_series = len(new_series - existing_native_series)
        if missing_series and series_count + missing_series > max_series:
            raise MetricBatchRejected(["agent metric series limit exceeded"])
        existing_resources: set[tuple[str, str]] = set()
        counts: dict[str, int] = {}
        for r in existing_rows:
            if r["resource_type"] != "host":
                pair = (r["resource_type"], r["resource_name"])
                if pair not in existing_resources:
                    existing_resources.add(pair)
                    counts[r["resource_type"]] = counts.get(r["resource_type"], 0) + 1
        missing_resources = new_resources - existing_resources
        if missing_resources and len(existing_resources) + len(missing_resources) > max_resources:
            raise MetricBatchRejected(["agent metric resource limit exceeded"])
        for category, limit in RESOURCE_LIMITS.items():
            added = sum(kind == category for kind, _ in missing_resources)
            if added and counts.get(category, 0) + added > limit:
                raise MetricBatchRejected([f"agent {category} resource limit exceeded"])

    def query_samples(
        self,
        metric_key: str | None = None,
        agent_id: str | None = None,
        host_ip: str | None = None,
        resource_name: str | None = None,
        since_epoch: float | None = None,
        until_epoch: float | None = None,
        limit: int = 500,
        *,
        native_resource_type: str | None = None,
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
        if native_resource_type is not None:
            query += " AND ms.host_ip IS NULL AND ms.resource_type = ?"
            params.append(native_resource_type)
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
            SELECT ms.*, mi.name AS metric_name, mi.unit, mi.data_type, mi.interval_seconds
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
        params.append(max(1, min(int(limit), 10000)))

        with self.db._lock:
            rows = self.db._conn.execute(query, params).fetchall()

        return [{**dict(r), "metadata": json.loads(r["last_metadata_json"]) if r["last_metadata_json"] else {}} for r in rows]

    def query_history(self, *, metric_key: str, agent_id: str, resource_name: str,
                      since_epoch: float, until_epoch: float, points: int = 240) -> list[dict[str, Any]]:
        """Last actual observation per time bucket across a maximum seven days.

        Values are not interpolated and unavailable observations remain NULL.
        The series/time index bounds the scan and the number of returned rows.
        """
        start = _finite_number(since_epoch, "since_epoch")
        end = _finite_number(until_epoch, "until_epoch")
        if not 0 <= end - start <= 168 * 3600:
            raise ValueError("history range must be ordered and no longer than seven days")
        count = max(2, min(1000, int(points)))
        width = max(0.001, (end - start) / (count - 1))
        with self.db._lock:
            rows = self.db._conn.execute("""SELECT * FROM (
                SELECT s.id,s.series_id,s.ts,s.ts_epoch,s.value_numeric,s.value_text,s.metadata_json,
                    ROW_NUMBER() OVER (PARTITION BY CAST((s.ts_epoch-?)/? AS INTEGER)
                                       ORDER BY s.ts_epoch DESC,s.id DESC) AS position
                FROM metric_samples s WHERE s.series_id IN (
                    SELECT ms.id FROM metric_series ms JOIN metric_items mi
                    ON mi.key=ms.metric_key AND mi.resource_type=ms.resource_type
                    WHERE ms.metric_key=? AND ms.agent_id=? AND ms.host_ip IS NULL AND ms.resource_name=?)
                AND s.ts_epoch>=? AND s.ts_epoch<=?)
                WHERE position=1 ORDER BY ts_epoch ASC LIMIT ?""",
                (start, width, metric_key, agent_id, resource_name, start, end, count)).fetchall()
        return [{"id": r["id"], "series_id": r["series_id"], "ts": r["ts"], "ts_epoch": r["ts_epoch"],
                 "value_numeric": r["value_numeric"], "value_text": r["value_text"],
                 "metadata": json.loads(r["metadata_json"]) if r["metadata_json"] else {}} for r in rows]

    def query_counter_rates(self, *, metric_key: str, agent_id: str, resource_name: str,
                            since_epoch: float, until_epoch: float, points: int = 240) -> list[dict[str, Any]]:
        item = self.get_item(metric_key)
        if item is None or item.data_type != "counter":
            raise ValueError("rate derivation requires a registered counter")
        if not 0 <= until_epoch - since_epoch <= 168 * 3600:
            raise ValueError("rate range must be ordered and no longer than seven days")
        if points <= 2:
            observations = self.query_samples(metric_key=metric_key, agent_id=agent_id, resource_name=resource_name,
                                              since_epoch=since_epoch, until_epoch=until_epoch, limit=2,
                                              native_resource_type=item.resource_type)
        else:
            observations = self.query_history(metric_key=metric_key, agent_id=agent_id, resource_name=resource_name,
                                               since_epoch=since_epoch, until_epoch=until_epoch, points=points)
        return counter_rates(observations)

    def latest_counter_rates(
        self, series_ids: Sequence[int], *, since_epoch: float, until_epoch: float
    ) -> dict[int, float | None]:
        """Compute current instantaneous rates for multiple counter series in one indexed query."""
        unique_ids = sorted({int(sid) for sid in series_ids if sid is not None})
        if not unique_ids:
            return {}
        start = _finite_number(since_epoch, "since_epoch")
        end = _finite_number(until_epoch, "until_epoch")
        if end < start:
            raise ValueError("rate range must be ordered")
        bounded_start = max(start, end - 168 * 3600)
        placeholders = ",".join("?" for _ in unique_ids)
        with self.db.read_connection() as reader:
            rows = reader.execute(
                f"""
                SELECT id, series_id, ts, ts_epoch, value_numeric, metadata_json
                FROM (
                    SELECT id, series_id, ts, ts_epoch, value_numeric, metadata_json,
                           ROW_NUMBER() OVER (
                               PARTITION BY series_id ORDER BY ts_epoch DESC, id DESC
                           ) AS position
                    FROM metric_samples
                    WHERE series_id IN ({placeholders}) AND ts_epoch >= ? AND ts_epoch <= ?
                )
                WHERE position <= 2
                """,
                [*unique_ids, bounded_start, end],
            ).fetchall()
        grouped: dict[int, list[dict[str, Any]]] = {sid: [] for sid in unique_ids}
        for r in rows:
            grouped[int(r["series_id"])].append({
                "id": r["id"],
                "series_id": r["series_id"],
                "ts": r["ts"],
                "ts_epoch": float(r["ts_epoch"]),
                "value_numeric": r["value_numeric"],
                "metadata": json.loads(r["metadata_json"]) if r["metadata_json"] else {},
            })
        out: dict[int, float | None] = {}
        for sid, samples in grouped.items():
            rates = counter_rates(samples)
            out[sid] = rates[-1]["rate_per_sec"] if rates else None
        return out
