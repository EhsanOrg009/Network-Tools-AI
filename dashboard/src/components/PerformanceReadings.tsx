import type { ReactNode } from "react";
import { fmtDateTime } from "../lib/format";
import {
  bytes, finite, missing, monitoringStatus, measurementStatus, percent, chartRows, utcMillis,
  type AgentPerformanceBundle, type HistoryPoint, type MetricValue, type MonitoringResource,
} from "../lib/monitoring";
import { CHART_COLORS, TrendChart } from "./charts";
import { Skeleton } from "./ui";
import "../styles/performance.css";

export function CollectionBadge({ state }: { state?: string }) {
  const tone = state === "available" || state === "fresh" ? "ok" :
    state === "error" || state === "permission_denied" ? "danger" :
    state === "stale" || state === "unavailable" || state === "agent_offline" ? "warn" : "muted";
  return <span className={`badge badge-${tone}`}>{monitoringStatus[state ?? "never_collected"] ?? "وضعیت نامشخص"}</span>;
}

export function Time({ at }: { at?: string | null }) {
  return utcMillis(at) == null ? <>{missing}</> : <time dateTime={at!} title={at!}>{fmtDateTime(at)}</time>;
}

export function Measure({ metric, format, value }: {
  metric?: MetricValue; format: (n: unknown) => string; value?: number | null;
}) {
  const zeroCapacity = metric?.raw_status === "not_configured" && metric.value_numeric === 0 && format === bytes;
  const display = metric?.raw_status === "available" || zeroCapacity
    ? format(value === undefined ? metric.value_numeric : value) : missing;
  const status = measurementStatus(metric);
  const state = status === "available" && display === missing ? "unavailable" : status;
  return <span className="perf-reading">
    <bdi dir="ltr">{display}</bdi>
    {state !== "available" && !zeroCapacity && <small title={metric?.reason ?? undefined}>{monitoringStatus[state] ?? "وضعیت نامشخص"}</small>}
  </span>;
}

export function ResourceState({ row }: { row: MonitoringResource }) {
  if (!row.resource_active) return <span className="badge badge-warn">دیگر مشاهده نمی‌شود</span>;
  if (row.resource_id === null) return <span className="badge badge-muted">فقط در فهرست عامل</span>;
  return null;
}

export function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return <dl className="perf-facts">{rows.map(([label, value]) =>
    <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>;
}

const axisTime = new Intl.DateTimeFormat("fa-IR", { timeZone: "Asia/Tehran", hour: "2-digit", minute: "2-digit" });
const axisDay = new Intl.DateTimeFormat("fa-IR", { timeZone: "Asia/Tehran", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });

export interface Series {
  key: string; label: string; color: string; interval?: number;
}

export function HistoryChart({ label, history, samples, series, format = percent, error }: {
  label: string; history: AgentPerformanceBundle | null; samples?: HistoryPoint[];
  series: Series[]; format?: (value: unknown) => string; error?: string | null;
}) {
  if (!history) return error ? <p className="muted small">تاریخچهٔ این انتخاب در دسترس نیست.</p> :
    <div role="status" aria-label="در حال دریافت تاریخچه"><Skeleton height={110} /></div>;
  const end = utcMillis(history.generated_at)!;
  const start = end - history.hours * 3_600_000;
  const bucket = (end - start) / (history.points - 1);
  const lines = series.map((s) => ({ ...s, maxGapMs: Math.max(30_000, (finite(s.interval) ? s.interval : 0) * 3000, 2 * bucket) }));
  const peaks = series.filter(s => samples?.some(row => finite(row[s.key + "_peak"]) && row[s.key + "_peak"] !== row[s.key]))
    .map((s, index) => ({ ...s, key: s.key + "_peak", label: `اوج ${s.label}`,
      color: index % 2 === 0 ? CHART_COLORS.danger : CHART_COLORS.muted,
      maxGapMs: lines.find(line => line.key === s.key)?.maxGapMs }));
  const data = chartRows(samples ?? [], [...lines, ...peaks].map((s) => s.key), start, end);
  if (!data.some((row) => series.some((s) => finite(row[s.key])))) {
    return <p className="perf-empty">در این بازه نمونهٔ معتبر برای {label} ثبت نشده است.</p>;
  }
  return <TrendChart data={data} series={[...lines, ...peaks]} ariaLabel={label} timeWindow={{ start, end }}
    upperBound={format === percent ? 100 : undefined} labelFormatter={fmtDateTime}
    tickFormatter={(iso) => (history.hours >= 24 ? axisDay : axisTime).format(new Date(iso))}
    valueFormatter={format} />;
}
