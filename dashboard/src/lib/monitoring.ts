/** Native endpoint monitoring API. NULL is an unavailable measurement. */
import { observationMillis, utcMillis } from "./timestamps";

export interface MetricValue {
  key: string;
  value_numeric: number | null;
  value_text: string | null;
  unit: string | null;
  status: string;
  raw_status: string;
  stale: boolean;
  agent_offline: boolean;
  last_seen_at: string | null;
  last_success_at: string | null;
  interval_seconds: number;
  reason: string | null;
  metadata: Record<string, unknown>;
}

export interface MonitoringResource {
  resource_id: string | null;
  name: string;
  metrics: Record<string, MetricValue>;
  metadata: Record<string, unknown>;
  last_seen_at: string | null;
  last_success_at: string | null;
  stale: boolean;
  resource_active: boolean;
}

export interface FilesystemMetrics extends MonitoringResource {
  total_bytes: number | null;
  used_bytes: number | null;
  available_bytes: number | null;
  used_percent: number | null;
}

export interface DiskMetrics extends MonitoringResource {
  read_bytes_total: number | null;
  write_bytes_total: number | null;
  read_bytes_per_sec: number | null;
  write_bytes_per_sec: number | null;
  read_ops_total: number | null;
  write_ops_total: number | null;
  read_iops: number | null;
  write_iops: number | null;
  busy_percent: number | null;
}

export interface InterfaceMetrics extends MonitoringResource {
  classification: string | null;
  mac: string | null;
  rx_bytes_total: number | null;
  tx_bytes_total: number | null;
  ipv4: string[];
  ipv6: string[];
  oper_state: string | null;
  admin_state: string | null;
  link_speed_bps: number | null;
  rx_rate_bps: number | null;
  tx_rate_bps: number | null;
  rx_packets_total: number | null;
  tx_packets_total: number | null;
  rx_errors_total: number | null;
  tx_errors_total: number | null;
  rx_dropped_total: number | null;
  tx_dropped_total: number | null;
  bandwidth_utilization_percent: number | null;
}

export type HistoryPoint = { ts: string; ts_epoch: number; [field: string]: string | number | null };
export type TrendPoint = { timeMs: number; [field: string]: number | null };

export interface AgentTrafficHistory {
  agent_id: string;
  agent_status: string;
  hours: number;
  points: number;
  generated_at: string;
  history_truncated?: boolean;
  interfaces: InterfaceMetrics[];
  interface_history: HistoryPoint[];
  interface_history_resource: string | null;
}

export interface AgentPerformanceBundle extends AgentTrafficHistory {
  freshness: string;
  last_collected_at: string | null;
  last_successful_collection_at: string | null;
  collector_statuses: Record<string, MetricValue>;
  summary: Record<string, number | string | null>;
  summary_metrics: Record<string, MetricValue>;
  cpu: {
    cores: (MonitoringResource & { utilization_percent: number | null })[];
    history: HistoryPoint[];
  };
  memory: { history: HistoryPoint[] };
  filesystems: FilesystemMetrics[];
  disks: DiskMetrics[];
  filesystem_history?: HistoryPoint[];
  filesystem_history_name?: string | null;
  disk_history: HistoryPoint[];
  disk_history_resource: string | null;
  configured_services: string[];
  services: (MonitoringResource & { state: string | null; enabled: string | null; configured: boolean })[];
  sensors: (MonitoringResource & { temperature_celsius: number | null })[];
  truncated: boolean;
}

export const monitoringStatus: Record<string, string> = {
  available: "دادهٔ معتبر", fresh: "دادهٔ تازه", stale: "دادهٔ قدیمی", never_collected: "هنوز جمع‌آوری نشده",
  unavailable: "موقتاً در دسترس نیست", unsupported: "پشتیبانی نمی‌شود", permission_denied: "دسترسی کافی نیست",
  error: "جمع‌آوری ناموفق", not_configured: "پیکربندی نشده", agent_offline: "عامل آفلاین",
};

const numberFormat = new Intl.NumberFormat("fa-IR", { maximumFractionDigits: 2 });
export const missing = "—";

export function finite(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

export function quantity(value: unknown) {
  return finite(value) && value >= 0 ? numberFormat.format(value) : missing;
}

export function percent(value: unknown) {
  return finite(value) && value >= 0 && value <= 100 ? quantity(value) + "٪" : missing;
}

function scaled(value: unknown, units: string[], base: number) {
  if (!finite(value) || value < 0) return missing;
  let index = 0;
  while (value >= base && index < units.length - 1) {
    value /= base;
    index++;
  }
  return numberFormat.format(value) + " " + units[index];
}

export const bytes = (value: unknown) => scaled(value, ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"], 1024);
export const byteRate = (value: unknown) => scaled(value, ["B/s", "KiB/s", "MiB/s", "GiB/s", "TiB/s"], 1024);
export const linkSpeed = (value: unknown) => scaled(value, ["bit/s", "kbit/s", "Mbit/s", "Gbit/s"], 1000);
export const trafficRate = (bits: unknown) => byteRate(finite(bits) ? bits / 8 : null);

export function exactCounter(metric?: Pick<MetricValue, "metadata" | "raw_status" | "value_numeric">) {
  const decimal = metric?.metadata?.counter_value_decimal;
  if (metric?.raw_status !== "available") return missing;
  if (typeof decimal === "string" && /^\d{1,20}$/.test(decimal)) return numberFormat.format(BigInt(decimal));
  return Number.isSafeInteger(metric.value_numeric) ? quantity(metric.value_numeric) : missing;
}

export function chartRows(points: HistoryPoint[], fields: string[], start: number, end: number) {
  const observations = new Map<number, TrendPoint>();
  let invalidTimestamps = 0;
  for (const point of points) {
    const ms = observationMillis(point?.ts, point?.ts_epoch);
    if (ms == null) {
      invalidTimestamps++;
      continue;
    }
    if (ms < start || ms > end) continue;
    const row: TrendPoint = { timeMs: ms };
    for (const field of fields) {
      const value = point[field];
      const isPercent = ["utilization", "idle", "iowait", "memory_used_percent", "swap_used_percent", "used_percent"]
        .includes(field.replace(/_peak$/, ""));
      row[field] = finite(value) && value >= 0 && (!isPercent || value <= 100) ? value : null;
    }
    observations.set(ms, row);
  }
  return { data: [...observations.values()].sort((a, b) => a.timeMs - b.timeMs), invalidTimestamps };
}

export function measurementStatus(metric?: MetricValue) {
  if (!metric) return "never_collected";
  if (metric.raw_status === "available" && !finite(metric.value_numeric) && !metric.value_text) return "unavailable";
  return metric.status;
}

function object(value: unknown): value is Record<string, unknown> {
  return value != null && typeof value === "object" && !Array.isArray(value);
}

function metricMap(value: unknown) {
  return object(value) && Object.values(value).every((metric) =>
    object(metric) && typeof metric.status === "string" && typeof metric.raw_status === "string" &&
    (metric.value_text == null || typeof metric.value_text === "string") &&
    (metric.reason == null || typeof metric.reason === "string"));
}

function resources(value: unknown, inventory = false) {
  return Array.isArray(value) && value.every((row) => object(row) && typeof row.name === "string" &&
    (typeof row.resource_id === "string" || (inventory && row.resource_id === null)) &&
    typeof row.resource_active === "boolean" && object(row.metadata) && metricMap(row.metrics));
}

function strings(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((entry) => typeof entry === "string");
}

/** Validate the response envelope before rendering resource collections. Each numeric reading is checked separately. */
export function validTrafficHistory(value: unknown, agentId: string, hours: number, points: number): value is AgentTrafficHistory {
  return object(value) && value.agent_id === agentId && value.hours === hours && value.points === points &&
    typeof value.agent_status === "string" && utcMillis(value.generated_at) != null &&
    (value.interface_history_resource == null || typeof value.interface_history_resource === "string") &&
    (value.history_truncated === undefined || typeof value.history_truncated === "boolean") &&
    resources(value.interfaces, true) && Array.isArray(value.interfaces) && value.interfaces.every((row) =>
      strings(row.ipv4) && strings(row.ipv6) && (row.mac == null || typeof row.mac === "string") &&
      (row.classification == null || typeof row.classification === "string")) && Array.isArray(value.interface_history);
}

export function validPerformance(value: unknown, agentId: string, hours: number, points: number): value is AgentPerformanceBundle {
  return object(value) && validTrafficHistory(value, agentId, hours, points) && typeof value.freshness === "string" &&
    metricMap(value.summary_metrics) && metricMap(value.collector_statuses) &&
    object(value.cpu) && resources(value.cpu.cores) && Array.isArray(value.cpu.history) &&
    object(value.memory) && Array.isArray(value.memory.history) &&
    resources(value.filesystems) && resources(value.disks) && resources(value.services) && resources(value.sensors) &&
    strings(value.configured_services) &&
    (value.filesystem_history === undefined || Array.isArray(value.filesystem_history)) &&
    (value.filesystem_history_name == null || typeof value.filesystem_history_name === "string") &&
    Array.isArray(value.disk_history);
}
