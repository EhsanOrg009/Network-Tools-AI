/**
 * Traffic Monitoring for one endpoint — data source: the agent's own
 * periodic reports (`POST /api/agent/v1/traffic`), host-local metadata only
 * (interface counters + active connections; never payloads, never other
 * hosts' traffic).
 */

import { useCallback, useMemo, useState } from "react";
import { api, ApiError } from "../lib/api";
import { usePolling } from "../lib/polling";
import { faNum, fmtHistoryTick, fmtTimestamp } from "../lib/format";
import { observationMillis } from "../lib/timestamps";
import { Card, EmptyState, ErrorState, SkeletonRows } from "./ui";
import { useTrafficHistory } from "../lib/usePerformance";
import { RecentReads } from "../lib/recentReads";
import { HistoryChart, TimestampWarning } from "./PerformanceReadings";
import { InterfaceCounters } from "./PerformanceResources";
import { byteRate, finite, type AgentTrafficHistory } from "../lib/monitoring";
import { TrendChart, CHART_COLORS } from "./charts";

interface TrafficSample {
  ts: string;
  epoch: number;
  interface: string;
  rx_bytes: number;
  tx_bytes: number;
  rx_rate: number | null;
  tx_rate: number | null;
  active_connections: number | null;
  connections?: { local: string; remote: string; state: string | null }[] | null;
}

type Observation = TrafficSample & { timeMs: number };

export interface TrafficBundle {
  samples: Observation[];
  latest: Observation | null;
  invalidTimestamps: number;
}

function trafficBundle(value: unknown): TrafficBundle {
  if (!value || typeof value !== "object" || !("samples" in value) || !Array.isArray(value.samples)) {
    throw new Error("پاسخ تاریخچهٔ ترافیک معتبر نیست.");
  }
  const bundle = value as { samples: (TrafficSample | null)[]; latest?: TrafficSample | null };
  let invalidTimestamps = 0;
  const parse = (sample: TrafficSample | null): Observation | null => {
    const timeMs = observationMillis(sample?.ts, sample?.epoch);
    if (timeMs == null) {
      invalidTimestamps++;
      return null;
    }
    return sample && typeof sample.interface === "string" ? { ...sample, timeMs } : null;
  };
  const samples = bundle.samples.flatMap(sample => {
    const row = parse(sample);
    return row ? [row] : [];
  }).sort((a, b) => a.timeMs - b.timeMs);
  const latest = bundle.latest == null ? null : parse(bundle.latest);
  return { samples, latest, invalidTimestamps };
}

export default function TrafficMonitor({ agentId, reportInterval = 30, reports, telemetry }: {
  agentId: string; reportInterval?: number;
  reports?: RecentReads<TrafficBundle>; telemetry?: RecentReads<AgentTrafficHistory>;
}) {
  const [localReads] = useState(() => new RecentReads<TrafficBundle>());
  const reads = reports ?? localReads;
  const [result, setResult] = useState<{ key: string; error?: string } | null>(null);
  const [hours, setHours] = useState(24);
  const [nativeInterface, setNativeInterface] = useState("");
  const native = useTrafficHistory(agentId, hours, nativeInterface, telemetry);
  const legacyHours = Math.min(168, hours);
  const [refreshKey, setRefresh] = useState(0);
  const key = JSON.stringify([agentId, legacyHours]);
  const data = reads.get(key)?.value ?? null;
  const error = result?.key === key ? result.error : undefined;

  const load = useCallback(async (signal: AbortSignal) => {
    const cached = reads.get(key);
    if (cached && Date.now() - cached.at < 60_000) {
      setResult(null);
      return;
    }
    try {
      const response = await api.get<unknown>(
        `/api/admin/v1/agents/${encodeURIComponent(agentId)}/traffic?hours=${legacyHours}&include_sample_connections=false`, { signal },
      );
      const data = trafficBundle(response);
      if (!signal.aborted) {
        reads.set(key, data);
        setResult({ key });
      }
    } catch (e) {
      if (!signal.aborted) setResult({ key, error: e instanceof ApiError ? e.detail
        : e instanceof Error ? e.message : "خواندن دادهٔ ترافیک ناموفق بود." });
    }
  }, [agentId, key, legacyHours, reads]);

  usePolling(load, 30000, false, refreshKey);
  const retryReports = () => { reads.delete(key); setRefresh(k => k + 1); };

  const interfaces = useMemo(() => [...new Set(data?.samples.map(s => s.interface))], [data]);
  const [iface, setIface] = useState("");
  const selected = interfaces.includes(iface) ? iface : interfaces[0] ?? "";
  const chartData = useMemo(() => (data?.samples ?? [])
    .filter(s => s.interface === selected)
    .map(s => ({ timeMs: s.timeMs, rx: finite(s.rx_rate) && s.rx_rate >= 0 ? s.rx_rate : null,
      tx: finite(s.tx_rate) && s.tx_rate >= 0 ? s.tx_rate : null })), [data, selected]);
  const selectedNative = nativeInterface || native.latest?.interface_history_resource;
  const currentInterface = selectedNative && native.latest?.interfaces.find(row => row.resource_id === selectedNative);
  const maxGapMs = Math.max(30_000, reportInterval * 3000);

  const connections = data?.latest?.connections;
  const latestConns = Array.isArray(connections) ? connections.filter(c => c &&
    typeof c.local === "string" && typeof c.remote === "string")
    .map(c => ({ ...c, state: typeof c.state === "string" ? c.state : null })) : null;

  return (
    <div>
      <Card title="پهنای باند رابط از متریک‌های عامل"
        extra={<div className="row wrap">
          <label className="perf-select">بازهٔ ترافیک<select value={hours} onChange={e => setHours(Number(e.target.value))}>
            <option value={1}>۱ ساعت</option><option value={24}>۲۴ ساعت</option>
            <option value={168}>۷ روز</option><option value={720}>۳۰ روز</option>
          </select></label>
          {!!native.latest?.interfaces.some(row => row.resource_id) && <label className="perf-select">رابط شبکه
            <select value={nativeInterface} onChange={e => setNativeInterface(e.target.value)}>
              <option value="">انتخاب خودکار</option>
              {native.latest.interfaces.filter(row => row.resource_id).map(row =>
                <option key={row.resource_id} value={row.resource_id!}>{row.name}</option>)}
            </select>
          </label>}
        </div>}>
        {native.error && <ErrorState message={native.error} onRetry={native.retry} />}
        {native.latest && native.latest.agent_status !== "active" && <p className="small muted">عامل در دسترس نیست. داده‌های موجود تاریخی‌اند.</p>}
        {native.history?.history_truncated && <p className="small muted">بخشی از تاریخچه محدود است.</p>}
        <HistoryChart label="تاریخچهٔ پهنای باند رابط" history={native.history} samples={native.history?.interface_history}
          error={native.error} format={byteRate} series={[
            { key: "rx_bytes_per_sec", label: "دریافت", color: CHART_COLORS.accent, interval: currentInterface ? currentInterface.metrics["network.interface.rx_bytes"]?.interval_seconds : undefined },
            { key: "tx_bytes_per_sec", label: "ارسال", color: CHART_COLORS.accent2, interval: currentInterface ? currentInterface.metrics["network.interface.tx_bytes"]?.interval_seconds : undefined },
          ]} />
        {currentInterface && <InterfaceCounters iface={currentInterface} />}
      </Card>
      <div className="grid-half" style={{ marginBottom: 14 }}>
        <Card
          title="نرخ در گزارش اختیاری ترافیک"
          extra={
            <div className="row" style={{ gap: 8 }}>
              {interfaces.length > 1 && (
                <select className="input" style={{ width: 130 }} aria-label="رابط ترافیک" value={selected}
                  onChange={(e) => setIface(e.target.value)}>
                  {interfaces.map((i) => <option key={i} value={i}>{i}</option>)}
                </select>
              )}
              <button className="btn sm" aria-label="بارگیری مجدد ترافیک" onClick={retryReports}>↻</button>
            </div>
          }
        >
          {hours > legacyHours && <p className="small muted">گزارش‌های اختیاری حداکثر ۷ روز را پوشش می‌دهند.</p>}
          <TimestampWarning count={data?.invalidTimestamps ?? 0} />
          {error ? <ErrorState message={error} onRetry={retryReports} />
            : data === null ? <SkeletonRows rows={4} />
              : !chartData.some(row => row.rx !== null || row.tx !== null) ? (
                <EmptyState
                  title="داده‌ی کافی برای نمودار نیست"
                  hint="عامل باید با پرچم --enable-traffic اجرا شود و چند نمونه بفرستد (نرخ از اختلاف دو نمونه‌ی متوالی ساخته می‌شود)."
                />
              ) : (
                <TrendChart
                  data={chartData}
                  ariaLabel="روند نرخ ترافیک رابط"
                  labelFormatter={fmtTimestamp}
                  tickFormatter={millis => fmtHistoryTick(millis, hours >= 24)}
                  timeWindow={chartData.length > 1 ? { start: chartData[0].timeMs, end: chartData[chartData.length - 1].timeMs } : undefined}
                  valueFormatter={byteRate}
                  series={[
                    { key: "rx", label: "دریافت", color: CHART_COLORS.accent, maxGapMs },
                    { key: "tx", label: "ارسال", color: CHART_COLORS.accent2, maxGapMs },
                  ]}
                />
              )}
        </Card>

        <Card title="پرونده‌ی نمونه‌ها (خام)" pad={false}>
          {error ? <EmptyState title="نمونه‌ها در دسترس نیستند" /> : data === null ? <SkeletonRows rows={4} />
            : (data.samples ?? []).length === 0 ? (
              <EmptyState title="نمونه‌ای ثبت نشده"
                hint="عامل بدون --enable-traffic داده‌ی ترافیک نمی‌فرستد." />
            ) : (
              <div className="table-wrap" style={{ maxHeight: 300 }}>
                <table className="data">
                  <thead>
                    <tr><th>زمان</th><th>رابط</th><th>↓ نرخ</th><th>↑ نرخ</th><th>اتصال‌ها</th></tr>
                  </thead>
                  <tbody>
                    {data.samples.slice(-40).reverse().map((s, i) => (
                      <tr key={`${s.ts}-${s.interface}-${i}`}>
                        <td className="small muted">{fmtTimestamp(s.timeMs)}</td>
                        <td className="small technical">{s.interface}</td>
                        <td className="small">{s.rx_rate != null ? byteRate(s.rx_rate) : "—"}</td>
                        <td className="small">{s.tx_rate != null ? byteRate(s.tx_rate) : "—"}</td>
                        <td className="small">{finite(s.active_connections) ? faNum(s.active_connections) : "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
        </Card>
      </div>

      <Card pad={false} title="اتصال‌های فعال در آخرین گزارش (متادیتا؛ بدون محتوا)">
        {error ? <EmptyState title="اتصال‌ها در دسترس نیستند" /> : data === null ? <SkeletonRows rows={2} /> :
        !latestConns || latestConns.length === 0 ? (
          <EmptyState title={latestConns ? "اتصال فعالی گزارش نشده" : "نمونهٔ اتصال در دسترس نیست"}
            hint="فقط اتصال‌های TCP خودِ سیستم عامل در لحظه‌ی جمع‌آوری؛ بدون نام پروسه." />
        ) : (
          <div className="table-wrap">
            <table className="data">
              <thead><tr><th>مبدأ محلی</th><th>مقصد</th><th>وضعیت</th></tr></thead>
              <tbody>
                {latestConns.slice(0, 50).map((c, i) => (
                  <tr key={i}>
                    <td className="technical small">{c.local}</td>
                    <td className="technical small">{c.remote}</td>
                    <td className="small">{c.state ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="small muted" style={{ margin: "10px 14px 12px" }}>
          حریم خصوصی: فقط متادیتای ترافیک سیستمِ خود عامل جمع‌آوری می‌شود — بدون payload،
          بدون نام پروسه، بدون ترافیک سایر دستگاه‌ها.
        </div>
      </Card>
    </div>
  );
}
