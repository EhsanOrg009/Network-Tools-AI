/**
 * Traffic Monitoring for one endpoint — data source: the agent's own
 * periodic reports (`POST /api/agent/v1/traffic`), host-local metadata only
 * (interface counters + active connections; never payloads, never other
 * hosts' traffic).
 */

import { useCallback, useMemo, useState } from "react";
import { api, ApiError } from "../lib/api";
import { usePolling } from "../lib/polling";
import { faNum, fmtDateTime, fmtTime } from "../lib/format";
import { Card, EmptyState, ErrorState, SkeletonRows } from "./ui";
import { usePerformance } from "../lib/usePerformance";
import { HistoryChart } from "./PerformanceReadings";
import { byteRate } from "../lib/monitoring";
import { TrendChart, CHART_COLORS } from "./charts";

export interface TrafficSample {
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

export interface TrafficBundle {
  samples: TrafficSample[];
  latest: TrafficSample | null;
  hours: number;
}

function trafficBundle(value: unknown): TrafficBundle {
  if (!value || typeof value !== "object" || !("samples" in value) || !Array.isArray(value.samples)) {
    throw new Error("پاسخ تاریخچهٔ ترافیک معتبر نیست.");
  }
  const bundle = value as TrafficBundle;
  const validSample = (sample: TrafficSample | null): sample is TrafficSample =>
    !!sample && typeof sample.interface === "string" && typeof sample.ts === "string" &&
    Number.isFinite(Date.parse(sample.ts));
  return {
    ...bundle,
    samples: bundle.samples.filter(validSample),
    latest: validSample(bundle.latest) ? bundle.latest : null,
  };
}

export default function TrafficMonitor({ agentId }: { agentId: string }) {
  const [result, setResult] = useState<{ hours: number; data?: TrafficBundle; error?: string } | null>(null);
  const [hours, setHours] = useState(24);
  const [nativeInterface, setNativeInterface] = useState("");
  const native = usePerformance(agentId, hours, "", nativeInterface);
  const legacyHours = Math.min(168, hours);
  const [refreshKey, setRefresh] = useState(0);
  const data = result?.hours === hours ? result.data ?? null : null;
  const error = result?.hours === hours ? result.error : undefined;

  const load = useCallback(async (signal: AbortSignal) => {
    try {
      const response = await api.get<unknown>(`/api/admin/v1/agents/${encodeURIComponent(agentId)}/traffic?hours=${legacyHours}`, { signal });
      const data = trafficBundle(response);
      if (!signal.aborted) setResult({ hours, data });
    } catch (e) {
      if (!signal.aborted) setResult({ hours, error: e instanceof ApiError ? e.detail
        : e instanceof Error ? e.message : "خواندن دادهٔ ترافیک ناموفق بود." });
    }
  }, [agentId, hours, legacyHours]);

  usePolling(load, 30000, false, refreshKey);

  const interfaces = useMemo(() => [...new Set(data?.samples.map(s => s.interface))], [data]);
  const [iface, setIface] = useState("");
  const selected = interfaces.includes(iface) ? iface : interfaces[0] ?? "";
  const chartData = useMemo(() => (data?.samples ?? [])
    .filter(s => s.interface === selected)
    .sort((a, b) => Date.parse(a.ts) - Date.parse(b.ts))
    .map(s => ({ date: s.ts, rx: Number.isFinite(s.rx_rate) ? s.rx_rate : null,
      tx: Number.isFinite(s.tx_rate) ? s.tx_rate : null })), [data, selected]);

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
        {native.latest?.agent_status === "stale" && <p className="small muted">عامل در دسترس نیست. داده‌های موجود تاریخی‌اند.</p>}
        {native.history?.history_truncated && <p className="small muted">بخشی از تاریخچه محدود است.</p>}
        <HistoryChart label="تاریخچهٔ پهنای باند رابط" history={native.history} samples={native.history?.interface_history}
          error={native.error} format={byteRate} series={[
            { key: "rx_bytes_per_sec", label: "دریافت", color: CHART_COLORS.accent },
            { key: "tx_bytes_per_sec", label: "ارسال", color: CHART_COLORS.accent2 },
          ]} />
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
              <button className="btn sm" aria-label="بارگیری مجدد ترافیک" onClick={() => setRefresh((k) => k + 1)}>↻</button>
            </div>
          }
        >
          {hours > legacyHours && <p className="small muted">گزارش‌های اختیاری حداکثر ۷ روز را پوشش می‌دهند.</p>}
          {error ? <ErrorState message={error} onRetry={() => setRefresh((k) => k + 1)} />
            : data === null ? <SkeletonRows rows={4} />
              : !chartData.some(row => row.rx !== null || row.tx !== null) ? (
                <EmptyState
                  title="داده‌ی کافی برای نمودار نیست"
                  hint="عامل باید با پرچم --enable-traffic اجرا شود و چند نمونه بفرستد (نرخ از اختلاف دو نمونه‌ی متوالی ساخته می‌شود)."
                />
              ) : (
                <>
                  <TrendChart
                    data={chartData}
                    ariaLabel="روند نرخ ترافیک رابط"
                    labelFormatter={hours > 24 ? fmtDateTime : fmtTime}
                    valueFormatter={byteRate}
                    series={[
                      { key: "rx", label: "Download", color: CHART_COLORS.accent },
                      { key: "tx", label: "Upload", color: CHART_COLORS.accent2 },
                    ]}
                  />
                </>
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
                    {[...(data.samples ?? [])].reverse().slice(0, 40).map((s, i) => (
                      <tr key={`${s.ts}-${s.interface}-${i}`}>
                        <td className="small muted">{fmtDateTime(s.ts)}</td>
                        <td className="small technical">{s.interface}</td>
                        <td className="small">{s.rx_rate != null ? byteRate(s.rx_rate) : "—"}</td>
                        <td className="small">{s.tx_rate != null ? byteRate(s.tx_rate) : "—"}</td>
                        <td className="small">{s.active_connections != null ? faNum(s.active_connections) : "—"}</td>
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
