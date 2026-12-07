import { useState } from "react";
import type { AgentSummary, NetworkInterface } from "../lib/types";
import { usePerformance } from "../lib/usePerformance";
import type { RecentReads } from "../lib/recentReads";
import {
  bytes, finite, missing, percent, quantity, trafficRate,
  type AgentPerformanceBundle, type MetricValue,
} from "../lib/monitoring";
import { utcMillis } from "../lib/timestamps";
import { Card, ErrorState, SkeletonRows, StatCard, StatusPill } from "./ui";
import { CHART_COLORS } from "./charts";
import { CollectionBadge, Facts, HistoryChart, Measure, ResourceState, Time } from "./PerformanceReadings";
import { Disks, Filesystems, Interfaces } from "./PerformanceResources";
import "../styles/performance.css";

const categories: Record<string, string> = {
  cpu: "پردازنده", memory: "حافظه", swap: "Swap", filesystem: "فایل‌سیستم", disk_io: "ورودی و خروجی دیسک",
  network: "شبکه", service: "سرویس‌ها", sensor: "حسگرها",
};

function observedCount(count: number, metric?: MetricValue) {
  return count || metric?.raw_status === "available" ? quantity(count) : missing;
}

function Summary({ data, selected }: { data: AgentPerformanceBundle; selected: string }) {
  const m = data.summary_metrics;
  const files = data.filesystems.filter((row) => row.resource_active);
  const busiest = files.filter((r) => r.metrics["system.disk.filesystem.used_percent"]?.raw_status === "available" &&
    finite(r.used_percent) && r.used_percent >= 0 && r.used_percent <= 100).sort((a, b) => b.used_percent! - a.used_percent!)[0];
  const iface = data.interfaces.find((r) => r.resource_id != null && r.resource_id === (selected || data.interface_history_resource));
  return <section className="perf-summary" aria-label="خلاصهٔ عملکرد">
    <StatCard label="مصرف پردازنده" value={<Measure metric={m.cpu_utilization_percent} format={percent} />}
      hint={<>{m.cpu_utilization_percent?.status === "available" && percent(m.cpu_utilization_percent.value_numeric) !== missing && <CollectionBadge state="available" />}
        <div>هستهٔ منطقی <Measure metric={m.cpu_logical_cores} format={quantity} /></div>
        <div>آخرین مشاهدهٔ موفق <Time at={m.cpu_utilization_percent?.last_success_at} /></div></>} />
    {(["memory", "swap"] as const).map((prefix) => <StatCard key={prefix} label={prefix === "memory" ? "حافظهٔ RAM" : "حافظهٔ Swap"}
      color={prefix === "memory" ? CHART_COLORS.accent2 : CHART_COLORS.muted}
      value={<Measure metric={m[prefix + "_used_percent"]} format={percent} />}
      hint={<Facts rows={[
        ["کل", <Measure metric={m[prefix + "_total_bytes"]} format={bytes} />],
        ["مصرف‌شده", <Measure metric={m[prefix + "_used_bytes"]} format={bytes} />],
        ["قابل استفاده", <Measure metric={m[prefix === "memory" ? "memory_available_bytes" : "swap_free_bytes"]} format={bytes} />],
      ]} />} />)}
    <StatCard label="فایل‌سیستم‌های مشاهده‌شده" color={CHART_COLORS.warn}
      value={observedCount(files.length, data.collector_statuses.filesystem)}
      hint={<><CollectionBadge state={data.collector_statuses.filesystem?.status} />
        {busiest && <div>بیشترین مصرف <bdi>{busiest.name}</bdi> · <Measure metric={busiest.metrics["system.disk.filesystem.used_percent"]} format={percent} />
          <div>فضای قابل استفاده <Measure metric={busiest.metrics["system.disk.filesystem.available_bytes"]} format={bytes} /></div></div>}</>} />
    <StatCard label="رابط‌های مشاهده‌شده" value={observedCount(data.interfaces.filter((r) => r.resource_active).length, data.collector_statuses.network)}
      hint={<><CollectionBadge state={data.collector_statuses.network?.status} />
        {iface && <div><bdi>{iface.name}</bdi> · دریافت <Measure metric={iface.metrics["network.interface.rx_bytes"]} value={iface.rx_rate_bps ?? null} format={trafficRate} />
          {" / "}ارسال <Measure metric={iface.metrics["network.interface.tx_bytes"]} value={iface.tx_rate_bps ?? null} format={trafficRate} /></div>}
        <div>آخرین مشاهدهٔ موفق <Time at={data.collector_statuses.network?.last_success_at} /></div></>} />
  </section>;
}

function Services({ data, platform }: { data: AgentPerformanceBundle; platform: string | null }) {
  const observed = new Map(data.services.filter((r) => r.configured).map((r) => [r.resource_id, r]));
  return <Card title="سرویس‌های پیکربندی‌شده" extra={<CollectionBadge state={data.collector_statuses.service?.status} />}>
    {!data.configured_services.length ? <p className="perf-empty">سرویسی برای پایش پیکربندی نشده است.</p> :
      <div className="table-wrap"><table className="data" aria-label="سرویس‌های پیکربندی‌شده"><thead><tr>
        <th>شناسهٔ سرویس</th><th>سیستم‌عامل</th><th>وضعیت مشاهده‌شده</th><th>جمع‌آوری</th><th>آخرین مشاهده</th>
      </tr></thead><tbody>{data.configured_services.map((id) => {
        const service = observed.get(id);
        const metric = service?.metrics["system.service.status"];
        const os = service?.metadata.os;
        return <tr key={id}><th scope="row"><bdi>{id}</bdi></th><td>{typeof os === "string" ? os : platform ?? missing}</td>
          <td><bdi>{metric?.value_text ?? missing}</bdi></td><td><CollectionBadge state={metric?.status} />
            {service && <ResourceState row={service} />}</td><td><Time at={metric?.last_seen_at} /></td></tr>;
      })}</tbody></table></div>}
  </Card>;
}

function CollectionHealth({ data, agent }: { data: AgentPerformanceBundle; agent: AgentSummary }) {
  return <Card title="سلامت جمع‌آوری" extra={<StatusPill state={data.agent_status} />}>
    <Facts rows={[
      ["آخرین ضربان عامل", <Time at={agent.last_heartbeat_at} />],
      ["آخرین نمونهٔ متریک", <Time at={data.last_collected_at} />],
      ["آخرین جمع‌آوری موفق", <Time at={data.last_successful_collection_at} />],
      ["تازگی آخرین نمونه", <CollectionBadge state={data.freshness} />],
    ]} />
    <div className="table-wrap"><table className="data" aria-label="سلامت جمع‌آورنده‌ها"><thead><tr>
      <th>جمع‌آورنده</th><th>وضعیت</th><th>آخرین تلاش</th><th>آخرین موفقیت</th><th>علت گزارش‌شده</th>
    </tr></thead><tbody>{Object.entries(categories).map(([key, label]) => {
      const metric = data.collector_statuses[key];
      return <tr key={key}><th scope="row">{label}</th><td><CollectionBadge state={metric?.status} /></td>
        <td><Time at={metric?.last_seen_at} /></td><td><Time at={metric?.last_success_at} /></td><td dir="auto">{metric?.reason ?? missing}</td></tr>;
    })}</tbody></table></div>
    {data.sensors.length > 0 && <details><summary>دمای حسگرها (°C)</summary>
      <dl className="perf-facts">{data.sensors.map((r) => <div key={r.resource_id}><dt>{r.name}</dt>
        <dd><Measure metric={r.metrics["system.sensor.temperature_celsius"]}
          format={(v) => finite(v) ? v.toLocaleString("fa-IR") + " °C" : missing} /></dd></div>)}</dl></details>}
  </Card>;
}

export default function EndpointPerformance({ agent, inventory, reads }: {
  agent: AgentSummary; inventory: NetworkInterface[]; reads?: RecentReads<AgentPerformanceBundle>;
}) {
  const [hours, setHours] = useState(1);
  const [disk, setDisk] = useState("");
  const [iface, setIface] = useState("");
  const { latest: data, history, error, retry } = usePerformance(agent.id, hours, disk, iface, reads);
  const m = data?.summary_metrics ?? {};

  return <section className="performance" aria-label="عملکرد نقطهٔ پایانی">
    <div className="perf-toolbar"><div><h2>عملکرد نقطهٔ پایانی</h2>
      <span className="small muted">آخرین دریافت داشبورد <Time at={data?.generated_at} /> · زمان تهران</span></div>
      <label className="perf-select">بازهٔ تاریخچه
        <select value={hours} onChange={(event) => setHours(Number(event.target.value))}>
          {[1, 6, 24, 168, 720].map((h) => <option key={h} value={h}>{h === 720 ? "۳۰ روز اخیر" : h === 168 ? "۷ روز اخیر" : quantity(h) + " ساعت اخیر"}</option>)}
        </select>
      </label>
    </div>
    {error && <div className="card" role="alert"><ErrorState message={error} onRetry={retry} />
      {data && <p className="perf-empty">اطلاعات نمایش‌داده‌شده مربوط به آخرین دریافت موفق است.</p>}</div>}
    {!data && !error && <div className="card" role="status" aria-label="در حال دریافت عملکرد"><SkeletonRows rows={4} /></div>}
    {data && <>
      {(data.agent_status !== "active" || agent.status !== "active") && <div className="perf-notice"><CollectionBadge state="agent_offline" /> آخرین نمونهٔ ثبت‌شده <Time at={data.last_collected_at} /></div>}
      {data.freshness === "stale" && <div className="perf-notice"><CollectionBadge state="stale" /> آخرین جمع‌آوری موفق <Time at={data.last_successful_collection_at} /></div>}
      {utcMillis(data.last_collected_at) == null && <div className="perf-notice">هنوز نمونهٔ متریک از این عامل دریافت نشده است.</div>}
      {data.truncated && <div className="perf-notice">تعداد منابع به سقف نمایش API رسیده است. فهرست و شمارش منابع محدود است.</div>}
      {history?.history_truncated && <div className="perf-notice">بخشی از نمونه‌ها هنوز در تاریخچهٔ تجمیعی آماده نیست.</div>}
      <Summary data={data} selected={iface} />
      <div className="perf-charts">
        <Card title="پردازنده" extra={<CollectionBadge state={data.collector_statuses.cpu?.status} />}>
          <HistoryChart label="تاریخچهٔ مصرف پردازنده" history={history} samples={history?.cpu.history} error={error}
            series={[{ key: "utilization", label: "مصرف", color: CHART_COLORS.accent, interval: m.cpu_utilization_percent?.interval_seconds },
              { key: "iowait", label: "انتظار I/O", color: CHART_COLORS.warn, interval: m.cpu_iowait_percent?.interval_seconds }]} />
          <Facts rows={[
            ["انتظار I/O", <Measure metric={m.cpu_iowait_percent} format={percent} />],
            ...[1, 5, 15].map((n): [string, React.ReactNode] => [`میانگین بار ${quantity(n)} دقیقه`, <Measure metric={m["cpu_load" + n]} format={quantity} />]),
            ["طول صف پردازنده", <Measure metric={m.processor_queue_length} format={quantity} />],
          ]} />
          {data.cpu.cores.length > 0 && <details><summary>مصرف هر هسته ({quantity(data.cpu.cores.length)})</summary>
            <div className="perf-cores">{data.cpu.cores.map((r) => <div key={r.resource_id}><bdi>{r.name}</bdi>
              <Measure metric={r.metrics["system.cpu.core.utilization_percent"]} format={percent} /><ResourceState row={r} /></div>)}</div></details>}
        </Card>
        <Card title="تاریخچهٔ RAM و Swap" extra={<CollectionBadge state={data.collector_statuses.memory?.status} />}>
          <HistoryChart label="تاریخچهٔ مصرف RAM و Swap" history={history} samples={history?.memory.history} error={error}
            series={[{ key: "memory_used_percent", label: "RAM", color: CHART_COLORS.accent2, interval: m.memory_used_percent?.interval_seconds },
              { key: "swap_used_percent", label: "Swap", color: CHART_COLORS.warn, interval: m.swap_used_percent?.interval_seconds }]} />
          <Facts rows={[
            ["آخرین مشاهدهٔ موفق RAM", <Time at={m.memory_used_percent?.last_success_at} />],
            ["آخرین مشاهدهٔ موفق Swap", <Time at={m.swap_used_percent?.last_success_at} />],
          ]} />
        </Card>
      </div>
      <Filesystems data={data} />
      {data.filesystems.length > 0 && <Card title={<>تاریخچهٔ مصرف فایل‌سیستم <bdi>{history?.filesystem_history_name}</bdi></>}>
        <HistoryChart label="تاریخچهٔ مصرف فایل‌سیستم" history={history} samples={history?.filesystem_history}
          error={error} series={[{ key: "used_percent", label: "مصرف", color: CHART_COLORS.warn }]} />
      </Card>}
      <Disks data={data} history={history} error={error} selected={disk} onSelect={setDisk} />
      <Interfaces data={data} history={history} error={error} selected={iface} onSelect={setIface} inventory={inventory} />
      <Services data={data} platform={agent.platform} />
      <CollectionHealth data={data} agent={agent} />
    </>}
  </section>;
}
