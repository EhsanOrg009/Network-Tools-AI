import type { CSSProperties } from "react";
import {
  bytes, byteRate, exactCounter, finite, linkSpeed, missing, percent, quantity, trafficRate,
  type AgentPerformanceBundle, type InterfaceMetrics, type MetricValue, type MonitoringResource,
} from "../lib/monitoring";
import type { NetworkInterface } from "../lib/types";
import { CHART_COLORS } from "./charts";
import { CollectionBadge, Facts, HistoryChart, Measure, ResourceState, Time } from "./PerformanceReadings";
import { Card } from "./ui";

const fsKey = "system.disk.filesystem.";
const io = "system.disk.io.";
const net = "network.interface.";

function metaText(row: MonitoringResource, key: string) {
  const value = row.metadata[key];
  return typeof value === "string" ? value : undefined;
}

function Counter({ metric, capacity = false }: { metric?: MetricValue; capacity?: boolean }) {
  const exact = exactCounter(metric);
  return <span title={exact === missing ? undefined : exact + (capacity ? " B" : "")}>
    <Measure metric={metric} format={capacity ? bytes : () => exact} />
  </span>;
}

function ResourceSelect({ label, rows, value, onChange }: {
  label: string; rows: MonitoringResource[]; value: string; onChange: (id: string) => void;
}) {
  return <label className="perf-select">{label}
    <select value={value} onChange={(event) => onChange(event.target.value)}>
      <option value="">انتخاب خودکار</option>
      {rows.filter((r) => r.resource_id != null).map((r) =>
        <option key={r.resource_id} value={r.resource_id!}>{r.name}{r.resource_active ? "" : " (تاریخی)"}</option>)}
    </select>
  </label>;
}

export function Filesystems({ data }: { data: AgentPerformanceBundle }) {
  return <Card title="فضای فایل‌سیستم‌ها" extra={<CollectionBadge state={data.collector_statuses.filesystem?.status} />}>
    {data.filesystems.length === 0 ? <p className="perf-empty">فایل‌سیستمی گزارش نشده است.</p> :
      <div className="table-wrap"><table className="data" aria-label="فضای فایل‌سیستم‌ها">
        <thead><tr><th>نقطهٔ اتصال یا درایو</th><th>ظرفیت کل</th><th>مصرف‌شده</th><th>قابل استفاده</th><th>درصد مصرف</th><th>آخرین مشاهدهٔ موفق</th></tr></thead>
        <tbody>{data.filesystems.map((r) => {
          const used = r.metrics[fsKey + "used_percent"];
          const utilization = used?.value_numeric;
          return <tr key={r.resource_id}><th scope="row"><bdi>{r.name}</bdi> <ResourceState row={r} />
            <small className="perf-sub" dir="auto">{[metaText(r, "device"), metaText(r, "fstype")].filter(Boolean).join(" · ")}</small></th>
            {["total_bytes", "used_bytes", "available_bytes"].map((field) =>
              <td key={field}><Measure metric={r.metrics[fsKey + field]} format={bytes} /></td>)}
            <td><Measure metric={used} format={percent} />
              {used?.raw_status === "available" && finite(utilization) && utilization >= 0 && utilization <= 100 &&
                <meter min={0} max={100} value={utilization} aria-label={`مصرف ${r.name}`}
                  style={{ "--meter-color": `color-mix(in srgb, var(--warn) ${utilization}%, var(--accent))` } as CSSProperties} />}
            </td><td><Time at={r.last_success_at} /></td></tr>;
        })}</tbody>
      </table></div>}
  </Card>;
}

interface HistoryProps {
  data: AgentPerformanceBundle; history: AgentPerformanceBundle | null; error: string | null;
  selected: string; onSelect: (id: string) => void;
}

export function Disks({ data, history, error, selected, onSelect }: HistoryProps) {
  const selectedDisk = data.disks.find((row) => row.resource_id === (selected || data.disk_history_resource));
  return <Card title="ورودی و خروجی دیسک" extra={<CollectionBadge state={data.collector_statuses.disk_io?.status} />}>
    {!data.disks.length ? <p className="perf-empty">دادهٔ دیسک گزارش نشده است.</p> : <>
      <div className="table-wrap"><table className="data" aria-label="ورودی و خروجی دیسک">
        <thead><tr><th>دیسک</th><th>مجموع خواندن</th><th>مجموع نوشتن</th><th>نرخ خواندن</th><th>نرخ نوشتن</th><th>خواندن / ثانیه</th><th>نوشتن / ثانیه</th><th>زمان مشغولی</th><th>آخرین مشاهدهٔ موفق</th></tr></thead>
        <tbody>{data.disks.map((r) => <tr key={r.resource_id}>
          <th scope="row"><bdi>{r.name}</bdi> <ResourceState row={r} /></th>
          <td><Counter metric={r.metrics[io + "read_bytes"]} capacity /></td><td><Counter metric={r.metrics[io + "write_bytes"]} capacity /></td>
          <td><Measure metric={r.metrics[io + "read_bytes"]} value={r.read_bytes_per_sec ?? null} format={byteRate} /></td>
          <td><Measure metric={r.metrics[io + "write_bytes"]} value={r.write_bytes_per_sec ?? null} format={byteRate} /></td>
          <td><Measure metric={r.metrics[io + "read_ops_total"]} value={r.read_iops ?? null} format={quantity} /></td>
          <td><Measure metric={r.metrics[io + "write_ops_total"]} value={r.write_iops ?? null} format={quantity} /></td>
          <td><Measure metric={r.metrics[io + "busy_time_ms_total"]} value={r.busy_percent ?? null} format={percent} /></td>
          <td><Time at={r.last_success_at} /></td></tr>)}</tbody>
      </table></div>
      <div className="perf-chart-head"><h4>تاریخچهٔ خواندن و نوشتن {selectedDisk && <bdi>{selectedDisk.name}</bdi>}</h4>
        <ResourceSelect label="دیسک نمودار" rows={data.disks} value={selected} onChange={onSelect} /></div>
      <HistoryChart label="نرخ خواندن و نوشتن دیسک" history={history} samples={history?.disk_history} error={error} format={byteRate}
        series={[{ key: "read_bytes_per_sec", label: "خواندن", color: CHART_COLORS.accent, interval: selectedDisk?.metrics[io + "read_bytes"]?.interval_seconds },
          { key: "write_bytes_per_sec", label: "نوشتن", color: CHART_COLORS.accent2, interval: selectedDisk?.metrics[io + "write_bytes"]?.interval_seconds }]} />
      <p className="small muted">نرخ‌ها به دو مشاهدهٔ معتبر و پیوسته نیاز دارند. پس از بازنشانی شمارنده، نرخ تا نمونهٔ معتبر بعدی ناموجود است.</p>
    </>}
  </Card>;
}

function inventoryFor(row: InterfaceMetrics, inventory: NetworkInterface[]) {
  if (!row.resource_active) return undefined;
  const guid = (v: unknown) => typeof v === "string" ? v.replace(/[{}]/g, "").toLowerCase() : null;
  const id = guid(row.metadata.interface_guid);
  return inventory.find((i) => id && guid(i.interface_guid) === id) ??
    inventory.find((i) => finite(row.metadata.ifindex) && i.ifindex === row.metadata.ifindex) ??
    inventory.find((i) => i.name === row.name);
}

export function InterfaceCounters({ iface }: { iface: InterfaceMetrics }) {
  return <div className="table-wrap"><table className="data" aria-label="شمارنده‌های تجمعی رابط انتخابی">
    <thead><tr><th>جهت</th><th>حجم تجمعی</th><th>بسته‌ها</th><th>خطاها</th><th>بسته‌های حذف‌شده</th></tr></thead>
    <tbody>{["rx", "tx"].map(direction => <tr key={direction}><th scope="row">{direction === "rx" ? "دریافت" : "ارسال"}</th>
      {["bytes", "packets", "errors_total", "dropped_total"].map(field =>
        <td key={field}><Counter metric={iface.metrics[net + direction + "_" + field]} capacity={field === "bytes"} /></td>)}
    </tr>)}</tbody>
  </table></div>;
}

export function Interfaces({ data, history, error, selected, onSelect, inventory }: HistoryProps & { inventory: NetworkInterface[] }) {
  const iface = data.interfaces.find((r) => r.resource_id != null && r.resource_id === (selected || data.interface_history_resource));
  return <Card title="رابط‌های شبکه" extra={<CollectionBadge state={data.collector_statuses.network?.status} />}>
    {!data.interfaces.length ? <p className="perf-empty">رابط شبکه‌ای گزارش نشده است.</p> : <>
      <div className="table-wrap"><table className="data" aria-label="هویت و وضعیت رابط‌های شبکه">
        <thead><tr><th>رابط / نوع</th><th>شاخص</th><th>نشانی‌های IP / MAC</th><th>وضعیت مدیریتی</th><th>وضعیت عملیاتی</th><th>سرعت پیوند</th><th>آخرین مشاهدهٔ موفق</th></tr></thead>
        <tbody>{data.interfaces.map((r) => {
          const inv = inventoryFor(r, inventory);
          const speed = r.metrics[net + "link_speed_bps"];
          const legacySpeed = r.metrics[net + "link_speed"];
          return <tr key={r.resource_id ?? "inventory/" + r.name}>
            <th scope="row"><bdi>{r.name}</bdi> <ResourceState row={r} /><small className="perf-sub">{r.classification || inv?.classification || inv?.type}</small></th>
            <td>{quantity(r.metadata.ifindex ?? inv?.ifindex)}</td><td><bdi dir="ltr">{[...r.ipv4, ...r.ipv6].join(", ") || missing}</bdi>
              <small className="perf-sub"><bdi dir="ltr">{r.mac ?? missing}</bdi></small></td>
            {["admin_state", "oper_state"].map((field) => <td key={field}><Measure metric={r.metrics[net + field]} format={() => r.metrics[net + field]?.value_text ?? missing} /></td>)}
            <td><Measure metric={speed?.raw_status !== "available" && legacySpeed?.raw_status === "available" ? legacySpeed : speed} value={r.link_speed_bps ?? null} format={linkSpeed} /></td>
            <td><Time at={r.last_success_at} /></td></tr>;
        })}</tbody></table></div>
      {data.interfaces.some((r) => r.resource_id) && <>
        <div className="perf-chart-head"><h4>ترافیک {iface && <bdi>{iface.name}</bdi>}</h4>
          <ResourceSelect label="رابط نمودار و شمارنده‌ها" rows={data.interfaces} value={selected} onChange={onSelect} /></div>
        {iface && <>
          <Facts rows={[
            ["نرخ دریافت", <Measure metric={iface.metrics[net + "rx_bytes"]} value={iface.rx_rate_bps ?? null} format={trafficRate} />],
            ["نرخ ارسال", <Measure metric={iface.metrics[net + "tx_bytes"]} value={iface.tx_rate_bps ?? null} format={trafficRate} />],
            ["استفاده از ظرفیت پیوند", <bdi>{percent(iface.bandwidth_utilization_percent)}</bdi>],
          ]} />
          <InterfaceCounters iface={iface} />
        </>}
        <HistoryChart label="نرخ دریافت و ارسال رابط" history={history} samples={history?.interface_history} error={error} format={byteRate}
          series={[{ key: "rx_bytes_per_sec", label: "دریافت", color: CHART_COLORS.accent, interval: iface?.metrics[net + "rx_bytes"]?.interval_seconds },
            { key: "tx_bytes_per_sec", label: "ارسال", color: CHART_COLORS.accent2, interval: iface?.metrics[net + "tx_bytes"]?.interval_seconds }]} />
      </>}
    </>}
  </Card>;
}
