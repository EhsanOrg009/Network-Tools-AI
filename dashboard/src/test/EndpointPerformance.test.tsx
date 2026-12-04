import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import EndpointPerformance from "../components/EndpointPerformance";
import AgentDetail from "../pages/AgentDetail";
import { api } from "../lib/api";
import type { AgentSummary } from "../lib/types";
import type { AgentPerformanceBundle, InterfaceMetrics, MetricValue, MonitoringResource } from "../lib/monitoring";

vi.mock("../lib/api", () => ({ api: { get: vi.fn() } }));
const get = vi.mocked(api.get);
const stamp = "2026-11-25T12:00:00+00:00";
const agent: AgentSummary = {
  id: "agt_test", hostname: "test-endpoint", platform: "Linux", agent_version: "fixture", status: "active",
  enrolled_at: stamp, revoked_at: null, last_heartbeat_at: stamp, seconds_since_heartbeat: 0, heartbeat_interval_seconds: 30,
  capabilities: [], claimed_ips: [], latest_inventory_at: null,
};
function metric(key: string, value: number | string | null, unit = "percent", status = "available"): MetricValue {
  return { key, value_numeric: typeof value === "number" ? value : null, value_text: typeof value === "string" ? value : null,
    status, raw_status: ["stale", "agent_offline"].includes(status) ? "available" : status, unit, stale: status === "stale",
    agent_offline: status === "agent_offline", last_seen_at: stamp, last_success_at: value == null ? null : stamp,
    interval_seconds: 15, reason: null, metadata: {} };
}
function resource(id: string, name: string, metrics: MetricValue[]): MonitoringResource {
  return { resource_id: id, name, metrics: Object.fromEntries(metrics.map((m) => [m.key, m])), metadata: { display_name: name },
    resource_active: true, last_seen_at: stamp, last_success_at: stamp, stale: false };
}
const ep = Date.parse(stamp) / 1000;
const point = (offset: number) => ({ ts_epoch: ep + offset, ts: new Date((ep + offset) * 1000).toISOString() });
function network(name: string, index: number): InterfaceMetrics {
  const key = "network.interface.";
  const row = resource("if:" + name, name, [metric(key + "rx_bytes", 8192, "bytes"), metric(key + "tx_bytes", 2048, "bytes"),
    metric(key + "rx_packets", 123, "packets"), metric(key + "rx_errors_total", 0, "count"),
    metric(key + "admin_state", "up", "state"), metric(key + "oper_state", "unknown", "state")]);
  return { ...row, metadata: { ifindex: index }, classification: index === 2 ? "ethernet" : "vpn", mac: null,
    ipv4: ["192.0.2." + index], ipv6: [], oper_state: "unknown", admin_state: "up", rx_bytes_total: 8192, tx_bytes_total: 2048,
    link_speed_bps: null, rx_rate_bps: index * 8192, tx_rate_bps: null, rx_packets_total: 123, tx_packets_total: null,
    rx_errors_total: 0, tx_errors_total: null, rx_dropped_total: null, tx_dropped_total: null, bandwidth_utilization_percent: null };
}
function bundle(url = ""): AgentPerformanceBundle {
  const params = new URL(url, "http://fixture").searchParams;
  const disk = params.get("disk_resource") ?? "disk:sda";
  const iface = params.get("interface_resource") ?? "if:eth0";
  const history = params.get("include_history") !== "false";
  const m = {
    cpu_utilization_percent: metric("system.cpu.utilization", 42.5), cpu_logical_cores: metric("system.cpu.logical_cores", 2, "count"),
    cpu_iowait_percent: metric("system.cpu.iowait_percent", null, "percent", "unsupported"),
    cpu_load1: metric("system.cpu.load", 0.5, "load", "stale"),
    memory_used_percent: metric("system.memory.used_percent", 50), memory_total_bytes: metric("system.memory.total", 2048, "bytes"),
    memory_used_bytes: metric("system.memory.used_bytes", 1024, "bytes"), memory_available_bytes: metric("system.memory.available", 1024, "bytes"),
    swap_used_percent: metric("system.swap.used_percent", null, "percent", "not_configured"),
  };
  return { agent_id: agent.id, agent_status: "active", freshness: "fresh", hours: Number(params.get("hours") ?? 1), points: 240, generated_at: stamp,
    last_collected_at: stamp, last_successful_collection_at: stamp, collector_statuses: {
      cpu: metric("system.collector.status", "available", "state"), sensor: metric("system.collector.status", "error", "state", "error"),
    }, summary: Object.fromEntries(Object.entries(m).map(([key, v]) => [key, v.value_numeric])), summary_metrics: m,
    cpu: { cores: [{ ...resource("cpu0", "cpu0", [metric("system.cpu.core.utilization_percent", 40)]), utilization_percent: 40 }],
      history: history ? [{ ...point(-10), utilization: 42.5, idle: null, iowait: null, load1: 0.5 }, { ...point(-30), utilization: 0, idle: 100, iowait: null, load1: 0.5 }] : [] },
    memory: { history: history ? [{ ...point(-10), memory_used_percent: 50, swap_used_percent: null, memory_used_bytes: 1024, memory_available_bytes: 1024 }] : [] },
    filesystems: ["/", "/home"].map((name) => ({
      ...resource(name, name, [metric("system.disk.filesystem.used_percent", 90), metric("system.disk.filesystem.available_bytes", 1024, "bytes")]),
      ...{ total_bytes: null, used_bytes: null, available_bytes: 1024, used_percent: 90 },
    })),
    disks: ["sda", "sdb"].map((name) => ({ ...resource("disk:" + name, name, [metric("system.disk.io.read_bytes", 2048, "bytes")]),
      read_bytes_total: 2048, write_bytes_total: null, read_ops_total: null, write_ops_total: null, read_bytes_per_sec: null,
      write_bytes_per_sec: null, read_iops: null, write_iops: null, busy_percent: null })),
    disk_history_resource: disk, disk_history: history ? [{ ...point(-10), read_bytes_per_sec: disk === "disk:sdb" ? 200 : 400, write_bytes_per_sec: null }] : [],
    interfaces: [network("eth0", 2), network("wg0", 3)], interface_history_resource: iface,
    interface_history: history ? [{ ...point(-10), rx_bytes_per_sec: iface === "if:eth0" ? 2048 : 3072, tx_bytes_per_sec: null,
      interface: iface, rx_rate_bps: iface === "if:eth0" ? 16384 : 24576, tx_rate_bps: null }] : [],
    configured_services: ["sshd", "ntpd"], services: [{ ...resource("sshd", "sshd", [metric("system.service.status", "UNKNOWN", "state")]),
      state: "UNKNOWN", enabled: null, configured: true }], sensors: [], truncated: false };
}
const view = () => render(<EndpointPerformance agent={agent} inventory={[]} />);
beforeEach(() => { get.mockReset().mockImplementation(async (path) => bundle(path)); });
afterEach(() => vi.useRealTimers());

it("opens from Agent Detail and presents real units, resources, service states and collector health", async () => {
  get.mockImplementation(async (path) => path.includes("/performance?") ? bundle(path) :
    path.includes("?inventory=true") ? { agent } : { items: [] });
  render(<MemoryRouter initialEntries={["/dashboard/agents/agt_test"]} future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
    <Routes><Route path="/dashboard/agents/:agentId" element={<AgentDetail />} /></Routes></MemoryRouter>);
  fireEvent.click(await screen.findByRole("button", { name: "عملکرد" }));
  const summary = await screen.findByRole("region", { name: "خلاصهٔ عملکرد" });
  expect(summary).toHaveTextContent("۴۲٫۵٪");
  expect(summary).toHaveTextContent("۲ KiB");
  expect(summary).toHaveTextContent("۱ KiB");
  expect(summary).toHaveTextContent("پیکربندی نشده");
  expect(within(screen.getByRole("table", { name: "فضای فایل‌سیستم‌ها" })).getAllByRole("meter")).toHaveLength(2);
  expect(screen.getByRole("table", { name: "ورودی و خروجی دیسک" })).toHaveTextContent("sdb");
  expect(screen.getByRole("table", { name: "هویت و وضعیت رابط‌های شبکه" })).toHaveTextContent("192.0.2.3");
  expect(screen.getByRole("table", { name: "شمارنده‌های تجمعی رابط انتخابی" })).toHaveTextContent("۱۲۳");
  expect(screen.getByRole("table", { name: "سرویس‌های پیکربندی‌شده" })).toHaveTextContent("UNKNOWN");
  expect(screen.getByRole("row", { name: /ntpd/ })).toHaveTextContent("هنوز جمع‌آوری نشده");
  expect(screen.getByRole("table", { name: "سلامت جمع‌آورنده‌ها" })).toHaveTextContent("جمع‌آوری ناموفق");
  expect(screen.getAllByText("پشتیبانی نمی‌شود").length).toBeGreaterThan(0);
  expect(screen.getAllByText("دادهٔ قدیمی").length).toBeGreaterThan(0);
  fireEvent.click(screen.getByText(/مصرف هر هسته/));
  expect(screen.getByText("cpu0")).toBeVisible();
  expect(get).toHaveBeenCalledWith("/api/dashboard/v1/agents/agt_test/performance?hours=1&points=240", { signal: expect.any(AbortSignal) });
});

it("loads telemetry on demand and reuses fresh Performance and Traffic reads on tab return", async () => {
  get.mockImplementation(async path => {
    if (path.includes("/performance?")) return bundle(path);
    if (path.includes("/traffic?")) return { samples: [], latest: null };
    return { agent };
  });
  render(<MemoryRouter initialEntries={["/dashboard/agents/agt_test"]} future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
    <Routes><Route path="/dashboard/agents/:agentId" element={<AgentDetail />} /></Routes></MemoryRouter>);
  await screen.findByRole("heading", { name: "test-endpoint" });
  expect(get.mock.calls.map(([path]) => path)).toEqual(["/api/admin/v1/agents/agt_test?inventory=true&inventory_history=false"]);
  const open = (name: string) => fireEvent.click(screen.getByRole("button", { name }));
  open("عملکرد");
  await screen.findByRole("img", { name: "تاریخچهٔ مصرف پردازنده" });
  open("ترافیک");
  await screen.findByText("نمونه‌ای ثبت نشده");
  await screen.findByRole("img", { name: "تاریخچهٔ پهنای باند رابط" });
  open("سیستم");
  open("ترافیک");
  await screen.findByRole("img", { name: "تاریخچهٔ پهنای باند رابط" });
  open("عملکرد");
  await screen.findByRole("img", { name: "تاریخچهٔ مصرف پردازنده" });
  expect(get.mock.calls.filter(([path]) => path.includes("/performance?"))).toHaveLength(2);
  expect(get.mock.calls.filter(([path]) => path.includes("/traffic?"))).toHaveLength(1);
});

it("requests bounded ranges and selects histories by stable interface and disk identities", async () => {
  view();
  await screen.findByRole("img", { name: "نرخ دریافت و ارسال رابط" });
  fireEvent.change(screen.getByLabelText("رابط نمودار و شمارنده‌ها"), { target: { value: "if:wg0" } });
  await screen.findByRole("button", { name: /دریافت۳ KiB\/s|دریافت ۳ KiB\/s/, pressed: true });
  fireEvent.change(screen.getByLabelText("دیسک نمودار"), { target: { value: "disk:sdb" } });
  await screen.findByRole("button", { name: /خواندن\s*۲۰۰ B\/s/, pressed: true });
  fireEvent.change(screen.getByLabelText("بازهٔ تاریخچه"), { target: { value: "24" } });
  await waitFor(() => expect(get).toHaveBeenLastCalledWith(
    "/api/dashboard/v1/agents/agt_test/performance?hours=24&points=240&disk_resource=disk%3Asdb&interface_resource=if%3Awg0",
    { signal: expect.any(AbortSignal) }));
  await screen.findByRole("img", { name: "تاریخچهٔ مصرف پردازنده" });
});

it("shows loading, a retryable API failure, then never-collected values and empty history", async () => {
  let reject!: (e: Error) => void;
  get.mockImplementationOnce(() => new Promise((_, no) => { reject = no; }));
  view();
  expect(screen.getByRole("status", { name: "در حال دریافت عملکرد" })).toBeVisible();
  await act(async () => reject(new Error("API unavailable")));
  expect(screen.getByRole("alert")).toHaveTextContent("API unavailable");
  const data = bundle();
  get.mockResolvedValueOnce({ ...data, summary_metrics: {}, last_collected_at: null, last_successful_collection_at: null,
    freshness: "never_collected", cpu: { cores: [], history: [] }, memory: { history: [] }, filesystems: [], disks: [], interfaces: [],
    collector_statuses: {}, services: [], configured_services: [], disk_history: [], interface_history: [] });
  fireEvent.click(screen.getByRole("button", { name: "تلاش دوباره" }));
  expect(await screen.findByText(/هنوز نمونهٔ متریک/)).toBeVisible();
  expect(screen.getByRole("region", { name: "خلاصهٔ عملکرد" })).not.toHaveTextContent("۰٪");
  expect(screen.queryByRole("img", { name: "تاریخچهٔ مصرف پردازنده" })).toBeNull();
  expect(screen.getByText("فایل‌سیستمی گزارش نشده است.")).toBeVisible();
});

it("keeps offline history, missing measurements, inactive resources and per-resource failures explicit", async () => {
  const data = bundle();
  data.agent_status = "stale"; data.freshness = "agent_offline";
  data.interfaces[1].resource_active = false;
  const used = data.filesystems[0].metrics["system.disk.filesystem.used_percent"];
  Object.assign(used, { raw_status: "permission_denied", status: "permission_denied", value_numeric: null });
  get.mockResolvedValue(data);
  view();
  expect(await screen.findByText("عامل آفلاین", { selector: ".perf-notice span" })).toBeVisible();
  expect(screen.getByRole("img", { name: "تاریخچهٔ مصرف پردازنده" })).toBeVisible();
  expect(screen.getByRole("table", { name: "فضای فایل‌سیستم‌ها" })).toHaveTextContent("دسترسی کافی نیست");
  expect(screen.getByRole("row", { name: /wg0/ })).toHaveTextContent("دیگر مشاهده نمی‌شود");
});

it.each([null, {}, { ...bundle(), agent_id: "other" }, { ...bundle(), interfaces: [null] }])("handles a malformed or wrong-agent response", async (bad) => {
  get.mockResolvedValue(bad);
  view();
  expect(await screen.findByRole("alert")).toHaveTextContent("پاسخ عملکرد");
  expect(screen.queryByRole("region", { name: "خلاصهٔ عملکرد" })).toBeNull();
});

it("ignores a delayed old window and aborts on agent change and unmount", async () => {
  let release!: (value: AgentPerformanceBundle) => void;
  get.mockImplementationOnce(() => new Promise((yes) => { release = yes; }));
  const page = view();
  const old = get.mock.calls[0][1]!.signal!;
  fireEvent.change(screen.getByLabelText("بازهٔ تاریخچه"), { target: { value: "6" } });
  await screen.findByRole("img", { name: "تاریخچهٔ مصرف پردازنده" });
  expect(old.aborted).toBe(true);
  await act(async () => release({ ...bundle(), agent_status: "stale" }));
  expect(screen.queryByText("عامل آفلاین")).toBeNull();
  const last = get.mock.calls[get.mock.calls.length - 1][1]!.signal!;
  get.mockImplementationOnce(() => new Promise(() => {}));
  page.rerender(<EndpointPerformance agent={{ ...agent, id: "other" }} inventory={[]} />);
  expect(last.aborted).toBe(true);
  expect(screen.queryByRole("region", { name: "خلاصهٔ عملکرد" })).toBeNull();
  const pending = get.mock.calls[get.mock.calls.length - 1][1]!.signal!;
  page.unmount();
  expect(pending.aborted).toBe(true);
});

it("polls latest only between chart refreshes and keeps the last success through a temporary failure", async () => {
  vi.useFakeTimers();
  view();
  await act(async () => {});
  get.mockRejectedValueOnce(new Error("temporary failure"));
  await act(async () => vi.advanceTimersByTimeAsync(30_000));
  expect(screen.getByRole("alert")).toHaveTextContent("temporary failure");
  expect(screen.getByRole("img", { name: "نرخ دریافت و ارسال رابط" })).toBeVisible();
  await act(async () => vi.advanceTimersByTimeAsync(30_000));
  expect(get.mock.calls[2][0]).toContain("include_history=false");
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.getByRole("img", { name: "نرخ دریافت و ارسال رابط" })).toBeVisible();
  await act(async () => vi.advanceTimersByTimeAsync(60_000));
  expect(get.mock.calls[4][0]).not.toContain("include_history=false");
  expect(get).toHaveBeenCalledTimes(5);
});

it("keeps an invalid individual gauge unavailable while retaining the other measurements", async () => {
  const data = bundle();
  Object.assign(data.summary_metrics.cpu_utilization_percent, { value_numeric: "invalid" });
  Object.assign(data.summary_metrics.swap_used_percent, { value_numeric: 0 });
  get.mockResolvedValue(data);
  view();
  const summary = await screen.findByRole("region", { name: "خلاصهٔ عملکرد" });
  const cpu = within(summary).getByText("مصرف پردازنده").closest(".stat-card")!;
  expect(cpu).toHaveTextContent("موقتاً در دسترس نیست");
  expect(cpu).not.toHaveTextContent("دادهٔ معتبر");
  const swap = within(summary).getByText("حافظهٔ Swap").closest(".stat-card")!;
  expect(swap.querySelector(".stat-value")).toHaveTextContent(/^—پیکربندی نشده$/);
  expect(summary).toHaveTextContent("۵۰٪");
});

it("shows measured zero swap utilization, free/used capacity and configured swap history", async () => {
  const data = bundle();
  Object.assign(data.summary_metrics, {
    swap_used_percent: metric("system.swap.used_percent", 0),
    swap_total_bytes: metric("system.swap.total_bytes", 2 ** 30, "bytes"),
    swap_free_bytes: metric("system.swap.free_bytes", 2 ** 30, "bytes"),
    swap_used_bytes: metric("system.swap.used_bytes", 0, "bytes"),
  });
  data.memory.history[0].swap_used_percent = 0;
  get.mockResolvedValue(data);
  view();
  const swap = (await screen.findByText("حافظهٔ Swap")).closest(".stat-card")!;
  expect(swap.querySelector(".stat-value")).toHaveTextContent(/^۰٪$/);
  expect(swap).toHaveTextContent("۱ GiB");
  expect(swap).toHaveTextContent("۰ B");
  expect(screen.getByRole("button", { name: /Swap\s*۰٪/, pressed: true })).toBeInTheDocument();
});

it("rejects history for the wrong resource without relabeling the old graph", async () => {
  view();
  await screen.findByRole("img", { name: "نرخ دریافت و ارسال رابط" });
  get.mockResolvedValueOnce(bundle()); // Default Ethernet history arrives for an explicit VPN request.
  fireEvent.change(screen.getByLabelText("رابط نمودار و شمارنده‌ها"), { target: { value: "if:wg0" } });
  expect(await screen.findByRole("alert")).toHaveTextContent("پاسخ عملکرد");
  expect(screen.queryByRole("img", { name: "نرخ دریافت و ارسال رابط" })).toBeNull();
  expect(screen.getByRole("table", { name: "هویت و وضعیت رابط‌های شبکه" })).toBeVisible();
});
