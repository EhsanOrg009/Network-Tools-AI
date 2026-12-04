import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import TrafficMonitor from "../components/TrafficMonitor";
import { useTrafficHistory } from "../lib/usePerformance";
import { api } from "../lib/api";

vi.mock("../lib/api", async (original) => ({
  ...await original<typeof import("../lib/api")>(), api: { get: vi.fn() },
}));
vi.mock("../lib/usePerformance", () => ({ useTrafficHistory: vi.fn() }));
afterEach(() => vi.resetAllMocks());
beforeEach(() => vi.mocked(useTrafficHistory).mockReturnValue({ latest: null, history: null, error: null, retry: vi.fn() }));

const sample = (ts: string, rx_rate: number | null, tx_rate: number | null = null) => ({
  ts, epoch: Date.parse(ts) / 1000, interface: "Ethernet", rx_rate, tx_rate,
});

it("renders timestamped rates and distinguishes a missing measurement from zero", async () => {
  vi.mocked(api.get).mockResolvedValue({
    latest: null,
    samples: [
      sample("2026-04-11T10:05:00Z", 0),
      sample("2026-04-11T10:06:00Z", null),
      sample("2026-04-11T13:37:00+03:30", 1024),
      sample("09:02", 4096),
      { ...sample("2026-04-11T10:08:00Z", 8192), epoch: Date.parse("2026-04-11T10:08:00Z") },
      { ...sample("2026-04-11T10:09:00Z", 512), ts: null },
    ],
  });
  render(<TrafficMonitor agentId="one" />);
  const chart = await screen.findByRole("img", { name: "روند نرخ ترافیک رابط" });
  expect(chart.querySelectorAll('g[role="button"]')).toHaveLength(3);
  expect(chart.querySelectorAll('path[fill="none"]')).toHaveLength(2);
  expect(await screen.findByText(/نمونه‌های کنارگذاشته‌شده.*۳/)).toBeInTheDocument();
  expect(screen.getAllByText(/KiB\/s/).length).toBeGreaterThan(0);
  expect(screen.getAllByText("—").length).toBeGreaterThan(0);
});

it("recovers from a malformed response and renders an empty snapshot", async () => {
  vi.mocked(api.get).mockResolvedValueOnce({ samples: {} }).mockResolvedValue({ samples: [null], latest: null });
  render(<TrafficMonitor agentId="one" />);
  expect(await screen.findByText("پاسخ تاریخچهٔ ترافیک معتبر نیست.")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "تلاش دوباره" }));
  expect(await screen.findByText("نمونه‌ای ثبت نشده")).toBeInTheDocument();
});

it("loads 30 days of native interface traffic alongside the shorter optional reports", async () => {
  vi.mocked(api.get).mockResolvedValue({ latest: null, samples: [] });
  render(<TrafficMonitor agentId="one" />);
  fireEvent.change(screen.getByLabelText("بازهٔ ترافیک"), { target: { value: "720" } });
  expect(useTrafficHistory).toHaveBeenLastCalledWith("one", 720, "", undefined);
  expect(await screen.findByText("گزارش‌های اختیاری حداکثر ۷ روز را پوشش می‌دهند.")).toBeInTheDocument();
  expect(api.get).toHaveBeenLastCalledWith("/api/admin/v1/agents/one/traffic?hours=168&include_sample_connections=false",
    { signal: expect.any(AbortSignal) });
});
