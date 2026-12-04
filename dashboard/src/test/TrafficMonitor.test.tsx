import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import TrafficMonitor from "../components/TrafficMonitor";
import { usePerformance } from "../lib/usePerformance";
import { api } from "../lib/api";

vi.mock("../lib/api", async (original) => ({
  ...await original<typeof import("../lib/api")>(), api: { get: vi.fn() },
}));
vi.mock("../lib/usePerformance", () => ({ usePerformance: vi.fn() }));
afterEach(() => vi.resetAllMocks());
beforeEach(() => vi.mocked(usePerformance).mockReturnValue({ latest: null, history: null, error: null, retry: vi.fn() }));

it("renders timestamped rates and distinguishes a missing measurement from zero", async () => {
  vi.mocked(api.get).mockResolvedValue({
    latest: null,
    samples: [
      { ts: "2026-04-11T10:05:00Z", interface: "Ethernet", rx_rate: 0, tx_rate: null },
      { ts: "2026-04-11T10:10:00Z", interface: "Ethernet", rx_rate: 1024, tx_rate: null },
    ],
  });
  render(<TrafficMonitor agentId="one" />);
  expect(await screen.findByRole("img", { name: "روند نرخ ترافیک رابط" })).toBeInTheDocument();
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
  expect(usePerformance).toHaveBeenLastCalledWith("one", 720, "", "");
  expect(await screen.findByText("گزارش‌های اختیاری حداکثر ۷ روز را پوشش می‌دهند.")).toBeInTheDocument();
  expect(api.get).toHaveBeenLastCalledWith("/api/admin/v1/agents/one/traffic?hours=168", { signal: expect.any(AbortSignal) });
});
