import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import TrafficMonitor from "../components/TrafficMonitor";
import { api } from "../lib/api";

vi.mock("../lib/api", async (original) => ({
  ...await original<typeof import("../lib/api")>(), api: { get: vi.fn() },
}));
afterEach(() => vi.resetAllMocks());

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
