import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import { TrendChart } from "../components/charts";
import { fmtHistoryTick, fmtTimestamp } from "../lib/format";

const series = [{ key: "value", label: "اندازه‌گیری", color: "blue" }];
const iso = (millis: number) => new Date(millis).toISOString().replace(".000Z", "Z");

it("keeps unavailable observations as chart gaps with an unavailable focus value", () => {
  render(<TrendChart data={[
    { timeMs: Date.UTC(2026, 10, 25), value: 10 },
    { timeMs: Date.UTC(2026, 10, 25, 0, 1), value: null },
    { timeMs: Date.UTC(2026, 10, 25, 0, 2), value: 20 },
  ]} series={series} labelFormatter={iso} ariaLabel="تاریخچهٔ اندازه‌گیری" />);
  const chart = screen.getByRole("img", { name: "تاریخچهٔ اندازه‌گیری" });
  expect(chart.innerHTML).not.toMatch(/NaN|Infinity/);
  expect(chart.querySelectorAll('path[fill="none"]')).toHaveLength(2);
  fireEvent.mouseEnter(screen.getByRole("button", { name: "2026-11-25T00:01:00Z: اندازه‌گیری —" }));
  expect(chart.querySelectorAll("circle")).toHaveLength(0);
  expect(screen.getByRole("button", { name: "اندازه‌گیری —", pressed: true })).toBeInTheDocument();
});

it("retains a measured zero while rejecting non-finite plot values", () => {
  render(<TrendChart data={[
    { timeMs: Date.UTC(2026, 10, 25), value: Number.NaN },
    { timeMs: Date.UTC(2026, 10, 26), value: 0 },
  ]} series={series} />);
  const chart = screen.getByRole("img");
  expect(chart.innerHTML).not.toMatch(/NaN|Infinity/);
  expect(chart.querySelectorAll("circle")).toHaveLength(1);
  expect(screen.getByRole("button", { name: "اندازه‌گیری ۰" })).toBeInTheDocument();
});

it("leaves silent intervals empty on a real time axis and navigates samples with one keyboard tab stop", () => {
  render(<TrendChart data={[
    { timeMs: Date.UTC(2026, 10, 25, 0, 0, 5), value: 0 },
    { timeMs: Date.UTC(2026, 10, 25, 0, 0, 20), value: 10 },
    { timeMs: Date.UTC(2026, 10, 25, 0, 10), value: 25 },
  ]} series={[{ ...series[0], maxGapMs: 45000 }]} labelFormatter={iso}
    timeWindow={{ start: Date.parse("2026-11-25T00:00:00Z"), end: Date.parse("2026-11-25T01:00:00Z") }} />);
  const chart = screen.getByRole("img");
  const points = chart.querySelectorAll<SVGElement>('g[role="button"]');
  expect(chart.querySelectorAll('path[fill="none"]')).toHaveLength(2);
  expect(chart.querySelectorAll('g[tabindex="0"]')).toHaveLength(1);
  fireEvent.keyDown(points[2], { key: "ArrowLeft" });
  expect(points[1]).toHaveFocus();
  expect(screen.getByRole("button", { name: "اندازه‌گیری ۱۰", pressed: true })).toBeInTheDocument();
});

it("formats ticks and point details from the same validated instants", () => {
  const start = Date.UTC(2026, 11, 4, 9, 2);
  const end = start + 300_000;
  const props = {
    data: [{ timeMs: start, value: 10 }, { timeMs: Number.NaN, value: 100 }, { timeMs: end, value: null }],
    series, timeWindow: { start, end }, labelFormatter: fmtTimestamp, tickFormatter: (ms: number) => fmtHistoryTick(ms, false),
  };
  const page = render(<TrendChart {...props} />);
  const chart = screen.getByRole("img");
  expect(chart).toHaveTextContent("۱۲:۳۲");
  expect(chart).toHaveTextContent("۱۲:۳۷");
  expect(chart.querySelectorAll('g[role="button"]')).toHaveLength(2);
  fireEvent.focus(screen.getByRole("button", { name: /۱۲:۳۲:۰۰.*اندازه‌گیری ۱۰/ }));
  expect(screen.getByText(/۱۲:۳۲:۰۰/, { selector: "span" })).toBeInTheDocument();
  page.rerender(<TrendChart {...props} timeWindow={{ start: NaN, end: Infinity }} />);
  expect(chart.innerHTML).not.toMatch(/NaN|Infinity/);
});

it("limits visible points while preserving per-series extrema and real gaps", () => {
  const start = Date.UTC(2026, 11, 4, 9, 2);
  const data = Array.from({ length: 600 }, (_, i) => ({
    timeMs: start + (i + (i > 400 ? 12 : 0)) * 1_000,
    value: i === 111 ? 900 : i === 250 ? null : i === 402 ? 0 : 30,
  }));
  render(<TrendChart data={data} series={[{ ...series[0], maxGapMs: 3000 }]}
    timeWindow={{ start, end: data[data.length - 1].timeMs }} valueFormatter={String} />);
  const chart = screen.getByRole("img");
  expect(chart.querySelectorAll('g[role="button"]').length).toBeLessThan(150);
  expect(chart.querySelectorAll('path[fill="none"]')).toHaveLength(3);
  expect(chart.querySelector('g[aria-label$="اندازه‌گیری 900"]')).toBeInTheDocument();
  expect(chart.querySelector('g[aria-label$="اندازه‌گیری 0"]')).toBeInTheDocument();
  expect(chart.querySelector('g[aria-label$="اندازه‌گیری —"]')).toBeInTheDocument();
});
