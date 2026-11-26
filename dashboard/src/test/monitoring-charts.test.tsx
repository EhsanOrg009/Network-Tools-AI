import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import { TrendChart } from "../components/charts";

const series = [{ key: "value", label: "اندازه‌گیری", color: "blue" }];

it("keeps unavailable observations as chart gaps with an unavailable focus value", () => {
  render(<TrendChart data={[
    { date: "2026-11-25T00:00:00Z", value: 10 },
    { date: "2026-11-25T00:01:00Z", value: null },
    { date: "2026-11-25T00:02:00Z", value: 20 },
  ]} series={series} labelFormatter={(date) => date} ariaLabel="تاریخچهٔ اندازه‌گیری" />);
  const chart = screen.getByRole("img", { name: "تاریخچهٔ اندازه‌گیری" });
  expect(chart.innerHTML).not.toMatch(/NaN|Infinity/);
  expect(chart.querySelectorAll('path[fill="none"]')).toHaveLength(2);
  fireEvent.mouseEnter(screen.getByRole("button", { name: "2026-11-25T00:01:00Z: اندازه‌گیری —" }));
  expect(chart.querySelectorAll("circle")).toHaveLength(0);
  expect(screen.getByRole("button", { name: "اندازه‌گیری —", pressed: true })).toBeInTheDocument();
});

it("retains a measured zero while rejecting non-finite plot values", () => {
  render(<TrendChart data={[
    { date: "2026-11-25", value: Number.NaN },
    { date: "2026-11-26", value: 0 },
  ]} series={series} labelFormatter={(date) => date} />);
  const chart = screen.getByRole("img");
  expect(chart.innerHTML).not.toMatch(/NaN|Infinity/);
  expect(chart.querySelectorAll("circle")).toHaveLength(1);
  expect(screen.getByRole("button", { name: "اندازه‌گیری ۰" })).toBeInTheDocument();
});

it("leaves silent intervals empty on a real time axis and navigates samples with one keyboard tab stop", () => {
  render(<TrendChart data={[
    { date: "2026-11-25T00:00:05Z", value: 0 },
    { date: "2026-11-25T00:00:20Z", value: 10 },
    { date: "2026-11-25T00:10:00Z", value: 25 },
  ]} series={[{ ...series[0], maxGapMs: 45000 }]} labelFormatter={(iso) => iso}
    timeWindow={{ start: Date.parse("2026-11-25T00:00:00Z"), end: Date.parse("2026-11-25T01:00:00Z") }} />);
  const chart = screen.getByRole("img");
  const points = chart.querySelectorAll<SVGElement>('g[role="button"]');
  expect(chart.querySelectorAll('path[fill="none"]')).toHaveLength(2);
  expect(chart.querySelectorAll('g[tabindex="0"]')).toHaveLength(1);
  fireEvent.keyDown(points[2], { key: "ArrowLeft" });
  expect(points[1]).toHaveFocus();
  expect(screen.getByRole("button", { name: "اندازه‌گیری ۱۰", pressed: true })).toBeInTheDocument();
});
