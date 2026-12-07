import { describe, expect, it } from "vitest";
import { bytes, byteRate, chartRows, exactCounter, linkSpeed, missing, percent, quantity, trafficRate } from "../lib/monitoring";
import { fmtDateTime } from "../lib/format";
import { observationMillis, unixSecondsMillis, utcMillis } from "../lib/timestamps";

describe("native measurement units", () => {
  it("formats binary byte capacities and rates, and decimal link speeds", () => {
    expect(bytes(0)).toBe("۰ B");
    expect(bytes(1024)).toBe("۱ KiB");
    expect(bytes(2 ** 40)).toBe("۱ TiB");
    expect(byteRate(1536)).toBe("۱٫۵ KiB/s");
    expect(trafficRate(8 * 2 ** 20)).toBe("۱ MiB/s");
    expect(linkSpeed(1e9)).toBe("۱ Gbit/s");
    expect(percent(0)).toBe("۰٪");
    expect(percent(12.75)).toBe("۱۲٫۷۵٪");
    expect(quantity(0.125)).toBe("۰٫۱۳");
  });
  it.each([null, undefined, "", "0", -1, Infinity, NaN])("keeps invalid readings missing (%s)", (value) => {
    for (const format of [bytes, byteRate, trafficRate, percent, quantity]) expect(format(value)).toBe(missing);
  });
  it("honors percent bounds and the exact decimal representation of large counters", () => {
    const metric = { metadata: { counter_value_decimal: "18446744073709551615" }, raw_status: "available", value_numeric: 2 ** 64 };
    expect(exactCounter(metric)).toBe("۱۸٬۴۴۶٬۷۴۴٬۰۷۳٬۷۰۹٬۵۵۱٬۶۱۵");
    expect(exactCounter({ ...metric, metadata: {} })).toBe(missing);
    expect(percent(101)).toBe(missing);
  });
  it("accepts UTC offsets, formats in Tehran and rejects zone-less and invalid timestamps", () => {
    expect(utcMillis("2026-01-01T00:00:00Z")).toBe(utcMillis("2026-01-01T03:30:00+03:30"));
    expect(fmtDateTime("2026-01-01T00:00:00Z")).toContain("۰۳:۳۰:۰۰");
    expect(utcMillis("2026-01-01T00:00:00")).toBeNull();
    expect(utcMillis("broken")).toBeNull();
  });
  it("sorts actual observations, deduplicates timestamps, excludes inconsistent times and retains NULLs", () => {
    const sample = (s: number, v: number | null) => ({ ts_epoch: s, ts: new Date(s * 1000).toISOString(), utilization: v });
    const { data, invalidTimestamps } = chartRows([sample(30, 100), sample(10, 0), sample(30, 101), sample(20, null),
      { ...sample(40, 20), ts_epoch: 10 }, sample(100, 90)], ["utilization"], 0, 45_000);
    expect(data.map((r) => r.utilization)).toEqual([0, null, null]);
    expect(invalidTimestamps).toBe(1);
  });
});

describe("telemetry timestamps", () => {
  const stamp = "2026-12-04T09:02:22.780+00:00";
  const epoch = 1796374942.780621;

  it("accepts a UTC serialization and its Unix-seconds observation", () => {
    expect(unixSecondsMillis(1796374942.78)).toBe(1796374942780);
    expect(observationMillis(stamp, epoch)).toBe(1796374942780);
    expect(observationMillis("2026-12-04T12:32:22.780621+03:30", epoch)).toBe(1796374942780);
  });

  it.each([null, undefined, "", "09:02", "09:02T00:00:00Z", "bad", "2026-02-30T10:00:00Z",
    "2026-12-04T09:02:22", "2026-12-04T25:02:22Z", 1796374942])("rejects invalid timestamp %s", (value) => {
    expect(observationMillis(value, epoch)).toBeNull();
  });

  it.each([null, undefined, "", "1796374942.78", 1796374942780, Infinity, NaN, -1e20])("rejects invalid seconds %s", (value) => {
    expect(observationMillis(stamp, value)).toBeNull();
  });
});
