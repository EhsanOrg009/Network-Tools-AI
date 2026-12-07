import type { TrendPoint } from "./monitoring";

export interface PlotSeries {
  key: string;
  maxGapMs?: number;
}

export function measurement(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

export function timeGap(data: TrendPoint[], position: number, series: PlotSeries) {
  return position > 0 && series.maxGapMs != null &&
    data[position].timeMs - data[position - 1].timeMs > series.maxGapMs;
}

/** Retain extrema in shared time buckets, plus the ends of each measured run. */
export function envelope(data: TrendPoint[], series: PlotSeries[], start: number, end: number, buckets: number) {
  if (end <= start || data.length <= 2 * series.length * buckets) return null;
  const keep = new Set([0, data.length - 1]);
  for (const line of series) {
    let bucket = -1;
    let min = -1;
    let max = -1;
    let previous: number | null = null;
    for (const [index, row] of data.entries()) {
      const value = measurement(row[line.key]);
      if (timeGap(data, index, line) || (value == null) !== (previous == null)) {
        if (index > 0) keep.add(index - 1);
        keep.add(index);
      }
      previous = value;
      if (value == null) continue;
      const nextBucket = Math.min(buckets - 1, Math.floor((row.timeMs - start) * buckets / (end - start)));
      if (nextBucket !== bucket || min < 0) {
        if (min >= 0) { keep.add(min); keep.add(max); }
        bucket = nextBucket;
        min = max = index;
      } else {
        if (value < data[min][line.key]!) min = index;
        if (value > data[max][line.key]!) max = index;
      }
    }
    if (min >= 0) { keep.add(min); keep.add(max); }
  }
  return keep;
}
