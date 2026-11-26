/**
 * Hand-built SVG charts (no third-party chart lib): full styling control,
 * tiny bundle, RTL-friendly Persian labels.
 */

import type { ReactNode } from "react";
import { useLayoutEffect, useRef, useState } from "react";
import { faNum, fmtDayShort } from "../lib/format";

export const CHART_COLORS = {
  accent: "var(--accent)",
  accent2: "var(--accent-2)",
  ok: "var(--ok)",
  warn: "var(--warn)",
  danger: "var(--danger)",
  muted: "var(--muted)",
  sev3: "var(--warn)",
  sev4: "#8aa1c8",
};

/** Horizontal bar list — severity breakdown, status breakdown, etc. */
export function BarList({ items, color = CHART_COLORS.accent, formatValue = faNum }: {
  items: { label: string; value: number; color?: string }[];
  color?: string;
  formatValue?: (n: number) => string;
}) {
  const max = Math.max(1, ...items.map((i) => i.value));
  if (!items.length) {
    return <div className="small muted" style={{ padding: "8px 2px" }}>داده‌ای موجود نیست</div>;
  }
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      {items.map((it) => (
        <div key={it.label}>
          <div className="row" style={{ justifyContent: "space-between", marginBottom: 4 }}>
            <span style={{ fontSize: 12.5, color: "var(--text-2)" }}>{it.label}</span>
            <span style={{ fontSize: 12.5, fontWeight: 700, fontVariantNumeric: "tabular-nums" }}>
              {formatValue(it.value)}
            </span>
          </div>
          <div style={{ height: 8, borderRadius: 6, background: "var(--muted-soft)", overflow: "hidden" }}>
            <div style={{
              height: "100%", borderRadius: 6,
              width: `${(it.value / max) * 100}%`,
              background: it.color || color,
              transition: "width 0.5s ease",
            }} />
          </div>
        </div>
      ))}
    </div>
  );
}

/** Interactive chronological trend: straight lines retain actual measured values. */
export function TrendChart({ data, series, ariaLabel = "روند روزانهٔ رویدادها، هشدارها و عملیات مدیر", labelFormatter = fmtDayShort, valueFormatter = faNum, timeWindow, tickFormatter, upperBound }: {
  data: { date: string; [k: string]: number | string | null }[];
  series: { key: string; label: string; color: string; maxGapMs?: number }[];
  ariaLabel?: string;
  labelFormatter?: (value: string) => string;
  valueFormatter?: (value: number) => string;
  timeWindow?: { start: number; end: number };
  tickFormatter?: (iso: string) => string;
  upperBound?: number;
}) {
  const [hidden, setHidden] = useState<string[]>([]);
  const [selected, setSelected] = useState<number | null>(null);
  const container = useRef<HTMLDivElement>(null);
  const [plotWidth, setPlotWidth] = useState(680);
  const responsive = !!timeWindow && data.length > 0;
  useLayoutEffect(() => {
    const node = container.current;
    if (!responsive || !node || typeof ResizeObserver === "undefined") return;
    const measure = () => { if (node.clientWidth > 0) setPlotWidth(node.clientWidth); };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(node);
    return () => observer.disconnect();
  }, [responsive]);
  if (!data.length) return <div className="state-block small">داده‌ای برای نمودار موجود نیست</div>;
  const numeric = (value: unknown): number | null => {
    if (value == null || value === "" || (typeof value !== "number" && typeof value !== "string")) return null;
    const number = Number(value);
    return Number.isFinite(number) ? number : null;
  };
  const W = responsive ? plotWidth : 680, H = W < 420 ? 180 : 224;
  const left = 18, right = W < 420 ? 64 : 80, top = 18, bottom = 38;
  const innerW = W - left - right, innerH = H - top - bottom;
  const visible = series.filter((s) => !hidden.includes(s.key));
  const rawMax = Math.max(1, ...data.flatMap((d) => visible.map((s) => numeric(d[s.key]) ?? 0)));
  const magnitude = 10 ** Math.floor(Math.log10(rawMax));
  const step = Math.max(1, Math.ceil(rawMax / magnitude / 4) * magnitude);
  const max = upperBound ?? Math.ceil(rawMax / step) * step;
  const times = data.map((row) => new Date(row.date).getTime());
  const timed = times.every(Number.isFinite) && times[times.length - 1] > times[0];
  const start = timeWindow?.start ?? times[0], end = timeWindow?.end ?? times[times.length - 1];
  const x = (i: number) => left + innerW * (timeWindow || timed ? (times[i] - start) / (end - start) : i / Math.max(1, data.length - 1));
  const y = (v: number) => top + innerH - v / max * innerH;
  const index = Math.min(selected ?? data.length - 1, data.length - 1);
  const focus = data[index];
  const format = (value: unknown) => { const number = numeric(value); return number == null ? "—" : valueFormatter(number); };
  const ticks = W < 300 ? [0, 1] : W < 520 ? [0, 0.5, 1] : [0, 0.25, 0.5, 0.75, 1];
  return <div ref={container}>
    <svg viewBox={`0 0 ${W} ${H}`} style={{ width: "100%", direction: "ltr", display: "block" }} role="img" aria-label={ariaLabel}>
      {[0, 1, 2, 3, 4].map((i) => {
        const value = max * i / 4;
        return <g key={i}><line x1={left} x2={W - right} y1={y(value)} y2={y(value)} stroke="var(--grid-line)" strokeDasharray="3 5" />
          <text x={W - right + 10} y={y(value) + 4} fill="var(--text-3)" fontSize="10">{valueFormatter(value)}</text></g>;
      })}
      {visible.map((s) => {
        const segments: { index: number; value: number }[][] = [];
        let segment: { index: number; value: number }[] = [];
        data.forEach((row, position) => {
          const value = numeric(row[s.key]);
          if (value == null || (s.maxGapMs != null && times[position] - times[position - 1] > s.maxGapMs)) {
            if (segment.length) segments.push(segment);
            segment = [];
          }
          if (value != null) segment.push({ index: position, value });
        });
        if (segment.length) segments.push(segment);
        const focusedValue = numeric(focus[s.key]);
        return <g key={s.key}>
          {segments.map((points, segmentIndex) => {
            const path = points.map((point, i) => `${i ? "L" : "M"} ${x(point.index)} ${y(point.value)}`).join(" ");
            return <g key={segmentIndex}>
              <path d={`${path} L ${x(points[points.length - 1].index)} ${y(0)} L ${x(points[0].index)} ${y(0)} Z`} fill={s.color} fillOpacity="0.05" />
              <path d={points.length === 1 ? path + " h0" : path} fill="none" stroke={s.color} strokeWidth="2.3" strokeLinecap="round" strokeLinejoin="round" />
            </g>;
          })}
          {focusedValue != null && <circle cx={x(index)} cy={y(focusedValue)} r="4" fill="var(--bg-card)" stroke={s.color} strokeWidth="2" />}
        </g>;
      })}
      {timeWindow && ticks.map((fraction) => <text key={fraction}
        x={left + innerW * fraction} y={H - 12} textAnchor={fraction === 0 ? "start" : fraction === 1 ? "end" : "middle"}
        fontSize="11" fill="var(--text-3)">{(tickFormatter ?? labelFormatter)(new Date(start + (end - start) * fraction).toISOString())}</text>)}
      {data.map((row, i) => <g key={`${row.date}-${i}`} tabIndex={i === index ? 0 : -1} role="button"
        aria-label={`${labelFormatter(row.date)}: ${series.map((s) => s.label + " " + format(row[s.key])).join("، ")}`}
        onFocus={() => setSelected(i)} onMouseEnter={() => setSelected(i)} onClick={() => setSelected(i)}
        onKeyDown={(e) => {
          if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
          e.preventDefault();
          const next = e.key === "ArrowRight" ? e.currentTarget.nextElementSibling : e.currentTarget.previousElementSibling;
          if (next?.getAttribute("role") === "button") (next as SVGElement).focus();
        }}>
        <rect x={x(i) - innerW / Math.max(2, data.length) / 2} y={top} width={innerW / Math.max(1, data.length)} height={innerH} fill="transparent" />
        {!timeWindow && (i === index || i === 0 || i === data.length - 1 || i % Math.max(1, Math.ceil(data.length / 6)) === 0) &&
          <text x={x(i)} y={H - 12} textAnchor="middle" fontSize="10" fill={i === index ? "var(--text-1)" : "var(--text-3)"}>{labelFormatter(row.date)}</text>}
      </g>)}
    </svg>
    <div className="chart-legend" style={{ marginTop: 12, alignItems: "center" }}>
      <span className="small muted">{labelFormatter(focus.date)}</span>
      {series.map((s) => <button type="button" key={s.key} className="btn ghost sm" aria-pressed={!hidden.includes(s.key)} title="نمایش یا پنهان‌کردن این سری"
        style={{ opacity: hidden.includes(s.key) ? 0.5 : 1 }} onClick={() => setHidden((h) => h.includes(s.key) ? h.filter((k) => k !== s.key) : [...h, s.key])}>
        <span className="swatch" style={{ background: s.color }} />{s.label}<b>{format(focus[s.key])}</b>
      </button>)}
    </div>
  </div>;
}

/** Donut breakdown for agent states / anything small. */
export function Donut({ slices, centerLabel, centerValue }: {
  slices: { label: string; value: number; color: string }[];
  centerLabel?: string;
  centerValue?: ReactNode;
}) {
  const total = slices.reduce((a, s) => a + s.value, 0);
  const R = 54, C = 2 * Math.PI * R;
  let offset = 0;
  const angle = (v: number) => C * (v / Math.max(total, 1));
  return (
    <div className="row wrap" style={{ gap: 22, justifyContent: "center" }}>
      <div style={{ textAlign: "center" }}><svg viewBox="0 0 140 140" width={148} height={148} role="img" aria-label="تفکیک وضعیت عامل‌های ثبت‌شده">
        <circle cx="70" cy="70" r={R} fill="none" stroke="var(--muted-soft)" strokeWidth={15} />
        {total > 0 && slices.map((s, i) => {
          const a = angle(s.value);
          if (s.value <= 0) return null;
          const el = (
            <circle
              key={i} cx="70" cy="70" r={R} fill="none"
              stroke={s.color} strokeWidth={15}
              strokeDasharray={`${a} ${C - a}`}
              strokeDashoffset={-offset}
              transform="rotate(-90 70 70)"
              strokeLinecap="butt"
            />
          );
          offset += a;
          return el;
        })}
        <text x="70" y="79" textAnchor="middle" fontSize={28} fontWeight={600} fill="var(--text-1)">
          {centerValue}
        </text>

      </svg><div className="small muted" style={{ maxWidth: 180 }}>{centerLabel}</div></div>
      <div className="chart-legend" style={{ flexDirection: "column", gap: 12 }}>
        {slices.map((s) => (
          <span key={s.label} className="key">
            <span className="swatch" style={{ background: s.color }} />
            {s.label} — <b>{faNum(s.value)}</b>
          </span>
        ))}
      </div>
    </div>
  );
}
