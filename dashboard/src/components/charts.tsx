/**
 * Hand-built SVG charts (no third-party chart lib): full styling control,
 * tiny bundle, RTL-friendly Persian labels.
 */

import type { ReactNode } from "react";
import { useLayoutEffect, useRef, useState } from "react";
import { faNum, fmtDayShort } from "../lib/format";
import { envelope, measurement, timeGap, type PlotSeries } from "../lib/chartSampling";
import type { TrendPoint } from "../lib/monitoring";
import { validMillis } from "../lib/timestamps";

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
export function TrendChart({ data: points, series, ariaLabel = "روند روزانهٔ رویدادها، هشدارها و عملیات مدیر", labelFormatter = fmtDayShort, valueFormatter = faNum, timeWindow, tickFormatter, upperBound }: {
  data: TrendPoint[];
  series: (PlotSeries & { label: string; color: string })[];
  ariaLabel?: string;
  labelFormatter?: (millis: number) => string;
  valueFormatter?: (value: number) => string;
  timeWindow?: { start: number; end: number };
  tickFormatter?: (millis: number) => string;
  upperBound?: number;
}) {
  const [hidden, setHidden] = useState<string[]>([]);
  const [selected, setSelected] = useState<number | null>(null);
  const container = useRef<HTMLDivElement>(null);
  const [plotWidth, setPlotWidth] = useState(680);
  const data = points.filter(row => validMillis(row.timeMs));
  const window = timeWindow && validMillis(timeWindow.start) && validMillis(timeWindow.end) &&
    timeWindow.end > timeWindow.start ? timeWindow : undefined;
  const responsive = !!window && data.length > 0;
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
  const W = responsive ? plotWidth : 680, H = W < 420 ? 180 : 224;
  const left = 18, right = W < 420 ? 64 : 80, top = 18, bottom = 38;
  const innerW = Math.max(1, W - left - right), innerH = H - top - bottom;
  const visible = series.filter((s) => !hidden.includes(s.key));
  let rawMax = 1;
  for (const row of data) {
    for (const s of visible) rawMax = Math.max(rawMax, measurement(row[s.key]) ?? 0);
  }
  const magnitude = 10 ** Math.floor(Math.log10(rawMax));
  const step = Math.max(1, Math.ceil(rawMax / magnitude / 4) * magnitude);
  const max = upperBound ?? Math.ceil(rawMax / step) * step;
  const start = window?.start ?? data[0].timeMs, end = window?.end ?? data[data.length - 1].timeMs;
  const x = (millis: number) => left + innerW * (end > start ? (millis - start) / (end - start) : 0);
  const y = (v: number) => top + innerH - v / max * innerH;
  const keep = window ? envelope(data, series, start, end, Math.max(1, Math.floor(innerW / 10))) : null;
  const markers = keep ? data.filter((_, position) => keep.has(position)) : data;
  const index = Math.min(selected ?? markers.length - 1, markers.length - 1);
  const focus = markers[index];
  const format = (value: number | null) => { const number = measurement(value); return number == null ? "—" : valueFormatter(number); };
  const ticks = W < 300 ? [0, 1] : W < 520 ? [0, 0.5, 1] : [0, 0.25, 0.5, 0.75, 1];
  return <div ref={container}>
    <svg viewBox={`0 0 ${W} ${H}`} style={{ width: "100%", direction: "ltr", display: "block" }} role="img" aria-label={ariaLabel}>
      {[0, 1, 2, 3, 4].map((i) => {
        const value = max * i / 4;
        return <g key={i}><line x1={left} x2={W - right} y1={y(value)} y2={y(value)} stroke="var(--grid-line)" strokeDasharray="3 5" />
          <text x={W - right + 10} y={y(value) + 4} fill="var(--text-3)" fontSize="10">{valueFormatter(value)}</text></g>;
      })}
      {visible.map((s) => {
        const segments: { timeMs: number; value: number }[][] = [];
        let segment: { timeMs: number; value: number }[] = [];
        data.forEach((row, position) => {
          const value = measurement(row[s.key]);
          if (value == null || timeGap(data, position, s)) {
            if (segment.length) segments.push(segment);
            segment = [];
          }
          if (value != null && (!keep || keep.has(position))) segment.push({ timeMs: row.timeMs, value });
        });
        if (segment.length) segments.push(segment);
        const focusedValue = measurement(focus[s.key]);
        return <g key={s.key}>
          {segments.map((points, segmentIndex) => {
            const path = points.map((point, i) => `${i ? "L" : "M"} ${x(point.timeMs)} ${y(point.value)}`).join(" ");
            return <g key={segmentIndex}>
              <path d={`${path} L ${x(points[points.length - 1].timeMs)} ${y(0)} L ${x(points[0].timeMs)} ${y(0)} Z`} fill={s.color} fillOpacity="0.05" />
              <path d={points.length === 1 ? path + " h0" : path} fill="none" stroke={s.color} strokeWidth="2.3" strokeLinecap="round" strokeLinejoin="round" />
            </g>;
          })}
          {focusedValue != null && <circle cx={x(focus.timeMs)} cy={y(focusedValue)} r="4" fill="var(--bg-card)" stroke={s.color} strokeWidth="2" />}
        </g>;
      })}
      {window && ticks.map((fraction) => <text key={fraction}
        x={left + innerW * fraction} y={H - 12} textAnchor={fraction === 0 ? "start" : fraction === 1 ? "end" : "middle"}
        fontSize="11" fill="var(--text-3)">{(tickFormatter ?? labelFormatter)(start + (end - start) * fraction)}</text>)}
      {markers.map((row, i) => {
        const position = x(row.timeMs);
        const before = i > 0 ? (x(markers[i - 1].timeMs) + position) / 2 : left;
        const after = i + 1 < markers.length ? (x(markers[i + 1].timeMs) + position) / 2 : left + innerW;
        return <g key={`${row.timeMs}-${i}`} tabIndex={i === index ? 0 : -1} role="button"
          aria-label={`${labelFormatter(row.timeMs)}: ${series.map((s) => s.label + " " + format(row[s.key])).join("، ")}`}
          onFocus={() => setSelected(i)} onMouseEnter={() => setSelected(i)} onClick={() => setSelected(i)}
          onKeyDown={(e) => {
            if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
            e.preventDefault();
            const next = e.key === "ArrowRight" ? e.currentTarget.nextElementSibling : e.currentTarget.previousElementSibling;
            if (next?.getAttribute("role") === "button") (next as SVGElement).focus();
          }}>
          <rect x={before} y={top} width={Math.max(0, after - before)} height={innerH} fill="transparent" />
          {!window && (i === index || i === 0 || i === markers.length - 1 || i % Math.max(1, Math.ceil(markers.length / 6)) === 0) &&
            <text x={position} y={H - 12} textAnchor="middle" fontSize="10" fill={i === index ? "var(--text-1)" : "var(--text-3)"}>{labelFormatter(row.timeMs)}</text>}
        </g>;
      })}
    </svg>
    <div className="chart-legend" style={{ marginTop: 12, alignItems: "center" }}>
      <span className="small muted">{labelFormatter(focus.timeMs)}</span>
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
