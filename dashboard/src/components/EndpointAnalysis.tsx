import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api, ApiError } from "../lib/api";
import {
  activeAnalysis, endpointLabel, endpointPath, endpointReportRoute, type AnalysisDetail, type AnalysisPage, type Anomaly,
} from "../lib/endpointIntelligence";
import { faNum } from "../lib/format";
import { label, requestKey, route, stamp } from "../lib/intelligence";
import { usePolling } from "../lib/polling";
import { Card, EmptyState, ErrorState, SkeletonRows, StatusPill } from "./ui";
import "../styles/performance.css";

const windows = { "1": "یک ساعت اخیر", "24": "۲۴ ساعت اخیر", "168": "۷ روز اخیر", "720": "۳۰ روز اخیر", custom: "بازهٔ سفارشی" };
const pageSize = 15;
const localZone = Intl.DateTimeFormat().resolvedOptions().timeZone;

function failure(error: unknown) {
  return error instanceof ApiError ? error.detail : error instanceof Error ? error.message : "دریافت اطلاعات ناموفق بود";
}

export function EvidenceReferences({ refs }: { refs: string[] }) {
  return <div className="row wrap small muted">{refs.map(ref => <bdi key={ref}>{ref}</bdi>)}</div>;
}

export function AnomalyList({ items }: { items: Anomaly[] }) {
  return <div className="table-wrap"><table className="data">
    <thead><tr><th>متریک و منبع</th><th>وضعیت</th><th>اوج</th><th>بازه</th><th>رخداد</th></tr></thead>
    <tbody>{items.map(row => <tr key={row.id}>
      <td><bdi>{row.metric_key} {row.resource_name}</bdi><small className="perf-sub">{endpointLabel(row.reason)}</small></td>
      <td>{endpointLabel(row.status)} · {endpointLabel(row.severity === 1 ? "critical" : "warning")}</td>
      <td>{row.reason === "state_transition" ? "تغییر وضعیت" : row.peak_value.toLocaleString("fa-IR", { maximumFractionDigits: 2 })}
        <small className="perf-sub">{stamp(row.peak_at)}</small></td>
      <td>{stamp(row.first_at)} – {stamp(row.recovered_at ?? row.last_at)}</td>
      <td>{row.incident_id != null && <Link to={route + "/" + row.incident_id}>#{faNum(row.incident_id)}</Link>}</td>
    </tr>)}</tbody>
  </table></div>;
}

function AnalysisReport({ row }: { row: AnalysisDetail }) {
  const { report, evidence } = row;
  return <Card title="گزارش سلامت عامل" extra={<b>{endpointLabel(row.status)}</b>}>
    <p className="small muted">{stamp(row.start_epoch)} تا {stamp(row.end_epoch)} · {row.model ?? "—"} · <bdi>{row.prompt_version}</bdi></p>
    {row.error && <p role={row.status === "FAILED" ? "alert" : "status"}>{row.error}
      {row.status === "PENDING" && <> · تلاش بعدی {stamp(row.next_attempt)}</>}</p>}
    {activeAnalysis(row) && <p role="status">{endpointLabel(row.status)} · تلاش {faNum(row.attempts)}</p>}
    {row.usage && <p className="small muted">توکن ورودی {faNum(row.usage.prompt_tokens)} · خروجی {faNum(row.usage.completion_tokens)}</p>}
    {row.incident_id != null && <Link to={route + "/" + row.incident_id}>رخداد مرتبط #{faNum(row.incident_id)}</Link>}
    {report && <>
      <h4>{endpointLabel(report.health)}</h4>
      <p dir="auto">{report.summary}</p>
      {report.findings.map((finding, index) => <article className="card card-pad" key={index}>
        <b dir="auto">{finding.title}</b>
        <p className="small muted">{endpointLabel(finding.kind)} · {endpointLabel(finding.severity)} · اطمینان {label(finding.confidence)}</p>
        <p className="small muted">{stamp(finding.start)} تا {stamp(finding.end)}</p>
        <p dir="auto">{finding.description}</p>
        <EvidenceReferences refs={finding.evidence} />
        {finding.possible_causes.length > 0 && <div>علت‌های احتمالی<ul>{finding.possible_causes.map((item, i) => <li key={i} dir="auto">{item}</li>)}</ul></div>}
        {finding.next_steps.length > 0 && <div>گام‌های بعدی<ul>{finding.next_steps.map((item, i) => <li key={i} dir="auto">{item}</li>)}</ul></div>}
        {finding.needs_more_data && <p className="small muted">شواهد بیشتری لازم است.</p>}
      </article>)}
      {report.correlations.length > 0 && <div><h4>هم‌زمانی و عدم قطعیت</h4>{report.correlations.map((item, i) =>
        <article key={i}><p dir="auto">{item.description}</p><p className="muted small" dir="auto">{item.uncertainty}</p>
          <EvidenceReferences refs={item.evidence} /></article>)}</div>}
      {report.recommendations.length > 0 && <div><h4>پیشنهادهای دستی</h4><ul>{report.recommendations.map((item, i) =>
        <li key={i}><b dir="auto">{item.title}</b> · {endpointLabel(item.priority)}<p dir="auto">{item.suggested_action}</p>
          <p dir="auto">{item.impact}</p><EvidenceReferences refs={item.evidence} /></li>)}</ul>
        <Link to="/dashboard/ai-actions">مشاهدهٔ پیشنهادها و ثبت تصمیم</Link></div>}
    </>}
    {evidence && <div>
      <h4>پوشش داده و شواهد</h4>
      <p className="small muted" dir="auto">{evidence.security_scope}</p>
      {evidence.limitations.map(item => <p key={item} className="small muted" dir="auto">{item}</p>)}
      {evidence.omitted_evidence_rows > 0 && <p className="small muted">
        {faNum(evidence.omitted_evidence_rows)} رکورد برای رعایت ظرفیت مدل کنار گذاشته شد.
      </p>}
      <details><summary>اندازه‌گیری‌های در دسترس نبود ({faNum(evidence.quality.absent_metrics.length)})</summary>
        <ul>{evidence.quality.absent_metrics.map(key => <li key={key}><bdi>{key}</bdi></li>)}</ul>
      </details>
      {(evidence.quality.resource_caps.length > 0 || evidence.quality.raw_read_caps.length > 0) &&
        <p className="small muted">خواندن شواهد بخشی از سری‌ها به سقف منابع رسید.</p>}
      <details><summary>سوابق شواهد ({faNum(evidence.evidence.length)})</summary>
        {evidence.evidence.map(entry => <details key={entry.ref}>
          <summary><bdi>{entry.ref}</bdi></summary><pre className="intel-raw" dir="ltr">{JSON.stringify(entry, null, 2)}</pre>
        </details>)}
      </details>
    </div>}
  </Card>;
}

export default function EndpointAnalysis({ agentId, status, analysisId }: {
  agentId: string; status: string; analysisId: string | null;
}) {
  const base = endpointPath(agentId);
  const navigate = useNavigate();
  const [period, setPeriod] = useState<keyof typeof windows>("24");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [page, setPage] = useState(0);
  const [list, setList] = useState<{ page: number; response: AnalysisPage }>();
  const [listError, setListError] = useState("");
  const [detail, setDetail] = useState<{ id: string; row?: AnalysisDetail; error?: string; retryAt?: number }>();
  const [anomalies, setAnomalies] = useState<Anomaly[]>();
  const [anomalyPage, setAnomalyPage] = useState(0);
  const [moreAnomalies, setMoreAnomalies] = useState(false);
  const [anomalyError, setAnomalyError] = useState("");
  const [submitted, setSubmitted] = useState("");
  const [submitError, setSubmitError] = useState("");
  const [refresh, bump] = useState(0);
  const [historyRefresh, bumpHistory] = useState(0);
  const [busy, setBusy] = useState(false);
  const dispatch = useRef<AbortController>();
  const pending = useRef<{ key: string; window: string }>();
  const trackedJob = useRef("");
  const selected = detail && detail.id === analysisId ? detail : undefined;
  const selectedDetail = selected?.row;
  const detailError = selected?.error;
  const waitForRetry = selected?.retryAt === refresh;
  const done = !!selectedDetail && !activeAnalysis(selectedDetail);
  const response = list?.page === page ? list.response : undefined;
  const unavailable = response?.worker_unavailable_reason ??
    (response?.worker_enabled === false ? "کارگر تحلیل هوش مصنوعی فعال نیست." : null);
  useEffect(() => () => dispatch.current?.abort(), []);

  const load = useCallback(async (signal: AbortSignal) => {
    try {
      const value = await api.get<AnalysisPage>(`${base}/analyses?limit=${pageSize}&offset=${page * pageSize}`, { signal });
      if (!Array.isArray(value?.items) || value.items.some(row => row?.agent_id !== agentId || typeof row.id !== "string")) {
        throw new Error("پاسخ تاریخچهٔ تحلیل با عامل سازگار نیست.");
      }
      if (!signal.aborted) { setList({ page, response: value }); setListError(""); }
    } catch (error) { if (!signal.aborted) setListError(failure(error)); }
  }, [agentId, base, page]);
  const loadAnomalies = useCallback(async (signal: AbortSignal) => {
    try {
      const value = await api.get<{ items: Anomaly[]; has_more: boolean }>(
        `${base}/anomalies?limit=${pageSize}&offset=${anomalyPage * pageSize}&hours=720`, { signal });
      if (!Array.isArray(value?.items)) throw new Error("پاسخ ناهنجاری‌ها معتبر نیست.");
      if (!signal.aborted) { setAnomalies(value.items); setMoreAnomalies(value.has_more); setAnomalyError(""); }
    } catch (error) { if (!signal.aborted) setAnomalyError(failure(error)); }
  }, [base, anomalyPage]);
  const loadDetail = useCallback(async (signal: AbortSignal) => {
    if (!analysisId || done || waitForRetry) return;
    try {
      const value = await api.get<AnalysisDetail>(`${base}/analyses/${encodeURIComponent(analysisId)}`, { signal });
      if (value?.id !== analysisId || value.agent_id !== agentId ||
          (value.report && ![value.report.findings, value.report.correlations, value.report.recommendations].every(Array.isArray)) ||
          (value.evidence && ![value.evidence.evidence, value.evidence.limitations, value.evidence.quality?.absent_metrics].every(Array.isArray))) {
        throw new Error("گزارش با درخواست سازگار نیست.");
      }
      if (signal.aborted) return;
      setDetail({ id: analysisId, row: value });
      if (activeAnalysis(value)) trackedJob.current = analysisId;
      else if (trackedJob.current === analysisId) {
        trackedJob.current = "";
        bumpHistory(n => n + 1);
      }
    } catch (error) {
      if (!signal.aborted) {
        const rejected = error instanceof ApiError && [403, 404, 422].includes(error.status);
        setDetail(previous => ({
          id: analysisId, row: previous?.id === analysisId ? previous.row : undefined, error: failure(error),
          retryAt: rejected ? refresh : undefined,
        }));
      }
    }
  }, [base, analysisId, agentId, done, waitForRetry, refresh]);
  usePolling(load, 30_000, true, refresh + historyRefresh);
  usePolling(loadAnomalies, 60_000, true, refresh);
  usePolling(loadDetail, 3_000, !!analysisId && !done && !waitForRetry, refresh);

  const submit = async () => {
    if (dispatch.current || !response?.worker_enabled || unavailable) return;
    const start = Date.parse(from) / 1000;
    const end = Date.parse(to) / 1000;
    if (period === "custom" && (!Number.isFinite(start) || !Number.isFinite(end) ||
        start < 0 || end - start < 60 || end - start > 720 * 3600 || end > Date.now() / 1000)) {
      setSubmitError("یک بازهٔ گذشته با طول یک دقیقه تا ۳۰ روز انتخاب کنید.");
      return;
    }
    const interval = period === "custom" ? { start_epoch: start, end_epoch: end } : { hours: Number(period) };
    const key = JSON.stringify(interval);
    if (pending.current?.window !== key) pending.current = { key: requestKey(), window: key };
    const controller = new AbortController();
    dispatch.current = controller;
    setBusy(true); setSubmitError(""); setSubmitted("");
    try {
      const created = await api.post<{ id: string }>(base + "/analyses", { request_key: pending.current.key, ...interval },
        { signal: controller.signal });
      if (controller.signal.aborted) return;
      if (typeof created?.id !== "string" || !/^epa_[a-f0-9]{32}$/.test(created.id)) throw new Error("شناسهٔ تحلیل دریافت نشد.");
      pending.current = undefined;
      trackedJob.current = created.id;
      setSubmitted(created.id);
      setPage(0);
      bumpHistory(n => n + 1);
      navigate(endpointReportRoute(agentId, created.id));
    } catch (error) {
      if (!controller.signal.aborted) setSubmitError(failure(error));
    } finally {
      dispatch.current = undefined;
      if (!controller.signal.aborted) setBusy(false);
    }
  };

  return <div className="performance">
    <Card title="تحلیل سلامت عامل" extra={<StatusPill state={status} />}>
      {response && <p className="small muted">حالت پذیرش خودکار · {label(response.mode)}</p>}
      {unavailable && <p role="status">{unavailable}</p>}
      <form className="row wrap" onSubmit={e => { e.preventDefault(); void submit(); }}>
        <label className="perf-select">بازهٔ تحلیل<select value={period} onChange={e => setPeriod(e.target.value as keyof typeof windows)}>
          {Object.entries(windows).map(([key, caption]) => <option key={key} value={key}>{caption}</option>)}
        </select></label>
        {period === "custom" && <>
          <label className="perf-select">شروع، زمان دستگاه<input className="input" type="datetime-local" required value={from} onChange={e => setFrom(e.target.value)} /></label>
          <label className="perf-select">پایان، زمان دستگاه<input className="input" type="datetime-local" required value={to} onChange={e => setTo(e.target.value)} /></label>
          <small className="muted"><bdi>{localZone}</bdi></small>
        </>}
        <button className="btn primary" disabled={busy || !response?.worker_enabled || !!unavailable} type="submit">
          {busy ? "در حال ثبت درخواست…" : "شروع تحلیل"}
        </button>
      </form>
      {submitError && <p role="alert">{submitError}</p>}
      {submitted && analysisId === submitted && !selectedDetail && !detailError && <p role="status">درخواست تحلیل ثبت شد.</p>}
    </Card>
    <Card title="تحلیل‌های قبلی">
      {listError && <ErrorState message={listError} onRetry={() => bump(n => n + 1)} />}
      {!response && !listError && <SkeletonRows rows={3} />}
      {response && (response.items.length ? <div className="table-wrap"><table className="data" aria-label="تحلیل‌های قبلی">
        <thead><tr><th>ایجاد</th><th>بازهٔ تحلیل</th><th>وضعیت</th><th>سلامت</th><th>یافته</th><th>گزارش</th></tr></thead>
        <tbody>{response.items.map(row => <tr key={row.id}>
          <td>{stamp(row.created_at)}</td><td>{stamp(row.start_epoch)} – {stamp(row.end_epoch)}</td>
          <td>{endpointLabel(row.status)}</td><td>{row.health ? endpointLabel(row.health) : "—"}</td>
          <td dir="auto">{row.first_finding || row.summary || "—"}</td>
          <td><Link className="btn ghost sm" to={endpointReportRoute(agentId, row.id)}
            aria-current={analysisId === row.id ? "page" : undefined}>مشاهدهٔ گزارش</Link></td>
        </tr>)}</tbody>
      </table></div> : <EmptyState title="تحلیلی ثبت نشده است" />)}
      <PageButtons page={page} more={!!response?.has_more} setPage={setPage} />
    </Card>
    {detailError && <ErrorState message={detailError} onRetry={() => bump(n => n + 1)} />}
    {analysisId && !selectedDetail && !detailError && <div role="status" aria-label="دریافت گزارش تحلیل"><SkeletonRows rows={2} /></div>}
    {selectedDetail && <AnalysisReport row={selectedDetail} />}
    <Card title="ناهنجاری‌های ۳۰ روز اخیر">
      {anomalyError && <ErrorState message={anomalyError} onRetry={() => bump(n => n + 1)} />}
      {!anomalies && !anomalyError && <SkeletonRows rows={2} />}
      {anomalies && (anomalies.length ? <AnomalyList items={anomalies} /> : <EmptyState title="ناهنجاری ثبت نشده است" />)}
      <PageButtons page={anomalyPage} more={moreAnomalies} setPage={setAnomalyPage} />
    </Card>
  </div>;
}

function PageButtons({ page, more, setPage }: { page: number; more: boolean; setPage: (page: number) => void }) {
  if (page === 0 && !more) return null;
  return <div className="row wrap">
    <button className="btn sm" onClick={() => setPage(page - 1)} disabled={page === 0}>صفحهٔ قبل</button>
    <button className="btn sm" onClick={() => setPage(page + 1)} disabled={!more}>صفحهٔ بعد</button>
  </div>;
}
