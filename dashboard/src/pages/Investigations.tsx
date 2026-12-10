/** AI Investigations: start new investigations + view reports of past ones. */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, ApiError } from "../lib/api";
import { usePolling } from "../lib/polling";
import type { AgentSummary, HostRow, Investigation } from "../lib/types";
import { faNum, fmtAgo, fmtDateTime } from "../lib/format";
import { Card, Dialog, EmptyState, ErrorState, SkeletonRows, StatusPill, TechChip } from "../components/ui";
import { IconBrain } from "../components/icons";

type Mode = "quick" | "deep";

interface JobState {
  status: string;
  error: string | null;
}

const QUESTION_PLACEHOLDERS = [
  "چرا این میزبان به ping پاسخ نمی‌دهد؟ شواهد مربوطه را جمع‌آوری کن.",
  "این میزبان را از نظر سرویس‌های فعال، سیستم‌عامل و مشکلات ارتباطی بررسی کن.",
];

/** شروع بررسی هوشمند جدید — از APIهای واقعی: همگام یا کار پس‌زمینه. */
function NewInvestigationPanel({ onStarted }: { onStarted: (invId: number | null) => void }) {
  const [open, setOpen] = useState(false);
  const [hosts, setHosts] = useState<HostRow[] | null>(null);
  const [agents, setAgents] = useState<AgentSummary[] | null>(null);
  const [target, setTarget] = useState("");
  const [question, setQuestion] = useState("");
  const [mode, setMode] = useState<Mode>("quick");
  const [runPing, setRunPing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [job, setJob] = useState<JobState | null>(null);
  const [jobId, setJobId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [suggestionError, setSuggestionError] = useState<string | null>(null);
  const [suggestionRefresh, setSuggestionRefresh] = useState(0);
  const requestInFlight = useRef(false);
  const onStartedRef = useRef(onStarted);
  useEffect(() => { onStartedRef.current = onStarted; }, [onStarted]);

  useEffect(() => {
    if (!open) return;
    const controller = new AbortController();
    setSuggestionError(null);
    void (async () => {
      try {
        const [h, a] = await Promise.all([
          api.get<{ items: HostRow[] }>("/api/hosts?limit=100", { signal: controller.signal }),
          api.get<{ items: AgentSummary[] }>("/api/admin/v1/agents?limit=100", { signal: controller.signal }),
        ]);
        if (controller.signal.aborted) return;
        if (!Array.isArray(h.items) || !Array.isArray(a.items)) throw new Error("پاسخ فهرست هدف‌ها معتبر نیست.");
        setHosts(h.items);
        setAgents(a.items);
      } catch (e) {
        if (!controller.signal.aborted) setSuggestionError(e instanceof Error ? e.message : "دریافت فهرست هدف‌ها ناموفق بود.");
      }
    })();
    return () => controller.abort();
  }, [open, suggestionRefresh]);

  const showError = (e: unknown) =>
    setError(e instanceof ApiError ? e.detail : e instanceof Error ? e.message : "خطای ناشناخته");

  useEffect(() => {
    if (!jobId) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      try {
        const st = await api.get<JobState>(`/api/jobs/${jobId}`, { signal: controller.signal });
        if (controller.signal.aborted) return;
        setJob({ status: st.status, error: st.error ?? null });
        if (["completed", "failed", "cancelled", "interrupted"].includes(st.status)) {
          setBusy(false);
          setJobId(null);
          onStartedRef.current(null);
          return;
        }
        if (st.status !== "queued" && st.status !== "running") throw new Error("وضعیت کار پس‌زمینه معتبر نیست.");
        timer = setTimeout(() => { void tick(); }, 3000);
      } catch (e) {
        if (controller.signal.aborted) return;
        setBusy(false);
        setJobId(null);
        showError(e);
      }
    };
    void tick();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [jobId]);

  const start = useCallback(async () => {
    if (busy || requestInFlight.current) return;
    const trimmed = target.trim();
    if (!trimmed) {
      setError("هدف را انتخاب یا وارد کنید.");
      return;
    }
    setBusy(true);
    requestInFlight.current = true;
    setError(null);
    setJob(null);
    const body: Record<string, unknown> = {
      target_ip: trimmed,
      question: question.trim() || null,
      run_ping: runPing,
    };
    try {
      if (mode === "quick") {
        const inv = await api.post<Investigation>("/api/investigations", body);
        setBusy(false);
        onStartedRef.current(inv.id ?? null);
      } else {
        const res = await api.post<{ job_id: string }>("/api/jobs/investigation", body);
        setJobId(res.job_id);
      }
    } catch (e) {
      setBusy(false);
      showError(e);
    } finally { requestInFlight.current = false; }
  }, [target, question, mode, runPing, busy]);

  const targetSuggestions = useMemo(() => {
    const set = new Set<string>();
    for (const h of hosts ?? []) if (h.ip) set.add(h.ip);
    for (const a of agents ?? []) for (const ip of a.claimed_ips ?? []) set.add(ip);
    return [...set];
  }, [hosts, agents]);

  if (!open) {
    return (
      <div className="card card-pad" style={{ marginBottom: 14 }}>
        <div className="row">
          <div>
            <div style={{ fontWeight: 700 }}>شروع بررسی هوشمند جدید</div>
            <div className="small muted">
              هدف باید داخل محدوده‌ی مجاز باشد؛ هدف خارج از scope با 403 رد می‌شود.
            </div>
          </div>
          <div className="spacer" />
          <button className="btn" onClick={() => setOpen(true)}>+ بررسی جدید</button>
        </div>
      </div>
    );
  }

  return (
    <div className="card card-pad" style={{ marginBottom: 14 }}>
      <div className="row" style={{ marginBottom: 10 }}>
        <div>
          <div style={{ fontWeight: 700 }}>شروع بررسی هوشمند جدید</div>
          <div className="small muted">
            هدف، پرسش و حالت اجرا را انتخاب کنید؛ بررسی توسط Orchestrator موجود و با بودجه‌ی
            پیکربندی‌شده اجرا می‌شود. مدل به ابزارهای تشخیصی کنترل‌شده دسترسی دارد، نه shell.
          </div>
        </div>
        <div className="spacer" />
        <button className="btn ghost" onClick={() => { setOpen(false); setError(null); }}>بستن</button>
      </div>

      <div className="row wrap" style={{ gap: 12, alignItems: "flex-start" }}>
        <div style={{ flex: "1 1 260px" }}>
          <label className="small muted" htmlFor="inv-target">هدف (IP میزبان)</label>
          <input
            id="inv-target" className="input technical" style={{ width: "100%" }}
            list="inv-targets" placeholder="مثلاً 192.168.1.10" value={target}
            onChange={(e) => setTarget(e.target.value)}
          />
          <datalist id="inv-targets">
            {targetSuggestions.map((t: string) => <option key={t} value={t} />)}
          </datalist>
          {agents && agents.length > 0 && (
            <div className="small muted" style={{ marginTop: 4 }}>
              عوامل فعال: {agents.filter((a) => a.status === "active").slice(0, 4)
                .map((a) => `${a.hostname ?? a.id} (${a.claimed_ips?.[0] ?? "?"})`).join("، ")}
            </div>
          )}
        </div>
        <div style={{ flex: "2 1 320px" }}>
          <label className="small muted" htmlFor="inv-question">پرسش (اختیاری، فارسی)</label>
          <textarea
            id="inv-question" className="input" style={{ width: "100%", minHeight: 64, resize: "vertical" }}
            placeholder={QUESTION_PLACEHOLDERS[0]} value={question}
            onChange={(e) => setQuestion(e.target.value)} maxLength={2000}
          />
        </div>
      </div>

      {suggestionError && <div className="login-error" role="alert">
        {suggestionError}؛ هدف را می‌توانید مستقیم وارد کنید.
        <button className="btn sm" onClick={() => setSuggestionRefresh((k) => k + 1)}>تلاش دوباره برای فهرست هدف‌ها</button>
      </div>}

      <div className="row wrap" style={{ gap: 14, marginTop: 12 }}>
        <label className="row small" style={{ gap: 6 }}>
          <input type="radio" checked={mode === "quick"} onChange={() => setMode("quick")} />
          <b>Quick</b> — همگام: منتظر نتیجه می‌مانیم (تا سقف مهلت بررسی)
        </label>
        <label className="row small" style={{ gap: 6 }}>
          <input type="radio" checked={mode === "deep"} onChange={() => setMode("deep")} />
          <b>Deep</b> — کار پس‌زمینه: بلافاصله job_id می‌گیریم و وضعیت را دنبال می‌کنیم
        </label>
        <label className="row small" style={{ gap: 6 }}>
          <input type="checkbox" checked={runPing} onChange={(e) => setRunPing(e.target.checked)} />
          اجازه‌ی ping محدود روی هدف
        </label>
        <div className="spacer" />
        <button className="btn" disabled={busy} onClick={() => { void start(); }}>
          {busy ? "در حال اجرا…" : "▶ Start Investigation"}
        </button>
      </div>

      {error && <div className="small" style={{ color: "var(--danger)", marginTop: 10 }}>خطا: {error}</div>}
      {job && (
        <div className="small" style={{ marginTop: 10 }}>
          وضعیت کار پس‌زمینه:{" "}
          <StatusPill state={job.status} />
          {job.error && <span style={{ color: "var(--danger)" }}> — {job.error}</span>}
        </div>
      )}
    </div>
  );
}

export default function InvestigationsPage() {
  const [items, setItems] = useState<Investigation[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [detail, setDetail] = useState<Investigation | null>(null);
  const [detailFull, setDetailFull] = useState<Investigation | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [refreshKey, setRefresh] = useState(0);

  useEffect(() => {
    if (!detail) {
      setDetailFull(null);
      setDetailLoading(false);
      setDetailError(null);
      return;
    }
    if (detail.report_text !== undefined || detail.evidence !== undefined) {
      setDetailFull(detail);
      setDetailLoading(false);
      setDetailError(null);
      return;
    }
    const controller = new AbortController();
    setDetailFull(null);
    setDetailLoading(true);
    setDetailError(null);
    void (async () => {
      try {
        const full = await api.get<Investigation>(`/api/investigations/${detail.id}`, { signal: controller.signal });
        if (!controller.signal.aborted) setDetailFull(full);
      } catch (e) {
        if (!controller.signal.aborted) {
          setDetailError(e instanceof ApiError ? e.detail : e instanceof Error ? e.message : "بارگیری گزارش بررسی ناموفق بود.");
        }
      } finally {
        if (!controller.signal.aborted) setDetailLoading(false);
      }
    })();
    return () => controller.abort();
  }, [detail]);

  const load = useCallback(async (signal: AbortSignal) => {
    try {
      const d = await api.get<{ items: Investigation[] }>("/api/investigations?limit=100", { signal });
      if (!signal.aborted) {
        setItems(d.items);
        setError(null);
      }
    } catch (e) {
      if (!signal.aborted) setError(e instanceof ApiError ? e.detail : e instanceof Error ? e.message : "خطای ناشناخته");
    }
  }, []);

  usePolling(load, 0, false, refreshKey);

  return (
    <div>
      <div className="card card-pad" style={{ marginBottom: 14 }}>
        <div className="row wrap" style={{ gap: 12 }}>
          <IconBrain size={20} style={{ color: "var(--accent-2)" }} />
          <div>
            <div style={{ fontWeight: 700 }}>بررسی‌های هوشمند</div>
            <div className="small muted">
              تحقیقاتی که هسته‌ی مدل زبانی روی میزبان یا هشدار انجام داده. نتیجه‌ی مدل یک
              «گزارش» است، نه اقدام — هیچ عملیات مسدودسازی از این مسیر انجام نمی‌شود.
            </div>
          </div>
          <div className="spacer" />
          <button className="btn" onClick={() => setRefresh((k) => k + 1)}>↻ به‌روزرسانی</button>
        </div>
      </div>

      <NewInvestigationPanel onStarted={() => setRefresh((k) => k + 1)} />

      <Card pad={false} title="فهرست بررسی‌ها">
        {items === null && !error ? <SkeletonRows rows={5} />
          : error ? <ErrorState message={error} onRetry={() => setRefresh((k) => k + 1)} />
            : (items ?? []).length === 0 ? (
              <EmptyState title="بررسی‌ای انجام نشده"
                hint="از پنل «شروع بررسی هوشمند جدید» بالای همین صفحه اقدام کنید." />
            ) : (
              <div className="table-wrap">
                <table className="data">
                  <thead>
                    <tr><th>#</th><th>موضوع</th><th>هدف</th><th>وضعیت</th><th>اطمینان</th><th>ابزارها</th><th>شروع / پایان</th></tr>
                  </thead>
                  <tbody>
                    {(items ?? []).map((inv) => (
                      <tr key={inv.id} className="clickable" onClick={() => setDetail(inv)}>
                        <td className="small muted">{faNum(inv.id)}</td>
                        <td style={{ maxWidth: 300 }}>{inv.trigger} {inv.question ? <span className="small muted">— {inv.question.slice(0, 60)}</span> : null}</td>
                        <td><TechChip>{inv.target_ip ?? "—"}</TechChip></td>
                        <td><StatusPill state={inv.status} /></td>
                        <td className="small">{inv.confidence ?? "—"}</td>
                        <td className="small muted">{inv.iterations != null ? `${faNum(inv.iterations)} فراخوانی` : "—"}</td>
                        <td className="small muted">{fmtAgo(inv.created_at)} → {inv.finished_at ? fmtAgo(inv.finished_at) : "در جریان"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
      </Card>

      {detail && (() => {
        const active = detailFull ?? detail;
        const rawEvidence = active.evidence;
        const evidenceCount = Array.isArray(rawEvidence)
          ? rawEvidence.length
          : rawEvidence && typeof rawEvidence === "object"
            ? Object.keys(rawEvidence).length
            : 0;
        return (
        <Dialog title={`گزارش بررسی #${active.id}`} onClose={() => setDetail(null)} wide>
            <div className="row" style={{ marginBottom: 10, gap: 10 }}>
              <StatusPill state={active.status} />
            </div>
            <dl className="two-col-defs small">
              <dt>هدف</dt><dd><TechChip>{active.target_ip ?? "—"}</TechChip></dd>
              <dt>پرسش</dt><dd>{active.question ?? "—"}</dd>
              <dt>شروع</dt><dd>{fmtDateTime(active.created_at)}</dd>
              <dt>پایان</dt><dd>{fmtDateTime(active.finished_at)}</dd>
              <dt>ابزارهای استفاده‌شده</dt><dd>{active.iterations != null ? `${faNum(active.iterations)} فراخوانی` : "—"}</dd>
              {active.error && (<><dt>خطا</dt><dd className="small" style={{ color: "var(--danger)" }}>{active.error}</dd></>)}
            </dl>
            <div className="divider" />
            {detailLoading ? (
              <SkeletonRows rows={3} />
            ) : detailError ? (
              <ErrorState message={detailError} />
            ) : active.report_text ? (
              <pre className="code-block" style={{ maxHeight: 320, whiteSpace: "pre-wrap", direction: "rtl", textAlign: "start" }}>
                {active.report_text}
              </pre>
            ) : (
              <EmptyState title="گزارش نهایی ثبت نشده" />
            )}
            {evidenceCount > 0 && (
              <details style={{ marginTop: 10 }}>
                <summary className="small muted" style={{ cursor: "pointer" }}>شواهد جمع‌آوری‌شده ({faNum(evidenceCount)})</summary>
                <pre className="code-block" style={{ marginTop: 8, maxHeight: 260 }}>{JSON.stringify(rawEvidence, null, 2)}</pre>
              </details>
            )}
            <div className="row" style={{ marginTop: 14 }}>
              <div className="spacer" />
              <button className="btn ghost" onClick={() => setDetail(null)}>بستن</button>
            </div>
        </Dialog>
        );
      })()}
    </div>
  );
}
