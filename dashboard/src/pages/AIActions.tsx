import { useCallback, useState } from "react";
import { Link } from "react-router-dom";
import { endpointLabel, endpointReportRoute, type Recommendation } from "../lib/endpointIntelligence";
import { label, route } from "../lib/intelligence";
import { api, ApiError } from "../lib/api";
import { usePolling } from "../lib/polling";
import { faNum, fmtAgo } from "../lib/format";
import { Card, EmptyState, ErrorState, SkeletonRows } from "../components/ui";
import "../styles/performance.css";

/* ---- types ------------------------------------------------------------- */

interface ActionTarget extends Partial<Recommendation> {
  alert_id?: number;
  target_ip?: string;
  ref_alert_id?: number;
  agent_id?: string;
  analysis_id?: string;
  incident_id?: number | null;
  execution?: "manual";
}
interface ActionRow {
  action_id: string;
  kind: string;
  rationale: string | null;
  target?: ActionTarget | null;
  source: string;
  status: string;
  created_at: string | null;
  decided_by: string | null;
  decided_at: string | null;
  result?: { investigation_id?: number; error?: string } | null;
}

const STATUS: Record<string, { label: string; tone: string }> = {
  OBSERVED: { label: "مشاهده‌شده (در انتظار تصمیم شما)", tone: "badge-accent" },
  APPROVED: { label: "تأییدشده", tone: "badge-ok" },
  EXECUTED: { label: "اجرا شد", tone: "badge-ok" },
  REJECTED: { label: "ردشده", tone: "badge-muted" },
  FAILED: { label: "اجرا ناموفق", tone: "badge-danger" },
};

const KIND: Record<string, string> = {
  run_investigation: "اجرای بررسی هوشمند",
  endpoint_recommendation: "پیشنهاد دستی برای عامل",
};

function targetText(t: ActionRow["target"]): string {
  if (!t) return "";
  return [
    t.target_ip ? `هدف: ${t.target_ip}` : "",
    t.alert_id !== undefined ? `هشدار #${faNum(t.alert_id)}` : "",
  ].filter(Boolean).join(" · ");
}

const limit = 25;

export default function AIActionsPage() {
  const [items, setItems] = useState<ActionRow[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [decisionError, setDecisionError] = useState("");
  const [filter, setFilter] = useState("");
  const [kind, setKind] = useState("");
  const [page, setPage] = useState(0);
  const [hasMore, setMore] = useState(false);
  const [live, setLive] = useState(true);
  const [refreshKey, setRefresh] = useState(0);

  const load = useCallback(async (signal?: AbortSignal) => {
    try {
      setError(null);
      const params = new URLSearchParams({ limit: String(limit), offset: String(page * limit) });
      if (filter) params.set("status", filter);
      if (kind) params.set("kind", kind);
      const d = await api.get<{ items: ActionRow[]; has_more?: boolean }>("/api/admin/v1/ai-actions?" + params, { signal });
      if (signal?.aborted) return;
      if (!Array.isArray(d?.items)) throw new Error("پاسخ فهرست پیشنهادها معتبر نیست.");
      setItems(d.items);
      setMore(!!d.has_more);
      if (page && !d.items.length) setPage(page - 1);
    } catch (e) {
      if (signal?.aborted) return;
      setError(e instanceof ApiError ? e.detail : e instanceof Error ? e.message : "خطای ناشناخته");
    }
  }, [filter, kind, page]);

  usePolling(load, 7000, live, refreshKey);

  const decide = async (action_id: string, drop: "approve" | "reject") => {
    setBusy(true);
    setDecisionError("");
    try {
      await api.post(`/api/admin/v1/ai-actions/${action_id}/${drop}`);
      setRefresh((k) => k + 1);
    } catch (e) {
      setDecisionError(e instanceof ApiError ? e.detail : e instanceof Error ? e.message : "خطای ناشناخته");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <Card
        title="پیشنهادهای هوشمند"
        extra={
          <>
            <label className="row small" style={{ gap: 6 }}>
              <input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} />
              به‌روزرسانی زنده (۷ ثانیه)
            </label>
            <button className="btn ghost sm" onClick={() => setRefresh((k) => k + 1)}>بارگیری مجدد</button>
          </>
        }
      >
        <div className="row wrap">
          <label className="perf-select">وضعیت<select value={filter} onChange={e => {
            setItems(null); setMore(false); setPage(0); setFilter(e.target.value);
          }}>
            <option value="">همهٔ وضعیت‌ها</option>
            {Object.entries(STATUS).map(([value, option]) => <option value={value} key={value}>{option.label}</option>)}
          </select></label>
          <label className="perf-select">نوع پیشنهاد<select value={kind} onChange={e => {
            setItems(null); setMore(false); setPage(0); setKind(e.target.value);
          }}>
            <option value="">همهٔ پیشنهادها</option>
            {Object.entries(KIND).map(([value, caption]) => <option value={value} key={value}>{caption}</option>)}
          </select></label>
        </div>
      </Card>

      <div style={{ height: 12 }} />

      {decisionError && <p role="alert">{decisionError}</p>}
      {error && <ErrorState message={error} onRetry={() => setRefresh((k) => k + 1)} />}

      <Card title="همه‌ی پیشنهادها" extra={null}>
        {items === null && !error && <SkeletonRows rows={5} />}
        {items !== null && items.length === 0 && (
          <EmptyState
            title="پیشنهادی ثبت نشده است"
            hint="پیشنهادهای ثبت‌شده از تحلیل عامل یا هشدار در این فهرست نمایش داده می‌شوند."
          />
        )}
        {items !== null && items.length > 0 && (
          <ul style={{ listStyle: "none", margin: 0, padding: 0 }}>
            {items.map((a) => {
              const manual = a.kind === "endpoint_recommendation";
              const target = a.target;
              const st = STATUS[a.status] ?? { label: a.status, tone: "badge-muted" };
              return (
                <li key={a.action_id} className="card" style={{ padding: "10px 14px", marginBottom: 8 }}>
                  <div className="row small" style={{ gap: 10, flexWrap: "wrap" }}>
                    <b dir="auto">{target?.title ?? KIND[a.kind] ?? a.kind}</b>
                    {targetText(a.target) && <span className="small technical muted">{targetText(a.target)}</span>}
                    <div className="spacer" />
                    <span className="small muted">{fmtAgo(a.created_at ?? "")}</span>
                    <span className={`badge ${st.tone}`}><span className="dot" />{st.label}</span>
                  </div>
                  {manual && target && <>
                    <p className="small muted">پیگیری دستی · {endpointLabel(target.priority ?? "info")} · اطمینان {label(target.confidence)}</p>
                    <p dir="auto">{target.suggested_action}</p>
                    <p className="small muted" dir="auto">{target.impact}</p>
                    <div className="row wrap small">
                      {target.agent_id && <Link to={endpointReportRoute(target.agent_id, target.analysis_id)}>عامل و گزارش منبع</Link>}
                      {target.incident_id != null && <Link to={route + "/" + target.incident_id}>رخداد #{faNum(target.incident_id)}</Link>}
                      {Array.isArray(target.evidence) && target.evidence.map(ref => <bdi key={ref}>{ref}</bdi>)}
                    </div>
                  </>}
                  {a.rationale && <div className="small muted" style={{ marginTop: 4 }}>{a.rationale}</div>}
                  {(a.result?.error || a.result?.investigation_id !== undefined) && (
                    <div className="small" style={{ marginTop: 4 }}>
                      {a.result?.error
                        ? <span style={{ color: "var(--danger)" }}>{a.result.error}</span>
                        : a.result?.investigation_id !== undefined && (
                          <>بررسی انجام‌شده: <b>#{faNum(a.result.investigation_id)}</b></>
                        )}
                    </div>
                  )}
                  {a.decided_by && (
                    <div className="small muted" style={{ marginTop: 4 }}>
                      تصمیم: {a.decided_by}
                    </div>
                  )}
                  {a.status === "OBSERVED" && (
                    <div className="row" style={{ gap: 8, marginTop: 8 }}>
                      <button className="btn sm" disabled={busy} onClick={() => void decide(a.action_id, "approve")}>
                        {manual ? "تأیید برای پیگیری دستی" : "تأیید و اجرای بررسی"}
                      </button>
                      <button className="btn ghost sm" disabled={busy} onClick={() => void decide(a.action_id, "reject")}>
                        رد
                      </button>
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
        {(page > 0 || hasMore) && <div className="row wrap">
          <button className="btn sm" disabled={page === 0} onClick={() => { setItems(null); setPage(page - 1); }}>صفحهٔ قبل</button>
          <button className="btn sm" disabled={!hasMore} onClick={() => { setItems(null); setMore(false); setPage(page + 1); }}>صفحهٔ بعد</button>
        </div>}
      </Card>
    </div>
  );
}
