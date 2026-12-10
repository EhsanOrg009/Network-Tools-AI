/**
 * Per-agent detail page: `/dashboard/agents/{agent_id}`.
 * Tabs: System / Network / Activity / Diagnostics / Console / Management.
 * All sections label the data SOURCE (agent-declared vs core-derived).
 */

import { lazy, Suspense, useCallback, useEffect, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { api } from "../lib/api";
import type { AgentSummary, InventoryData, TaskRow, AuditRow } from "../lib/types";
import { faNum, fmtAgo, fmtDateTime, fmtSeconds } from "../lib/format";
import { Card, EmptyState, ErrorState, SkeletonRows, StatusPill, TechChip, ConfirmDialog } from "../components/ui";
import { IconAgents, IconBrain, IconHeartbeat } from "../components/icons";
import { useToast } from "../components/toast";
import type { TrafficBundle } from "../components/TrafficMonitor";
import { endpointReportRoute } from "../lib/endpointIntelligence";
import type { AgentPerformanceBundle, AgentTrafficHistory } from "../lib/monitoring";
import { RecentReads } from "../lib/recentReads";
import { usePolling } from "../lib/polling";

const RemoteConsole = lazy(() => import("../components/RemoteConsole"));
const TrafficMonitor = lazy(() => import("../components/TrafficMonitor"));
const EndpointAnalysis = lazy(() => import("../components/EndpointAnalysis"));
const ScreenCapture = lazy(() => import("../components/ScreenCapture"));
const EndpointPerformance = lazy(() => import("../components/EndpointPerformance"));

const TASK_TYPE_FA: Record<string, string> = {
  inventory_collection: "فهرست‌برداری سیستم و شبکه",
  connectivity_diagnostic: "تست اتصال/connectivity",
  service_inventory: "فهرست سرویس‌ها",
  network_configuration: "پیکربندی شبکه",
  approved_network_diagnostic: "تست شبکه‌ی مجاز",
  admin_python_script: "اسکریپت پایتون مدیریتی",
  console_session: "نشست کنسول",
  console_command: "دستور کنسول",
  console_terminate: "بستن نشست کنسول",
};

interface AgentBundle {
  agent: AgentSummary;
  inventory?: { collected_at?: string; inventory?: InventoryData; [k: string]: unknown } | null;
  inventory_history?: { collected_at: string }[];
}

export default function AgentDetailPage() {
  const { agentId = "" } = useParams();
  // A different endpoint must never inherit a pending decision, target or
  // console from the previous endpoint's workspace.
  return <AgentWorkspace key={agentId} agentId={agentId} />;
}

type AgentTab = "system" | "performance" | "network" | "activity" | "diagnostics" | "console" | "traffic" | "manage" | "analysis";

function AgentWorkspace({ agentId }: { agentId: string }) {
  const [reads] = useState(() => ({
    performance: new RecentReads<AgentPerformanceBundle>(),
    traffic: new RecentReads<AgentTrafficHistory>(),
    reports: new RecentReads<TrafficBundle>(),
  }));
  const [bundle, setBundle] = useState<AgentBundle | null>(null);
  const [tasks, setTasks] = useState<TaskRow[] | null>(null);
  const [audit, setAudit] = useState<AuditRow[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useSearchParams();
  const [regularTab, setRegularTab] = useState<Exclude<AgentTab, "analysis">>("system");
  const tab = query.get("tab") === "analysis" ? "analysis" : regularTab;
  function selectTab(next: AgentTab) {
    if (next === tab) return;
    const params = new URLSearchParams(query);
    if (next === "analysis") {
      params.set("tab", "analysis");
      setQuery(params);
    } else {
      setRegularTab(next);
      if (tab === "analysis") {
        params.delete("tab");
        params.delete("analysis");
        setQuery(params);
      }
    }
  }
  const [refreshKey, setRefresh] = useState(0);
  const [revokeOpen, setRevokeOpen] = useState(false);
  const [busyTask, setBusyTask] = useState<string | null>(null);
  const [diagnosticTarget, setDiagnosticTarget] = useState("");
  const toast = useToast();

  const load = useCallback(async (signal: AbortSignal) => {
    try {
      setError(null);
      const d = await api.get<AgentBundle>(`/api/admin/v1/agents/${agentId}?inventory=true&inventory_history=false`, { signal });
      if (!signal.aborted) setBundle(d);
    } catch (e) {
      if (!signal.aborted) setError(e instanceof Error ? e.message : "خطای ناشناخته");
    }
  }, [agentId]);
  usePolling(load, 10000, true, refreshKey);

  const [taskError, setTaskError] = useState("");
  const [auditError, setAuditError] = useState("");
  const needTasks = ["activity", "diagnostics", "manage"].includes(tab);
  const loadTasks = useCallback(async (signal: AbortSignal) => {
    if (!needTasks) return;
    try {
      const data = await api.get<{ items: TaskRow[] }>(`/api/admin/v1/tasks?agent_id=${agentId}&limit=50`, { signal });
      if (!signal.aborted) { setTasks(data.items); setTaskError(""); }
    } catch (e) {
      if (!signal.aborted) { setTasks(null); setTaskError(e instanceof Error ? e.message : "خطا در دریافت تسک‌ها"); }
    }
  }, [agentId, needTasks]);
  const needAudit = tab === "activity";
  const loadAudit = useCallback(async (signal: AbortSignal) => {
    if (!needAudit) return;
    try {
      const data = await api.get<{ items: AuditRow[] }>(`/api/admin/v1/audit?target_contains=${encodeURIComponent(agentId)}&limit=40`, { signal });
      if (!signal.aborted) { setAudit(data.items); setAuditError(""); }
    } catch (e) {
      if (!signal.aborted) { setAudit(null); setAuditError(e instanceof Error ? e.message : "خطا در دریافت حسابرسی"); }
    }
  }, [agentId, needAudit]);
  usePolling(loadTasks, 10000, needTasks, refreshKey);
  usePolling(loadAudit, 10000, needAudit, refreshKey);

  async function requestTask(type: string) {
    setBusyTask(type);
    try {
      const params =
        type === "connectivity_diagnostic"
          ? { target: diagnosticTarget.trim() }
          : {};
      await api.post("/api/admin/v1/tasks", { agent_id: agentId, type, params });
      toast.push(`تسک «${TASK_TYPE_FA[type] ?? type}» در صف قرار گرفت؛ نتیجه با ضربان بعدی عامل می‌آید.`, "success");
      setRefresh((k) => k + 1);
    } catch (e) {
      toast.push(e instanceof Error ? `ساخت تسک ناموفق: ${e.message}` : "ساخت تسک ناموفق بود", "error");
    } finally {
      setBusyTask(null);
    }
  }

  if (error && (!bundle || tab !== "performance")) {
    return (
      <div className="card">
        <ErrorState message={error} onRetry={() => setRefresh((k) => k + 1)} />
        <div style={{ textAlign: "center", paddingBottom: 18 }}>
          <Link className="btn sm" to="/dashboard/agents">بازگشت به فهرست عامل‌ها</Link>
        </div>
      </div>
    );
  }
  if (!bundle) return <div className="card"><SkeletonRows rows={4} /></div>;

  const a = bundle.agent;
  const inv = (bundle.inventory as { inventory?: InventoryData } | null)?.inventory
    ?? (bundle.inventory as unknown as InventoryData | null);
  const invAt = bundle.inventory?.collected_at ?? a.latest_inventory_at;
  const healthAnyway = a.status === "active";

  const ifaces = inv?.interfaces ?? [];
  const sysRows: [string, unknown][] = [
    ["OS", `${(inv as { os_name?: string })?.os_name ?? "—"} ${(inv as { os_version?: string })?.os_version ?? ""}`.trim()],
    ["Kernel / Build", (inv as { kernel?: string })?.kernel ?? "—"],
    ["Architecture", (inv as { arch?: string })?.arch ?? "—"],
    ["Python", (inv as { python_version?: string })?.python_version ?? "—"],
    ["Hostname", inv?.hostname ?? a.hostname ?? "—"],
    ["Uptime", typeof (inv as { uptime_seconds?: number })?.uptime_seconds === "number"
      ? fmtSeconds((inv as { uptime_seconds?: number }).uptime_seconds!) : "—"],
    ["آخرین جمع‌آوری inventory", fmtDateTime(invAt)],
  ];

  return (
    <div>
      {/* header */}
      <div className="card card-pad" style={{ marginBottom: 14 }}>
        <div className="row wrap" style={{ gap: 14 }}>
          <div className="stat-icon" style={{ background: "var(--accent-soft)", color: "var(--accent)", width: 42, height: 42 }}>
            <IconAgents size={22} />
          </div>
          <div>
            <div className="row" style={{ gap: 10 }}>
              <h2 style={{ fontSize: 17 }}>{a.hostname ?? agentId}</h2>
              <StatusPill state={a.status} pulse={a.status === "active"} />
              <span className={`badge ${healthAnyway ? "badge-ok" : "badge-warn"}`} title="ارزیابی ساده بر پایه‌ی ضربان اخیر">
                <IconHeartbeat size={12} /> {healthAnyway ? "سلامت ارتباط خوب" : "ارتباط نامطمئن"}
              </span>
            </div>
            <div className="row small muted" style={{ gap: 10, marginTop: 3 }}>
              <TechChip>{a.id}</TechChip>
              <span>{a.platform ?? "—"} • نسخه عامل <span className="technical">{a.agent_version ?? "—"}</span></span>
            </div>
          </div>
          <div className="spacer" />
          <div className="small" style={{ textAlign: "end" }}>
            <div className="muted">آخرین ضربان</div>
            <div style={{ fontWeight: 700 }}>{fmtAgo(a.last_heartbeat_at)}</div>
            <div className="muted small">هر {fmtSeconds(a.heartbeat_interval_seconds)}</div>
          </div>
          <Link className="btn primary" to={endpointReportRoute(agentId)} title="تحلیل سلامت این عامل">
            <IconBrain size={16} /><bdi>Analyze Endpoint</bdi>
          </Link>
          <Link className="btn sm" to="/dashboard/agents">← فهرست</Link>
        </div>
      </div>

      {/* tabs */}
      <div className="tabs">
        {([
          ["system", "سیستم"], ["performance", "عملکرد"], ["analysis", "تحلیل سلامت"], ["network", "شبکه"], ["activity", "فعالیت‌ها"],
          ["diagnostics", "عیب‌یابی"], ["traffic", "ترافیک"], ["console", "کنسول پایتون"], ["manage", "مدیریت"],
        ] as const).map(([k, label]) => (
          <button key={k} className={`tab${tab === k ? " active" : ""}`} aria-pressed={tab === k} onClick={() => selectTab(k)}>
            {label}
          </button>
        ))}
      </div>

      {needTasks && taskError && <p role="alert">{taskError}</p>}
      {needAudit && auditError && <p role="alert">{auditError}</p>}
      {tab === "performance" && <>
        {error && <p role="alert">تازه‌سازی اطلاعات عامل ناموفق بود. {error}</p>}
        <Suspense fallback={<SkeletonRows rows={4} />}>
          <EndpointPerformance agent={a} inventory={ifaces} reads={reads.performance} />
        </Suspense>
      </>}

      {tab === "system" && (
        <div className="grid-half">
          <Card title="اطلاعات سیستم — منبع: inventory خود عامل">
            {inv ? (
              <>
                <dl className="two-col-defs">
                  {sysRows.map(([k, v]) => (
                    <span key={k as string} style={{ display: "contents" }}>
                      <dt>{k}</dt><dd className={typeof v === "string" && k !== "OS" ? "technical" : ""}>{String(v ?? "—")}</dd>
                    </span>
                  ))}
                </dl>
                <details style={{ marginTop: 14 }}>
                  <summary className="small muted" style={{ cursor: "pointer" }}>پیش‌نمایش کامل JSON</summary>
                  <pre className="code-block" style={{ marginTop: 8 }}>{JSON.stringify(inv, null, 2)}</pre>
                </details>
              </>
            ) : (
              <EmptyState title="هنوز inventoryی گزارش نشده"
                hint="با اولین ضربان پذیرفته‌شده، عامل اطلاعات سیستم را می‌فرستد." />
            )}
          </Card>
          <Card title="قابلیت‌های اعلامی و هویت">
            <div className="row wrap" style={{ gap: 8 }}>
              {(a.capabilities ?? []).map((c) => <span key={c} className="badge badge-accent technical">{c}</span>)}
              {!a.capabilities?.length && <span className="small muted">قابلیتی ثبت نشده.</span>}
            </div>
            <div className="divider" />
            <dl className="two-col-defs">
              <dt>ثبت‌نام</dt><dd>{fmtDateTime(a.enrolled_at)}</dd>
              <dt>آخرین inventory</dt><dd>{fmtDateTime(a.latest_inventory_at)}</dd>
              <dt>IPهای اعلامی (ضربان)</dt><dd className="technical small">{(a.claimed_ips ?? []).join(" ، ") || "—"}</dd>
              {a.revoked_at && (<><dt>باطل‌سازی</dt><dd>{fmtDateTime(a.revoked_at)}</dd></>)}
            </dl>
          </Card>
        </div>
      )}

      {tab === "network" && (
        <Card title="رابط‌های شبکه — منبع: inventory خود عامل" pad={false}>
          {ifaces.length === 0 ? (
            <EmptyState title="اطلاعات رابط شبکه موجود نیست" hint="بعد از inventory بعدی یا تسک network_configuration پر می‌شود." />
          ) : (
            <div className="table-wrap">
              <table className="data">
                <thead>
                  <tr>
                    <th>نام</th><th>نوع / دسته</th><th>وضعیت</th><th>MAC</th>
                    <th>آدرس‌ها</th><th>Prefix / Mask</th><th>Gateway</th><th>DNS</th>
                  </tr>
                </thead>
                <tbody>
                  {ifaces.map((i, ix) => (
                    <tr key={`${i.name}-${ix}`}>
                      <td className="technical">{i.name}</td>
                      <td className="small">{i.classification ? `${i.classification}${i.type ? ` / ${i.type}` : ""}` : i.type ?? "—"}</td>
                      <td>{i.up === true ? <span className="badge badge-ok">up</span> : i.up === false ? <span className="badge badge-muted">down</span> : "—"}</td>
                      <td className="technical small">{i.mac ?? "—"}</td>
                      <td className="technical small" style={{ maxWidth: 260 }}>
                        {[...(i.ipv4 ?? []), ...(i.ipv6 ?? [])].join(" ، ") || "—"}
                      </td>
                      <td className="technical small">{i.prefixlen != null ? `/${i.prefixlen}` : i.subnet_mask ?? "—"}</td>
                      <td className="technical small">{i.gateway ?? "—"}</td>
                      <td className="technical small">{(i.dns_servers ?? []).join(" ، ") || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="card-pad small muted">
            رابط‌های Virtual / VPN / Loopback از همان طبقه‌بندی‌ای می‌آیند که عامل گزارش کرده؛
            هسته فرض اضافه نمی‌کند.
          </div>
        </Card>
      )}

      {tab === "activity" && (
        <div className="grid-half">
          <Card title="تسک‌های این عامل" pad={false}>
            {tasks === null ? <SkeletonRows rows={4} /> : tasks.length === 0 ? (
              <EmptyState title="تسکی برای این عامل ثبت نشده" />
            ) : (
              <div className="table-wrap">
                <table className="data">
                  <thead><tr><th>نوع</th><th>وضعیت</th><th>ایجاد</th><th>زمان اجرا</th></tr></thead>
                  <tbody>
                    {tasks.map((t) => (
                      <tr key={t.id}>
                        <td>{TASK_TYPE_FA[t.type] ?? t.type}<div className="small muted technical">{t.id}</div></td>
                        <td><StatusPill state={t.status} /></td>
                        <td className="small muted">{fmtAgo(t.created_at)}</td>
                        <td className="small muted">{t.duration_ms != null ? `${faNum(Math.round(t.duration_ms))}ms` : "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
          <Card title="رخدادهای حسابرسی مرتبط با این دستگاه — منبع: audit هسته" pad={false}>
            {audit === null ? <SkeletonRows rows={4} /> : audit.length === 0 ? (
              <EmptyState title="رکورد حسابرسی مرتبطی نیست" />
            ) : (
              <div className="table-wrap">
                <table className="data">
                  <thead><tr><th>Action</th><th>Actor</th><th>Outcome</th><th>زمان</th></tr></thead>
                  <tbody>
                    {audit.map((x, i) => (
                      <tr key={i}>
                        <td className="code-chip" style={{ fontSize: 11 }}>{x.action}</td>
                        <td className="small">{x.actor}</td>
                        <td><span className={`badge ${x.outcome === "ok" ? "badge-ok" : "badge-warn"}`}>{x.outcome}</span></td>
                        <td className="small muted">{fmtDateTime(x.at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>
      )}

      {tab === "diagnostics" && (
        <div className="grid-half">
          <Card title="درخواست تشخیص جدید">
            <div className="small muted" style={{ marginBottom: 12 }}>
              برای تست اتصال، نشانی مقصد را از محدودهٔ مجاز مدیر وارد کنید.
              نتیجه پس از اجرای تسک توسط عامل در همین صفحه نمایش داده می‌شود.
            </div>
            <label className="small">مقصد تست اتصال
              <input className="input technical" value={diagnosticTarget} dir="ltr"
                onChange={(e) => setDiagnosticTarget(e.target.value)}
                placeholder="IP / hostname" style={{ marginBottom: 12 }} />
            </label>
            <div className="row wrap" style={{ gap: 8 }}>
              {["inventory_collection", "connectivity_diagnostic", "service_inventory", "network_configuration", "approved_network_diagnostic"].map((t) => (
                <button key={t} className="btn sm" disabled={busyTask === t || a.status === "revoked" || (t === "connectivity_diagnostic" && !diagnosticTarget.trim())}
                  onClick={() => requestTask(t)}>
                  {busyTask === t ? "…" : `+ ${TASK_TYPE_FA[t] ?? t}`}
                </button>
              ))}
            </div>
          </Card>
          <Card title="نتایج قابل استناد — منبع: نتایج تسک پاس‌داده‌شده" pad={false}>
            {tasks === null ? <SkeletonRows rows={3} /> : (() => {
              const completed = tasks.filter(t => Object.prototype.hasOwnProperty.call(TASK_TYPE_FA, t.type) &&
                ["succeeded", "failed", "expired", "cancelled"].includes(t.status)).slice(0, 6);
              return completed.length ? (
                <div style={{ padding: 14, display: "flex", flexDirection: "column", gap: 10 }}>
                  {completed.map(task => <DiagnosticResult key={task.id} task={task} />)}
                </div>
              ) : <EmptyState title="نتیجه‌ی تشخیصی ثبت نشده" hint="پس از درخواست تسک تشخیصی، نتایج همین‌جا می‌آیند." />;
            })()}
          </Card>
        </div>
      )}

      {tab === "traffic" && <Suspense fallback={<SkeletonRows rows={4} />}>
        <TrafficMonitor agentId={agentId} reportInterval={a.heartbeat_interval_seconds ?? undefined}
          reports={reads.reports} telemetry={reads.traffic} />
      </Suspense>}
      {tab === "analysis" && <Suspense fallback={<SkeletonRows rows={4} />}>
        <EndpointAnalysis agentId={agentId} status={a.status} analysisId={query.get("analysis")} />
      </Suspense>}

      {tab === "console" && (
        <Suspense fallback={<SkeletonRows rows={4} />}>
          <RemoteConsole agentId={a.id} agentLabel={a.hostname ?? ""} />
        </Suspense>
      )}

      {tab === "manage" && (
        <div>
          <div className="grid-half" style={{ marginBottom: 14 }}>
            <Card title="وضعیت ارتباط و همگام‌سازی">
              <dl className="two-col-defs">
                <dt>وضعیت</dt><dd><StatusPill state={a.status} pulse={a.status === "active"} /></dd>
                <dt>فاصله ضربان پیکربندی‌شده</dt><dd>{fmtSeconds(a.heartbeat_interval_seconds)}</dd>
                <dt>ثبت‌نام</dt><dd>{fmtDateTime(a.enrolled_at)}</dd>
                <dt>تسک در صف</dt>
                <dd>{tasks ? faNum(tasks.filter((t) => ["pending", "dispatched"].includes(t.status)).length) : "—"}</dd>
              </dl>
              <div className="divider" />
              <div className="small muted">
                برای دریافت inventory تازه می‌توانید از تب عیب‌یابی، تسک
                «فهرست‌برداری» را صادر کنید. این صفحه با به‌روزرسانی ضربان، داده تازه را نشان می‌دهد.
              </div>
            </Card>
            <Card title="عملیات حساس" extra={<span className="badge badge-danger">نهایی</span>}>
              <div className="small" style={{ color: "var(--text-2)", lineHeight: 1.9, marginBottom: 14 }}>
                باطل‌سازی دسترسی، اعتبارنامه‌ی عامل را بی‌اثر می‌کند: ضربان، inventory و هیچ تسکی
                دیگر پذیرفته نمی‌شود. عملیات در حسابرسی با برچسب مدیر ثبت می‌شود.
              </div>
              <button className="btn danger" disabled={a.status === "revoked"} onClick={() => setRevokeOpen(true)}>
                {a.status === "revoked" ? "این عامل باطل شده است" : "باطل‌سازی دسترسی عامل"}
              </button>
            </Card>
          </div>
          <Suspense fallback={<SkeletonRows rows={4} />}><ScreenCapture agentId={agentId} /></Suspense>
        </div>
      )}

      <ConfirmDialog
        open={revokeOpen}
        title="باطل‌سازی دسترسی این عامل"
        message={
          <>
            اعتبارنامه‌ی <b className="technical">{a.id}</b> باطل می‌شود؛ عامل دیگر ضربان،
            inventory یا تسکی تحویل نمی‌دهد. برای بازگشت باید از فرآیند معرفی و تأیید دوباره
            عبور کند. این عملیات در حسابرسی ثبت می‌شود.
          </>
        }
        confirmLabel="باطل‌سازی دسترسی"
        danger
        busy={busyTask === "revoke"}
        onConfirm={async () => {
          setBusyTask("revoke");
          try {
            await api.post(`/api/admin/v1/agents/${agentId}/revoke`, {});
            toast.push("دسترسی عامل باطل شد.", "success");
            setRevokeOpen(false);
            setRefresh((k) => k + 1);
          } catch (e) {
            toast.push(e instanceof Error ? `باطل‌سازی ناموفق: ${e.message}` : "باطل‌سازی ناموفق", "error");
          } finally {
            setBusyTask(null);
          }
        }}
        onCancel={() => setRevokeOpen(false)}
      />
    </div>
  );
}

function DiagnosticResult({ task }: { task: TaskRow }) {
  const [open, setOpen] = useState(false);
  const [detail, setDetail] = useState<TaskRow | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    if (!open || detail) return;
    const controller = new AbortController();
    const { signal } = controller;
    setError(null);
    api.get<TaskRow>(`/api/admin/v1/tasks/${task.id}`, { signal }).then(result => {
      if (!signal.aborted) setDetail(result);
    }, failure => {
      if (!signal.aborted) setError(failure instanceof Error ? failure.message : "خطا در دریافت نتیجه");
    });
    return () => controller.abort();
  }, [open, detail, task.id]);
  return (
    <details className="card" style={{ padding: 12 }} onToggle={event => setOpen(event.currentTarget.open)}>
      <summary style={{ cursor: "pointer", fontSize: 13 }}>
        {TASK_TYPE_FA[task.type] ?? task.type} — <StatusPill state={task.status} />
      </summary>
      {open && (detail ? (
        <pre className="code-block" style={{ marginTop: 8 }}>
          {JSON.stringify({ params: detail.params, result: detail.result, error: detail.error }, null, 2)}
        </pre>
      ) : error ? <p role="alert">{error}</p> : <SkeletonRows rows={2} />)}
    </details>
  );
}
