import { useRef, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { api } from "../lib/api";
import { faNum } from "../lib/format";
import { base, failure, label, route, stamp, useIntelRead } from "../lib/intelligence";
import type { Kind, Mode, Page, Subject, Summary } from "../lib/intelligence";
import { Card, ConfirmDialog, EmptyState, ErrorState, Pager, SkeletonRows, StatCard } from "../components/ui";
import SubjectDetail from "../components/IntelligenceDetail";
import "../styles/intelligence.css";

function Controls({ data, refresh }: { data: Summary; refresh: () => void }) {
  const [mode, setMode] = useState<Mode>(data.mode);
  const [rules, setRules] = useState(data.policy.correlation_enabled);
  const [confirm, ask] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const lock = useRef(false);
  const save = async () => {
    if (lock.current) return;
    lock.current = true; setBusy(true); setError("");
    try {
      await api.put(base+"/config", { expected_version: data.version, mode, policy: { ...data.policy, correlation_enabled: rules } });
      ask(false); refresh();
    } catch (err) { ask(false); setError(failure(err)); }
    finally { lock.current = false; setBusy(false); }
  };
  return <Card title="سیاست پردازش" extra={<span className="badge badge-accent">{label(data.mode)}</span>}>
    <div className="intel-controls"><label>حالت پردازش<select value={mode} onChange={e => setMode(e.target.value as Mode)}>
      {["disabled","shadow","enforced"].map(m => <option key={m} value={m}>{label(m)}</option>)}</select></label>
      <label><input type="checkbox" checked={rules} onChange={e => setRules(e.target.checked)} /> هم‌بستگی رخدادها</label>
      <button className="btn sm" disabled={busy || (mode === data.mode && rules === data.policy.correlation_enabled)} onClick={() => ask(true)}>ثبت تغییر سیاست</button></div>
    <p className="small muted">تحلیل خودکار {data.auto_enabled ? "روشن" : "خاموش"} · پردازشگر {data.worker_enabled ? "فعال" : "غیرفعال"} · مدل <bdi>{data.model}</bdi> · پنجرهٔ گروه {faNum(data.policy.window_seconds)} ثانیه · وقفهٔ تحلیل {faNum(data.policy.cooldown_seconds)} ثانیه</p>
    {error && <p role="alert">{error}</p>}
    <ConfirmDialog open={confirm} title="ثبت سیاست پردازش" confirmLabel="ثبت سیاست" busy={busy} onCancel={() => ask(false)} onConfirm={save}
      message={<>{label(mode)} · هم‌بستگی {rules ? "روشن" : "خاموش"}. {mode === "enforced" ? "هشدارهای آینده با تنظیم فعلی تحلیل خودکار، در سطح گروه و رخداد ارزیابی می‌شوند. صف قبلی طبق سیاست موجود ادامه می‌یابد." : mode === "shadow" ? "تصمیم‌های فرضی ثبت می‌شوند و مسیر تحلیل هشدارها ادامه دارد." : "پذیرش هشدارهای آینده از مسیر تحلیل تکی انجام می‌شود."}</>} />
  </Card>;
}

function Workspace() {
  const [params, setParams] = useSearchParams();
  const kind: Kind = params.get("kind") === "INCIDENT" ? "INCIDENT" : "GROUP";
  const page = Math.max(0, Number.parseInt(params.get("page") || "0", 10) || 0);
  const [refresh, bump] = useState(0);
  const summary = useIntelRead<Summary>("/summary", refresh);
  const size = 25;
  const query = new URLSearchParams({ kind, limit: String(size), offset: String(page*size) });
  for (const field of ["q","severity","src_ip","dest_ip","status","ai","hours"]) if (params.get(field)) query.set(field, params.get(field)!);
  const list = useIntelRead<Page<Subject>>("/subjects?"+query, refresh);
  const setFilter = (name: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(name, value); else next.delete(name);
    if (name !== "page") next.delete("page");
    setParams(next, { replace: true });
  };
  const data = summary?.data;
  return <div className="intel">
    {summary?.error && <ErrorState message={summary.error} onRetry={() => bump(v => v+1)}/>}
    {data && <><div className="stats-grid">
      <StatCard label="هشدار خام" value={faNum(data.raw_alerts)} hint={faNum(data.exact_duplicates)+" بازپخش دقیق ثبت‌شده"} />
      <StatCard label="گروه هشدار" value={faNum(data.groups)} hint={"از "+faNum(data.grouped_alerts)+" هشدار دارای عضویت"} />
      <StatCard label="رخداد فعال" value={faNum(data.active_incidents)} />
      <StatCard label="گروه منتظر تحلیل" value={faNum(data.awaiting_groups)} hint={faNum(data.completed_group_analyses)+" تحلیل گروه تکمیل شده"} />
    </div><Controls key={data.version} data={data} refresh={() => bump(v => v+1)} />
    <div className="small muted">سهم تخمینی هشدارهای تکراری {data.estimated_repetitive_ratio == null ? "—" : faNum(data.estimated_repetitive_ratio*100)+"٪"} · تخمین درخواست کمتر نسبت به تحلیل تکی در حالت سایه {faNum(data.estimates.shadow.estimated_jobs_avoided)} و در حالت اعمال سیاست {faNum(data.estimates.enforced.estimated_jobs_avoided)}</div></>}
    <Card title="شواهد امنیتی"><div className="tabs">
      {(["GROUP","INCIDENT"] as const).map(k => <button key={k} aria-pressed={k===kind} className={"tab "+(k===kind?"active":"")}
        onClick={() => setParams({kind:k})}>{k==="GROUP"?"گروه‌های هشدار":"رخدادهای هم‌بسته"}</button>)}</div>
      <form key={kind+params.toString()} className="intel-filters" onSubmit={e => {
        e.preventDefault(); const fields = new FormData(e.currentTarget); const next = new URLSearchParams({kind});
        for (const [key, value] of fields) if (String(value).trim()) next.set(key, String(value).trim());
        setParams(next);
      }}>
      <label>جست‌وجو<input className="input" name="q" defaultValue={params.get("q") || ""} placeholder={kind==="GROUP"?"امضا یا دسته":"عنوان یا قاعده"} /></label>
      {(["src_ip","dest_ip"] as const).map((f,i) => <label key={f}>{i?"مقصد":"مبدأ"}<input className="input" dir="ltr" name={f} defaultValue={params.get(f)||""}/></label>)}
      {Object.entries({severity:["1","2","3","4"], status:kind==="GROUP"?["OPEN","ESCALATED","ARCHIVED"]:["OPEN","ACKNOWLEDGED","RECOVERED","CLOSED"],
        ai:["NONE","PENDING","PROCESSING","DEFERRED","COMPLETED","FAILED"], hours:["1","24","168"]}).map(([key,values]) =>
        <label key={key}>{{severity:"شدت",status:"وضعیت",ai:"تحلیل",hours:"بازهٔ زمانی"}[key]}<select name={key} defaultValue={params.get(key)||""}>
        <option value="">همه</option>{values.map(v => <option key={v} value={v}>{key==="hours"?faNum(+v)+" ساعت":label(v)}</option>)}</select></label>)}
      <button className="btn sm" type="submit">اعمال فیلترها</button></form>
      {list?.error && <ErrorState message={list.error} onRetry={() => bump(v => v+1)}/>}
      {!list && <SkeletonRows rows={4}/>}
      {list?.data && (list.data.total ? <><div className="table-wrap"><table className="data"><thead><tr>
        {(kind==="GROUP"?["گروه و امضا","شدت","مبدأ ← مقصد","پروتکل","تکرار / جریان"]:["رخداد","شدت","مبدأ ← مقصد","گروه‌ها","شواهد"]).concat(["اولین / آخرین مشاهده","وضعیت","تحلیل"]).map(h=><th key={h}>{h}</th>)}
      </tr></thead><tbody>{list.data.items.map(s=><tr key={s.id}><td><Link to={route+"/"+s.id}>#{faNum(s.id)} · {s.title || s.signature || "امضای نامشخص"}</Link>{s.category && <small>{s.category}</small>}</td>
        <td>{faNum(s.severity)}</td><td><bdi>{s.src_ip||"—"} → {s.dest_ip||"—"}</bdi></td><td>{kind==="GROUP"?s.proto||"—":faNum(s.group_count)}</td>
        <td>{faNum(s.occurrences)}{kind==="GROUP"?" / "+faNum(s.distinct_flows):""}</td><td>{stamp(s.first_seen)}<small>{stamp(s.last_seen)}</small></td>
        <td>{label(s.status)}</td><td>{label(s.ai_status || "NONE")}</td></tr>)}</tbody></table></div>
        <Pager page={page} total={list.data.total} size={size} onPage={n=>setFilter("page", String(n))}/></> :
        <EmptyState title={kind==="GROUP"?"گروهی یافت نشد":"رخدادی یافت نشد"} hint="حالت پردازش، بازهٔ زمانی و فیلترها را بررسی کنید." />)}
    </Card></div>;
}

export default function EventIntelligence() {
  const { sid } = useParams();
  return sid ? <SubjectDetail key={sid} id={sid}/> : <Workspace/>;
}
