import { useRef, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../lib/api";
import { endpointReportRoute } from "../lib/endpointIntelligence";
import { AnomalyList } from "./EndpointAnalysis";
import { faNum } from "../lib/format";
import { base, failure, label, requestKey, route, stamp, useIntelRead } from "../lib/intelligence";
import type { Analysis, Decision, Detail, Diagnosis, Member, Page, Related, Transition } from "../lib/intelligence";
import { Card, Dialog, EmptyState, ErrorState, Pager, SkeletonRows } from "./ui";

const tabs = { members: "تاریخچهٔ شواهد", related: "روابط", decisions: "تصمیم‌های تحلیل", analyses: "تحلیل‌های قبلی", lifecycle: "چرخهٔ رخداد" };
type Section = keyof typeof tabs;
type Entry = Member | Related | Analysis | Decision | Transition;
const actions: Record<string,string[]> = { OPEN:["ACKNOWLEDGED","RECOVERED","CLOSED"], ACKNOWLEDGED:["RECOVERED","CLOSED"], RECOVERED:["OPEN","CLOSED"], CLOSED:["OPEN"] };

function Report({ result, show }: { result: Diagnosis; show: (id: number) => void }) {
  return <div><p>{result.summary}</p><p>اطمینان مدل · {label(result.confidence)} · {result.severity_assessment}</p>
    {([["مشاهدات", result.observed_facts], ["فرضیه‌ها", result.hypotheses], ["توضیح‌های جایگزین", result.alternative_hypotheses],
      ["گام‌های بررسی",result.investigation_steps], ["پیشنهاد اصلاحی",result.suggested_remediation], ["اطلاعات مفقود",result.missing_information]] as const)
      .map(([name,items]) => items.length ? <div key={name}><b>{name}</b><ul>{items.map((s,i)=><li key={i}>{s}</li>)}</ul></div> : null)}
    <p>تغییر نسبت به تحلیل قبلی · {result.change_since_previous}</p>
    <div className="row wrap">شواهد استنادی {result.evidence_alert_ids.map(a=><button className="btn sm" key={a} onClick={()=>show(a)}>#{faNum(a)}</button>)}</div></div>;
}

function Gate({ decision: d }: { decision: Decision }) {
  return <div><b>{label(d.outcome)}</b> · {label(d.reason)} · {label(d.mode)} · نسخه {faNum(d.revision)} · {faNum(d.hits)} بار
    <small>آخرین تصمیم {stamp(d.last_at)} · پایان وقفه {stamp(d.next_eligible)}</small></div>;
}

function History({ row, show }: { row: Entry; show: (id: number) => void }) {
  if ("outcome" in row) return <Gate decision={row}/>;
  if ("attempts" in row) return <><b>تحلیل #{faNum(row.id)} · {label(row.status)}</b> · {label(row.reason)} · نسخه {faNum(row.revision)}
    <small>مدل {row.model||"—"} · {stamp(row.completed_at)} · تلاش {faNum(row.attempts)} · {row.prompt_version}</small>
    {row.error && <p>{row.error} {row.status==="DEFERRED" && stamp(row.next_retry)}</p>}
    {row.investigation_id && <Link to="/dashboard/investigations">بررسی هوشمند #{faNum(row.investigation_id)}</Link>}
    {row.result && <Report result={row.result} show={show}/>}</>;
  if ("actor" in row) return <>{label(row.status)} · {row.actor} · {stamp(row.at)}<p>{label(row.reason)}</p>
    {row.alert_id && <button className="btn sm" onClick={()=>show(row.alert_id!)}>شاهد #{faNum(row.alert_id)}</button>}</>;
  if ("added_at" in row) return <><Link to={route+"/"+row.id}>{row.title || row.signature || "#"+faNum(row.id)}</Link>
    <p>{label(row.reason)} · {stamp(row.added_at)}</p><button className="btn sm" onClick={()=>show(row.alert_id)}>شاهد پیوند #{faNum(row.alert_id)}</button></>;
  return <><button className="btn sm" onClick={()=>show(row.alert_id)}>هشدار #{faNum(row.alert_id)}</button> {row.signature||"—"} · شدت {faNum(row.severity)}
    <small>{stamp(row.observed)} · <bdi>{row.src_ip||"—"} → {row.dest_ip||"—"}</bdi> · {row.action||"—"}
    {row.escalated ? " · افزایش شدت" : ""}{row.reason && " · "+label(row.reason)}</small></>;
}

function Raw({ id, close }: { id: number; close: () => void }) {
  const result = useIntelRead<{raw_json: string; event_id:number}>("/alerts/"+id, 0, false);
  return <Dialog wide title={"شاهد اصلی · هشدار "+faNum(id)} onClose={close}>
    {result?.error && <ErrorState message={result.error}/>}
    {result?.data ? <><p>رویداد #{faNum(result.data.event_id)}</p><pre className="intel-raw">{result.data.raw_json}</pre></> : !result?.error && <SkeletonRows rows={2}/>}
  </Dialog>;
}

export default function SubjectDetail({ id }: { id: string }) {
  const [refresh, bump] = useState(0);
  const [section, setSection] = useState<Section>("members");
  const [page, setPage] = useState(0);
  const [raw, show] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const lock = useRef(false);
  const requestKeys = useRef(new Map<string,string>());
  const [message, notify] = useState("");
  const [err, setErr] = useState("");
  const [reason, setReason] = useState("");
  const [target, setTarget] = useState("");
  const detail = useIntelRead<Detail>("/subjects/"+id, refresh);
  const data = detail?.data;
  const size = 20;
  const history = useIntelRead<Page<Entry>>(data ? "/subjects/"+id+"/history?section="+section+"&limit="+size+"&offset="+(page*size) : null, refresh);
  const operate = async (operation: "manual" | "investigation" | "state") => {
    if (lock.current || !data) return;
    lock.current=true; setBusy(true); setErr(""); notify("");
    try {
      if (operation==="state") {
        await api.post(base+"/incidents/"+id+"/transition", {status:target, expected_version:data.state_version, reason:reason.trim()});
        setReason(""); setTarget(""); notify("تغییر وضعیت ثبت شد.");
      } else {
        const key = requestKeys.current.get(operation) || requestKey();
        requestKeys.current.set(operation,key);
        const result = await api.post<{job_id:number}>(base+"/subjects/"+id+"/analyze", {request_key:key, investigation:operation==="investigation"});
        requestKeys.current.delete(operation);
        notify("درخواست شمارهٔ "+faNum(result.job_id)+" ثبت شد."); setSection("analyses"); setPage(0);
      }
    } catch (error) { setErr(failure(error)); }
    finally { bump(n=>n+1); lock.current=false; setBusy(false); }
  };
  return <div className="intel"><Link to={route+(data?.kind==="INCIDENT"?"?kind=INCIDENT":"")}>بازگشت به فهرست گروه‌ها و رخدادها</Link>
    {detail?.error && <ErrorState message={detail.error} onRetry={()=>bump(n=>n+1)}/>}
    {!detail && <SkeletonRows rows={4}/>}
    {data && <><Card title={data.title || data.signature || "گروه هشدار"} extra={<span className="badge badge-accent">{label(data.status)}</span>}>
      <dl>{Object.entries({
        "شناسه":faNum(data.id), "شدت":faNum(data.severity),"تعداد مشاهدات":faNum(data.occurrences),
        "مبدأ":data.src_ip, "مقصد":data.dest_ip, "اولین مشاهده":stamp(data.first_seen), "آخرین مشاهده":stamp(data.last_seen),
        ...(data.kind==="GROUP"?{"سیاست هویت":label(data.scope)+" · "+data.policy_id+" @ "+faNum(data.policy_version),"امضا":faNum(data.signature_id),"دسته":data.category,"پروتکل":data.proto,
          "جریان‌های متمایز":faNum(data.distinct_flows),"ارتباط‌های متمایز":faNum(data.distinct_pairs),"افزایش شدت":faNum(data.escalations),
          "حسگر / رابط":[data.evidence.sensor,data.evidence.ingress].filter(Boolean).join(" / "),"جهت":data.evidence.direction,
          "پنجره":stamp(data.window_start)+" تا "+stamp(data.window_end)}:{"قاعده":data.rule?.rule_id+" @ "+data.rule?.version,
          "دلیل هم‌بستگی":label(data.description),"تعداد بازگشایی":faNum(data.reopen_count)}),
        "نسخهٔ شواهد":faNum(data.revision),
      }).map(([k,v])=><div key={k}><dt>{k}</dt><dd><bdi>{v||"—"}</bdi></dd></div>)}</dl>
      {data.kind==="GROUP" && data.timely===0 && <p>{label("late_evidence")}</p>}
      <div className="row wrap">{(["first_alert","peak_alert","latest_alert"] as const).map((f,i) => data.evidence[f] &&
        <button className="btn sm" key={f} onClick={()=>show(data.evidence[f])}>{["نخستین شاهد","شدیدترین شاهد","جدیدترین شاهد"][i]} #{faNum(data.evidence[f])}</button>)}</div>
      <details><summary>نمونه‌های نماینده ({faNum(data.evidence.samples.length)})</summary>
        {data.evidence.samples.map(m=><article key={m.alert_id}><History row={m} show={show}/></article>)}</details></Card>
    {data.endpoint && <Card title="ناهنجاری‌های عامل">
      <AnomalyList items={data.endpoint.anomalies} />
      <Link to={endpointReportRoute(data.endpoint.agent_id)}>تحلیل سلامت و تاریخچهٔ عامل</Link>
    </Card>}
    {!data.endpoint && <Card title="تحلیل و تصمیم پذیرش">
      {data.last_decision && <Gate decision={data.last_decision}/>}
      {data.latest_analysis?.result ? <details><summary>آخرین تحلیل · {data.latest_analysis.model} · {stamp(data.latest_analysis.completed_at)}</summary>
        <Report result={data.latest_analysis.result} show={show}/></details> : <p className="muted small">تحلیل تکمیل‌شده‌ای ثبت نشده است.</p>}
      <div className="intel-actions"><button className="btn sm" disabled={busy} onClick={()=>operate("manual")}>درخواست تحلیل</button>
      <button className="btn sm" disabled={busy} onClick={()=>operate("investigation")}>ثبت بررسی هوشمند</button></div>
    </Card>}
    {data.kind==="INCIDENT" && <Card title="مدیریت رخداد"><form className="intel-actions" onSubmit={e=>{e.preventDefault(); void operate("state");}}>
      <label>وضعیت جدید<select value={target} onChange={e=>setTarget(e.target.value)}><option value="">انتخاب کنید</option>
        {(actions[data.status]||[]).map(v=><option value={v} key={v}>{label(v)}</option>)}</select></label>
      <label>دلیل تغییر<input required className="input" maxLength={400} value={reason} onChange={e=>setReason(e.target.value)}/></label>
      <button type="submit" className="btn sm" disabled={busy || !reason.trim() || !actions[data.status]?.includes(target)}>ثبت وضعیت</button></form></Card>}
    {message && <div role="status">{message}</div>}{err && <div role="alert">{err}</div>}
    <Card><div className="tabs">{(Object.keys(tabs) as Section[]).filter(k=>k!=="lifecycle" || data.kind==="INCIDENT").map(k=>
      <button className={"tab "+(k===section?"active":"")} aria-pressed={k===section} key={k} onClick={()=>{setSection(k);setPage(0);}}>{tabs[k]}</button>)}</div>
      {!history && <SkeletonRows rows={3}/>}
      {history?.error && <ErrorState message={history.error} onRetry={()=>bump(n=>n+1)}/>}
      {history?.data && <>{history.data.items.length ? history.data.items.map((row,i)=><article key={i}><History row={row} show={show}/></article>) :
        <EmptyState title="موردی ثبت نشده است" />}<Pager page={page} total={history.data.total} size={size} onPage={setPage}/></>}
    </Card></>}{raw != null && <Raw id={raw} close={()=>show(null)}/>}</div>;
}
