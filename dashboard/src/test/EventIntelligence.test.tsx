import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, expect, it, vi } from "vitest";
import EventIntelligence from "../pages/EventIntelligence";
import { api } from "../lib/api";
import { base, route } from "../lib/intelligence";
import type { Detail, Member, Subject, Summary } from "../lib/intelligence";

vi.mock("../lib/api", () => ({api:{get:vi.fn(),put:vi.fn(),post:vi.fn()}}));
const get=vi.mocked(api.get), put=vi.mocked(api.put), post=vi.mocked(api.post);
const empty={items:[],total:0,limit:25,offset:0};
const counts={observed:7,admissions:3,estimated_jobs_avoided:4};
const summary:Summary={mode:"shadow",version:1,auto_enabled:false,worker_enabled:true,model:"fixture",queue_capacity:200,
  raw_alerts:7,groups:2,grouped_alerts:7,active_incidents:1,awaiting_groups:0,completed_group_analyses:0,
  exact_duplicates:2,estimated_repetitive_ratio:5/7,estimates:{shadow:counts,enforced:{observed:0,admissions:0,estimated_jobs_avoided:0}},
  policy:{window_seconds:900,late_grace_seconds:120,max_samples:10,max_severity:2,cooldown_seconds:1800,thresholds:[10,50,100],
    escalation_override:true,correlation_enabled:true,flow_signatures:[],host_signatures:[]}};
const group:Subject={id:1,kind:"GROUP",signature:"Fixture TLS",signature_id:4242,category:"Fixture",proto:"TCP",severity:1,
  status:"OPEN",occurrences:6,distinct_flows:6,first_seen:1800000000,last_seen:1800000010,revision:1,revision_reason:"first",
  src_ip:"192.0.2.1",dest_ip:"198.51.100.2",ai_status:null};
const member:Member={alert_id:22,event_id:45,observed:1800000000,severity:1,signature:"Fixture TLS",action:"allowed",src_ip:group.src_ip,dest_ip:group.dest_ip};
const incident:Detail={...group,kind:"INCIDENT",id:2,title:"Fixture incident",state_version:3,reopen_count:0,
  description:"repeated_signature",rule:{rule_id:"critical-repeat",version:1,kind:"threshold",minimum:5,window_seconds:900},
  evidence:{samples:[member],first_alert:22,latest_alert:22,peak_alert:22,direction:null,sensor:null,ingress:null},
  latest_analysis:null,last_decision:{mode:"shadow",reason:"first",outcome:"would_admit",hits:1,revision:1,last_at:1800000010,next_eligible:1800001810}};

function mount(path=route) {
  return render(<MemoryRouter initialEntries={[path]} future={{v7_startTransition:true,v7_relativeSplatPath:true}}>
    <Routes><Route path={route+"/:sid?"} element={<EventIntelligence/>}/></Routes></MemoryRouter>);
}
beforeEach(()=>{
  vi.resetAllMocks();
  get.mockImplementation(async path=>{
    if(path.endsWith("/summary")) return summary;
    if(path.endsWith("/subjects/2")) return incident;
    if(path.includes("/history?section=members")) return {...empty,items:[member],total:1};
    if(path.includes("/history?section=related")) return {...empty,items:[{id:1,signature:"Fixture TLS",reason:"repeated_signature",added_at:1800000010,alert_id:22}],total:1};
    if(path.includes("/history?section=lifecycle")) return {...empty,items:[{id:1,status:"OPEN",at:1800000010,actor:"correlation",reason:"repeated_signature",alert_id:22}],total:1};
    if(path.endsWith("/alerts/22")) return {id:22,event_id:45,raw_json:'{"alert":{"signature":"<script>quoted evidence</script>"}}'};
    if(path.includes("kind=GROUP") && !path.includes("severity=3")) return {...empty,items:[group],total:1};
    if(path.includes("kind=INCIDENT")) return {...empty,items:[incident],total:1};
    return empty;
  });
});

it("shows measured counts, independent estimates and both subject lists without writes",async()=>{
  mount();
  expect(await screen.findByRole("link",{name:/Fixture TLS/})).toHaveAttribute("href",route+"/1");
  expect(screen.getByText("تخمین درخواست کمتر",{exact:false})).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button",{name:"رخدادهای هم‌بسته"}));
  expect(await screen.findByRole("link",{name:/Fixture incident/})).toHaveAttribute("href",route+"/2");
  expect(post).not.toHaveBeenCalled(); expect(put).not.toHaveBeenCalled();
});

it("applies typed search, severity, endpoints, time, AI and lifecycle filters",async()=>{
  mount(); await screen.findByText(/Fixture TLS/);
  for(const [field,value] of [["جست‌وجو","Fixture"],["شدت","3"],["مبدأ","192.0.2.1"],["مقصد","198.51.100.2"],
      ["وضعیت","ARCHIVED"],["تحلیل","NONE"],["بازهٔ زمانی","24"]]){
    fireEvent.change(screen.getByLabelText(field,{exact:true}),{target:{value}});
  }
  fireEvent.click(screen.getByRole("button",{name:"اعمال فیلترها"}));
  expect(await screen.findByText("گروهی یافت نشد")).toBeInTheDocument();
  const url=new URL([...get.mock.calls].reverse().find(([path])=>path.includes("severity=3"))![0],"http://fixture");
  expect(Object.fromEntries(url.searchParams)).toMatchObject({q:"Fixture",severity:"3",src_ip:"192.0.2.1",dest_ip:"198.51.100.2",status:"ARCHIVED",ai:"NONE",kind:"GROUP",limit:"25"});
  expect(url.searchParams.get("hours")).toBe("24");
});

it("requires an explicit mode confirmation and preserves the independent auto setting",async()=>{
  mount();
  const select=await screen.findByLabelText("حالت پردازش");
  fireEvent.change(select,{target:{value:"enforced"}});
  fireEvent.click(screen.getByRole("button",{name:"ثبت تغییر سیاست"}));
  const dialog=screen.getByRole("dialog");
  expect(put).not.toHaveBeenCalled();
  fireEvent.click(within(dialog).getByRole("button",{name:"ثبت سیاست"}));
  await waitFor(()=>expect(put).toHaveBeenCalledWith(base+"/config",{mode:"enforced",expected_version:1,policy:summary.policy}));
  expect(post).not.toHaveBeenCalled();
});

it("links raw EVE, provenance and lifecycle evidence from the incident",async()=>{
  mount(route+"/2");
  await screen.findByText("مدیریت رخداد");
  fireEvent.click(screen.getByRole("button",{name:/نخستین شاهد/}));
  const dialog=await screen.findByRole("dialog");
  expect(await within(dialog).findByText(/<script>quoted evidence/)).toBeInTheDocument();
  expect(dialog.querySelector("script")).toBeNull();
  fireEvent.click(within(dialog).getByRole("button",{name:"بستن پنجره"}));
  fireEvent.click(screen.getByRole("button",{name:"روابط"}));
  expect(await screen.findByRole("link",{name:"Fixture TLS"})).toHaveAttribute("href",route+"/1");
  fireEvent.click(screen.getByRole("button",{name:"چرخهٔ رخداد"}));
  expect(await screen.findByText(/correlation/)).toBeInTheDocument();
  expect(post).not.toHaveBeenCalled();
});

it("sends the displayed incident version and a reason, and surfaces a stale transition",async()=>{
  post.mockRejectedValueOnce(Error("وضعیت رخداد هم‌زمان تغییر کرده است"));
  mount(route+"/2"); await screen.findByText("مدیریت رخداد");
  const submit=screen.getByRole("button",{name:"ثبت وضعیت"});
  expect(submit).toBeDisabled();
  fireEvent.change(screen.getByLabelText("وضعیت جدید"),{target:{value:"ACKNOWLEDGED"}});
  fireEvent.change(screen.getByLabelText("دلیل تغییر"),{target:{value:"بازبینی شد"}});
  fireEvent.click(submit);
  expect(await screen.findByRole("alert")).toHaveTextContent("هم‌زمان");
  expect(post).toHaveBeenCalledWith(base+"/incidents/2/transition",{status:"ACKNOWLEDGED",expected_version:3,reason:"بازبینی شد"});
});

it("retries explicit manual investigations with the same idempotency key",async()=>{
  post.mockRejectedValueOnce(Error("ارتباط قطع شد")).mockResolvedValueOnce({job_id:9});
  mount(route+"/2");
  const button=await screen.findByRole("button",{name:"ثبت بررسی هوشمند"});
  fireEvent.click(button); await screen.findByRole("alert");
  fireEvent.click(button); expect(await screen.findByRole("status")).toHaveTextContent("درخواست شمارهٔ");
  expect(post.mock.calls[0]).toEqual(post.mock.calls[1]);
  expect(post.mock.calls[0][1]).toMatchObject({investigation:true,request_key:expect.any(String)});
});

it("ignores obsolete requests, renders fresh empty pages and exposes read failures",async()=>{
  let resolve!: (v:unknown)=>void;
  const original=get.getMockImplementation()!;
  get.mockImplementation((path,opt)=>path.includes("kind=GROUP") ? new Promise(r=>{resolve=r;}) :
    path.includes("kind=INCIDENT") ? Promise.reject(Error("خطای خواندن رخداد")) : original(path,opt));
  const view=mount();
  expect(view.container.querySelector(".skeleton")).toBeTruthy();
  fireEvent.click(screen.getByRole("button",{name:"رخدادهای هم‌بسته"}));
  expect(await screen.findByText("خطای خواندن رخداد")).toBeInTheDocument();
  const signal=get.mock.calls.find(([p])=>p.includes("kind=GROUP"))![1]!.signal;
  expect(signal?.aborted).toBe(true);
  await act(async()=>resolve({...empty,total:1,items:[group]}));
  expect(screen.queryByText(/Fixture TLS/)).toBeNull();
});
