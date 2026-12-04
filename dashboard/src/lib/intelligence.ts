import { useCallback, useState } from "react";
import { api } from "./api";
import { fmtTimestamp } from "./format";
import { usePolling } from "./polling";
import { unixSecondsMillis } from "./timestamps";
import type { Anomaly } from "./endpointIntelligence";

export const base = "/api/admin/v1/intelligence";
export const route = "/dashboard/intelligence";
export type Kind = "GROUP" | "INCIDENT";
export type Mode = "disabled" | "shadow" | "enforced";
export interface Page<T> { items: T[]; total: number; offset: number; limit: number }
interface Policy {
  window_seconds: number; late_grace_seconds: number; max_samples: number; max_severity: number;
  cooldown_seconds: number; thresholds: number[]; escalation_override: boolean; correlation_enabled: boolean;
  flow_signatures: number[]; host_signatures: number[];
}
export interface Summary {
  mode: Mode; version: number; policy: Policy; auto_enabled: boolean; worker_enabled: boolean; model: string;
  queue_capacity: number; raw_alerts: number; groups: number; grouped_alerts: number; active_incidents: number;
  awaiting_groups: number; completed_group_analyses: number; exact_duplicates: number; estimated_repetitive_ratio: number | null;
  estimates: Record<"shadow" | "enforced", { observed: number; admissions: number; estimated_jobs_avoided: number }>;
}
export interface Subject {
  id: number; kind: Kind; status: string; severity: number | null; occurrences: number; first_seen: number | null;
  last_seen: number | null; src_ip: string | null; dest_ip: string | null; revision: number; revision_reason: string;
  title?: string; signature?: string | null; signature_id?: number | null; category?: string | null; proto?: string | null;
  distinct_flows?: number; group_count?: number; ai_status?: string | null;
}
export interface Member {
  alert_id: number; event_id: number; observed: number | null; severity: number | null; signature: string | null;
  action: string | null; src_ip: string | null; dest_ip: string | null; reason?: string; escalated?: number;
}
export interface Decision { mode: Mode; revision: number; reason: string; outcome: string; hits: number; last_at: number; next_eligible: number | null }
export interface Diagnosis {
  summary: string; observed_facts: string[]; hypotheses: string[]; alternative_hypotheses: string[];
  severity_assessment: string; confidence: string; evidence_alert_ids: number[]; investigation_steps: string[];
  suggested_remediation: string[]; missing_information: string[]; change_since_previous: string;
}
export interface Analysis {
  id: number; model: string | null; completed_at: number | null; result: Diagnosis | null;
  revision: number; status: string; reason: string; error: string | null; attempts: number; next_retry: number;
  investigation_id: number | null; fingerprint: string; prompt_version: string;
}
export interface Related { id: number; title?: string; signature?: string; reason: string; added_at: number; alert_id: number }
export interface Transition { id: number; status: string; reason: string; actor: string; at: number; alert_id: number | null }
export interface Detail extends Subject {
  endpoint?: { agent_id: string; family: string; anomalies: Anomaly[] };
  rule?: {rule_id: string; version: number; kind: string; minimum: number; window_seconds: number}; description?: string;
  policy_id?: string; policy_version?: number; state_version?: number; reopen_count?: number; distinct_pairs?: number; escalations?: number; scope?: string;
  window_start?: number; window_end?: number; timely?: number; last_decision: Decision | null;
  latest_analysis: Pick<Analysis, "id" | "result" | "model" | "completed_at"> | null;
  evidence: { samples: Member[]; first_alert: number | null; peak_alert: number | null; latest_alert: number | null;
              direction: string | null; sensor: string | null; ingress: string | null };
}

const words: Record<string, string> = {
  disabled: "خاموش", shadow: "سایه", enforced: "اعمال سیاست", OPEN: "باز", ESCALATED: "تشدیدشده",
  ARCHIVED: "بایگانی", ACKNOWLEDGED: "تأیید دریافت", RECOVERED: "بازیابی‌شده", CLOSED: "بسته",
  NONE: "بدون تحلیل", PENDING: "در صف", PROCESSING: "در حال تحلیل", DEFERRED: "تلاش مجدد", FAILED: "ناموفق", COMPLETED: "تکمیل‌شده",
  first: "نخستین مشاهده", evidence: "شاهد تازه", threshold: "عبور از آستانه", escalation: "افزایش شدت",
  unchanged: "شواهد تکراری", cooldown: "وقفهٔ تحلیل", admitted: "پذیرفته شد", would_admit: "پذیرش فرضی",
  automatic_off: "تحلیل خودکار خاموش", late_evidence: "شاهد دیررس یا زمان نامطمئن", below_severity: "زیر حد اولویت",
  insufficient_identity: "هویت ناکافی", queue_full: "ظرفیت صف پر است", recovery: "بازیابی",
  sustained_endpoint_evidence: "شواهد پایدار عامل", metric_recovered: "بازیابی اندازه‌گیری‌شده", metric_recurrence: "تکرار ناهنجاری",
  closure: "بسته‌شدن", reopened: "بازگشایی", manual: "درخواست مدیر", investigation: "بررسی مدیر",
  repeated_signature: "تکرار امضای واجد شرط", distinct_signatures: "امضاهای متفاوت میان همان دو میزبان",
  ordered_signatures: "توالی امضاهای پیکربندی‌شده", distinct_escalated_groups: "تشدید چند گروه مستقل",
  recovery_signature: "شاهد بازیابی تعریف‌شده", new_matching_evidence: "شاهد منطبق پس از بازیابی",
  host: "میزبان", flow: "جریان", pair: "جفت ارتباط", isolated: "شاهد مستقل", sequence: "توالی", cooccurrence: "هم‌وقوعی",
  unknown: "نامشخص", low: "کم", medium: "متوسط", high: "زیاد",
};
export const label = (key: string | null | undefined) => key ? words[key] ?? key : "—";
export function stamp(epoch: number | null | undefined) {
  const millis = unixSecondsMillis(epoch);
  return millis == null ? "—" : fmtTimestamp(millis);
}
export const failure = (err: unknown) => err instanceof Error ? err.message : "دریافت اطلاعات ناموفق بود";

export function useIntelRead<T>(path: string | null, refresh: number, live = true) {
  const [view, set] = useState<{ path: string; data?: T; error?: string }>();
  const load = useCallback(async (signal: AbortSignal) => {
    if (!path) return;
    try {
      const data = await api.get<T>(base + path, { signal });
      if (!signal.aborted) set({ path, data });
    } catch (err) {
      if (!signal.aborted) set(old => ({ path, data: old?.path === path ? old.data : undefined, error: failure(err) }));
    }
  }, [path]);
  usePolling(load, 15000, live && !!path, refresh);
  return view?.path === path ? view : undefined;
}

/** getRandomValues is also available on a private LAN dashboard served over HTTP. */
export function requestKey(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 15) | 64;
  bytes[8] = (bytes[8] & 63) | 128;
  const hex = Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
  return [hex.slice(0,8),hex.slice(8,12),hex.slice(12,16),hex.slice(16,20),hex.slice(20)].join("-");
}
