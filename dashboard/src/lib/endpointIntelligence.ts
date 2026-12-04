import type { Mode } from "./intelligence";

export interface Anomaly {
  id: number;
  metric_key: string;
  resource_name: string;
  status: "DETECTED" | "ONGOING" | "RECOVERED";
  severity: number;
  reason: string;
  first_at: number;
  last_at: number;
  recovered_at: number | null;
  peak_at: number;
  peak_value: number;
  incident_id: number | null;
}

export interface Recommendation {
  title: string;
  description: string;
  priority: string;
  suggested_action: string;
  impact: string;
  confidence: string;
  evidence: string[];
}

export interface Finding {
  title: string;
  category: string;
  kind: string;
  severity: string;
  description: string;
  evidence: string[];
  start: number;
  end: number;
  confidence: string;
  possible_causes: string[];
  next_steps: string[];
  needs_more_data: boolean;
}

interface Report {
  health: string;
  summary: string;
  findings: Finding[];
  correlations: { evidence: string[]; description: string; uncertainty: string }[];
  recommendations: Recommendation[];
}

export interface AnalysisRow {
  id: string;
  agent_id: string;
  incident_id: number | null;
  origin: "manual" | "automatic";
  start_epoch: number;
  end_epoch: number;
  created_at: number;
  started_at: number | null;
  completed_at: number | null;
  next_attempt: number;
  status: "PENDING" | "COLLECTING" | "PREPARING" | "ANALYZING" | "COMPLETED" | "FAILED";
  attempts: number;
  model: string | null;
  prompt_version: string;
  health: string | null;
  error: string | null;
}

export interface AnalysisDetail extends AnalysisRow {
  report: Report | null;
  usage: { prompt_tokens?: number; completion_tokens?: number } | null;
  evidence: {
    evidence: ({ ref: string; type: string } & Record<string, unknown>)[];
    security_scope: string;
    omitted_evidence_rows: number;
    limitations: string[];
    quality: { absent_metrics: string[]; raw_read_caps: number[]; resource_caps: string[] };
  } | null;
}

export interface AnalysisPage {
  items: (AnalysisRow & { summary?: string | null; first_finding?: string | null })[];
  has_more: boolean;
  mode: Mode;
  worker_enabled: boolean;
  worker_unavailable_reason?: string | null;
}

export const endpointPath = (id: string) => `/api/admin/v1/agents/${encodeURIComponent(id)}`;
export const endpointReportRoute = (agent: string, job?: string) =>
  `/dashboard/agents/${encodeURIComponent(agent)}?tab=analysis${job ? "&analysis=" + encodeURIComponent(job) : ""}`;

export const activeAnalysis = (row: AnalysisRow) => row.status !== "COMPLETED" && row.status !== "FAILED";

export const analysisLabels: Record<string, string> = {
  PENDING: "در صف", COLLECTING: "جمع‌آوری شواهد", PREPARING: "آماده‌سازی تحلیل",
  ANALYZING: "در حال تحلیل مدل", COMPLETED: "تکمیل‌شده", FAILED: "ناموفق",
  DETECTED: "شناسایی‌شده", ONGOING: "در جریان", RECOVERED: "بازیابی‌شده",
  healthy: "سالم", warning: "هشدار", critical: "بحرانی", unknown: "شواهد ناکافی", info: "اطلاع",
  observation: "مشاهده", anomaly: "ناهنجاری", hypothesis: "فرضیه",
  sustained_threshold: "عبور پایدار از آستانه", state_transition: "تغییر وضعیت",
  throughput_above_baseline: "ترافیک بالاتر از خط مبنا", interface_errors_or_drops: "خطا یا افت بسته",
};

export const endpointLabel = (value: string) => analysisLabels[value] ?? value;
