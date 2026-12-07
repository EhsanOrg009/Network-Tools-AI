import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useSearchParams } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";
import EndpointAnalysis from "../components/EndpointAnalysis";
import AgentDetail from "../pages/AgentDetail";
import AIActions from "../pages/AIActions";
import { api, ApiError } from "../lib/api";

vi.mock("../lib/api", async (original) => ({
  ...await original<typeof import("../lib/api")>(), api: { get: vi.fn(), post: vi.fn() },
}));
afterEach(() => { vi.resetAllMocks(); vi.useRealTimers(); });

const jobId = "epa_deadbeefdeadbeefdeadbeefdeadbeef";
const agentId = "agt_fixture";
const job = {
  id: jobId, agent_id: agentId, start_epoch: 1746000000, end_epoch: 1746003600, created_at: 1746003600,
  status: "PENDING", attempts: 0, model: null, prompt_version: "endpoint-health-v1",
};
const final = {
  ...job, status: "COMPLETED", report: {
    health: "warning", summary: "CPU peak at the start of the range.", findings: [], correlations: [], recommendations: [],
  },
  evidence: {
    evidence: [{ ref: "metric:1", type: "metric", maximum: 95 }],
    security_scope: "Available data covers resource telemetry.", limitations: ["Partial historical coverage."],
    omitted_evidence_rows: 1, quality: { absent_metrics: [], raw_read_caps: [], resource_caps: [] },
  },
};

function wrap(element: React.ReactNode) {
  return render(<MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>{element}</MemoryRouter>);
}

function AnalysisFromUrl() {
  const [query] = useSearchParams();
  return <EndpointAnalysis agentId={agentId} status="stale" analysisId={query.get("analysis")} />;
}

it("submits a period, polls the background job, and reads the original evidence", async () => {
  vi.useFakeTimers();
  let response = { ...job, status: "COLLECTING" };
  vi.mocked(api.get).mockImplementation(async path => {
    if (path.includes("/anomalies?")) return { items: [], has_more: false };
    if (path.endsWith(jobId)) return response;
    return { items: [], mode: "disabled", worker_enabled: true, has_more: false };
  });
  vi.mocked(api.post).mockResolvedValue({ id: jobId });
  wrap(<AnalysisFromUrl />);
  await act(async () => {});
  expect(screen.getByText("بدون ضربان")).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("بازهٔ تحلیل"), { target: { value: "720" } });
  await act(async () => { fireEvent.click(screen.getByRole("button", { name: "شروع تحلیل" })); });
  expect(api.post).toHaveBeenCalledWith(`/api/admin/v1/agents/${agentId}/analyses`,
    { request_key: expect.any(String), hours: 720 }, { signal: expect.any(AbortSignal) });
  expect(screen.getAllByText(/جمع‌آوری شواهد/)).toHaveLength(2);
  response = final;
  await act(async () => { await vi.advanceTimersByTimeAsync(3100); });
  expect(screen.getByText("CPU peak at the start of the range.")).toBeInTheDocument();
  expect(screen.getByText("Partial historical coverage.")).toBeInTheDocument();
  expect(screen.getByText("metric:1")).toBeInTheDocument();
});

it("renders a failed analysis and preserves an authorization error from another request", async () => {
  vi.mocked(api.get).mockImplementation(async path => {
    if (path.includes("/anomalies?")) throw new ApiError(403, "دسترسی کافی نیست");
    if (path.endsWith(jobId)) return { ...job, status: "FAILED", error: "Model is unavailable." };
    return { items: [job], mode: "shadow", worker_enabled: false, has_more: false };
  });
  wrap(<EndpointAnalysis agentId={agentId} status="active" analysisId={jobId} />);
  expect(await screen.findByText("Model is unavailable.")).toBeInTheDocument();
  expect(await screen.findByText("دسترسی کافی نیست")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "شروع تحلیل" })).toBeDisabled();
  expect(screen.getByText("کارگر تحلیل هوش مصنوعی فعال نیست.")).toBeInTheDocument();
  expect(screen.getByText(/حالت پذیرش خودکار.*سایه/)).toBeInTheDocument();
});

it("opens analysis from the Agent header, validates custom dates and opens a previous report", async () => {
  vi.mocked(api.get).mockImplementation(async path => {
    if (path.includes("?inventory=true")) return { agent: { id: agentId, hostname: "qa-endpoint", status: "active" } };
    if (path.includes("/anomalies?")) return { items: [], has_more: false };
    if (path.endsWith(jobId)) return final;
    return { items: [{ ...job, status: "COMPLETED", health: "warning", first_finding: "CPU peak" }],
      mode: "disabled", worker_enabled: true, has_more: false };
  });
  vi.mocked(api.post).mockImplementation(() => new Promise(() => {}));
  render(<MemoryRouter initialEntries={[`/dashboard/agents/${agentId}`]} future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
    <Routes><Route path="/dashboard/agents/:agentId" element={<AgentDetail />} /></Routes>
  </MemoryRouter>);
  const link = await screen.findByRole("link", { name: "Analyze Endpoint" });
  expect(api.get).not.toHaveBeenCalledWith(expect.stringMatching(/\/analyses/), expect.anything());
  fireEvent.click(link);
  const history = await screen.findByRole("table", { name: "تحلیل‌های قبلی" });
  expect(history).toHaveTextContent("CPU peak");
  fireEvent.click(within(history).getByRole("link", { name: "مشاهدهٔ گزارش" }));
  expect(await screen.findByText("CPU peak at the start of the range.")).toBeInTheDocument();
  const period = screen.getByLabelText("بازهٔ تحلیل");
  expect(within(period).getAllByRole("option").map(option => (option as HTMLOptionElement).value))
    .toEqual(["1", "24", "168", "720", "custom"]);
  fireEvent.change(period, { target: { value: "custom" } });
  const from = "2025-11-03T10:00", to = "2025-11-03T10:15";
  fireEvent.change(screen.getByLabelText("شروع، زمان دستگاه"), { target: { value: to } });
  fireEvent.change(screen.getByLabelText("پایان، زمان دستگاه"), { target: { value: from } });
  const submit = screen.getByRole("button", { name: "شروع تحلیل" });
  fireEvent.click(submit);
  expect(screen.getByRole("alert")).toHaveTextContent("یک بازهٔ گذشته");
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.change(screen.getByLabelText("شروع، زمان دستگاه"), { target: { value: from } });
  fireEvent.change(screen.getByLabelText("پایان، زمان دستگاه"), { target: { value: to } });
  fireEvent.submit(submit.closest("form")!);
  fireEvent.submit(submit.closest("form")!);
  expect(api.post).toHaveBeenCalledTimes(1);
  expect(api.post).toHaveBeenCalledWith(`/api/admin/v1/agents/${agentId}/analyses`,
    { request_key: expect.any(String), start_epoch: Date.parse(from) / 1000, end_epoch: Date.parse(to) / 1000 },
    { signal: expect.any(AbortSignal) });
  expect(screen.getByRole("button", { name: "در حال ثبت درخواست…" })).toBeDisabled();
});

it("shows source-linked manual recommendations and applies admin decisions to the filtered list", async () => {
  let status = "OBSERVED";
  vi.mocked(api.get).mockImplementation(async path => {
    if (path.includes("offset=25")) return { items: [], has_more: false };
    return { has_more: true, items: [{
      action_id: "action-one", kind: "endpoint_recommendation", status, rationale: "Repeated high CPU",
      target: { agent_id: agentId, analysis_id: jobId, incident_id: 42, title: "Review workload", priority: "warning",
                suggested_action: "Review the workload schedule", impact: "May identify contention",
                confidence: "high", evidence: ["metric:1"], execution: "manual" },
    }] };
  });
  vi.mocked(api.post).mockImplementation(async () => { status = "APPROVED"; return {}; });
  wrap(<AIActions />);
  expect(await screen.findByText("Review workload")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "عامل و گزارش منبع" })).toHaveAttribute(
    "href", `/dashboard/agents/${agentId}?tab=analysis&analysis=${jobId}`,
  );
  expect(screen.getByText("metric:1")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "صفحهٔ بعد" })).toBeEnabled();
  fireEvent.change(screen.getByLabelText("نوع پیشنهاد"), { target: { value: "endpoint_recommendation" } });
  await waitFor(() => expect(api.get).toHaveBeenLastCalledWith(expect.stringContaining("kind=endpoint_recommendation"),
    { signal: expect.any(AbortSignal) }));
  fireEvent.click(await screen.findByRole("button", { name: "تأیید برای پیگیری دستی" }));
  await waitFor(() => expect(screen.queryByRole("button", { name: "تأیید برای پیگیری دستی" })).toBeNull());
  expect(api.post).toHaveBeenCalledWith("/api/admin/v1/ai-actions/action-one/approve");
});
