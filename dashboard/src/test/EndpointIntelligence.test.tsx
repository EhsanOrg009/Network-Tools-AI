import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";
import EndpointAnalysis from "../components/EndpointAnalysis";
import AIActions from "../pages/AIActions";
import { api, ApiError } from "../lib/api";

vi.mock("../lib/api", async (original) => ({
  ...await original<typeof import("../lib/api")>(), api: { get: vi.fn(), post: vi.fn() },
}));
afterEach(() => { vi.resetAllMocks(); vi.useRealTimers(); });

const jobId = "epa_deadbeef";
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

it("submits a period, polls the background job, and reads the original evidence", async () => {
  vi.useFakeTimers();
  let response = { ...job, status: "COLLECTING" };
  vi.mocked(api.get).mockImplementation(async path => {
    if (path.includes("/anomalies?")) return { items: [], has_more: false };
    if (path.endsWith(jobId)) return response;
    return { items: [], mode: "disabled", worker_enabled: true, has_more: false };
  });
  vi.mocked(api.post).mockResolvedValue({ id: jobId });
  wrap(<EndpointAnalysis agentId={agentId} status="stale" />);
  await act(async () => {});
  expect(screen.getByText("بدون ضربان")).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("بازهٔ تحلیل"), { target: { value: "720" } });
  await act(async () => { fireEvent.click(screen.getByRole("button", { name: "تحلیل عامل" })); });
  expect(api.post).toHaveBeenCalledWith(`/api/admin/v1/agents/${agentId}/analyses`,
    { request_key: expect.any(String), hours: 720 });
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
  wrap(<EndpointAnalysis agentId={agentId} status="active" initialAnalysis={jobId} />);
  expect(await screen.findByText("Model is unavailable.")).toBeInTheDocument();
  expect(await screen.findByText("دسترسی کافی نیست")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "تحلیل عامل" })).toBeDisabled();
  expect(screen.getByText(/حالت پذیرش خودکار.*سایه/)).toBeInTheDocument();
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
