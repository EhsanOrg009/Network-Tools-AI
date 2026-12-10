import { fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { api } from "../lib/api";
import { expect, it, vi } from "vitest";
import AgentsPage from "../pages/Agents";
import { ToastProvider } from "../components/toast";

vi.mock("../lib/api", () => ({ api: { get: vi.fn() } }));

it("sorts operating systems as text in both directions", async () => {
  vi.mocked(api.get).mockImplementation(async path => {
    const rows = ["Windows", "Linux"].map(platform => ({
      id: platform, platform, hostname: platform.toLowerCase()+"-host", status: "active", claimed_ips: [],
    }));
    if (path.includes("sort=platform") && path.includes("descending=false")) rows.reverse();
    return { items: rows, total: 2, counts: {active: 2, stale: 0, revoked: 0} };
  });
  const { container } = render(<MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}><ToastProvider><AgentsPage /></ToastProvider></MemoryRouter>);
  await screen.findByText("windows-host");
  fireEvent.click(screen.getByRole("button", { name: "سیستم‌عامل ↕" }));
  await screen.findByText("linux-host");
  expect(container.querySelector("tbody tr")?.textContent).toContain("linux-host");
  fireEvent.click(screen.getByRole("button", { name: "سیستم‌عامل ↕" }));
  await screen.findByText("windows-host");
  expect(container.querySelector("tbody tr")?.textContent).toContain("windows-host");
});
