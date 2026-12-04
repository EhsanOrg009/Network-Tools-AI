import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import ScreenCapture from "../components/ScreenCapture";
import { api } from "../lib/api";

vi.mock("../lib/api", async (original) => ({
  ...await original<typeof import("../lib/api")>(),
  api: { get: vi.fn(), post: vi.fn() },
}));
afterEach(() => vi.unstubAllGlobals());

it("does not start screenshot polling after the requesting component unmounts", async () => {
  vi.clearAllMocks();
  let finish!: (result: unknown) => void;
  vi.mocked(api.post).mockImplementation(() => new Promise((resolve) => { finish = resolve; }));
  const { unmount } = render(<ScreenCapture agentId="agt_test" />);
  fireEvent.click(screen.getByRole("button", { name: "دریافت تصویر صفحه" }));
  unmount();
  await act(async () => { finish({ task_id: "task_test" }); });
  expect(api.get).not.toHaveBeenCalled();
});

it("releases a displayed image URL on unmount", async () => {
  vi.mocked(api.post).mockResolvedValue({ task_id: "task_test" });
  vi.mocked(api.get).mockResolvedValue({ status: "succeeded" });
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: true, blob: async () => new Blob(["test-image"]) }));
  const create = vi.fn().mockReturnValue("blob:test-image");
  const revoke = vi.fn();
  vi.stubGlobal("URL", Object.assign(class extends URL {}, { createObjectURL: create, revokeObjectURL: revoke }));
  const { unmount } = render(<ScreenCapture agentId="agt_test" />);
  fireEvent.click(screen.getByRole("button", { name: "دریافت تصویر صفحه" }));
  await waitFor(() => expect(screen.getByRole("img")).toHaveAttribute("src", "blob:test-image"));
  unmount();
  expect(revoke).toHaveBeenCalledWith("blob:test-image");
});

it("polls compact status, downloads the image once, and cancels requests on navigation", async () => {
  vi.clearAllMocks();
  vi.useFakeTimers();
  try {
    vi.mocked(api.post).mockResolvedValue({ task_id: "task_test" });
    vi.mocked(api.get).mockResolvedValueOnce({ status: "dispatched" }).mockResolvedValue({ status: "succeeded" });
    const fetchImage = vi.fn().mockResolvedValue({ ok: true, blob: async () => new Blob(["image"]) });
    vi.stubGlobal("fetch", fetchImage);
    vi.stubGlobal("URL", Object.assign(class extends URL {}, {
      createObjectURL: vi.fn().mockReturnValue("blob:test"), revokeObjectURL: vi.fn(),
    }));
    const { unmount } = render(<ScreenCapture agentId="agt_test" />);
    const button = screen.getByRole("button", { name: "دریافت تصویر صفحه" });
    await act(async () => { fireEvent.click(button); fireEvent.click(button); });
    expect(api.post).toHaveBeenCalledTimes(1);
    expect(api.get).toHaveBeenCalledWith("/api/admin/v1/tasks/task_test?compact=true", { signal: expect.any(AbortSignal) });
    expect(fetchImage).not.toHaveBeenCalled();
    await act(async () => { await vi.advanceTimersByTimeAsync(1500); });
    expect(screen.getByRole("img")).toHaveAttribute("src", "blob:test");
    await act(async () => { await vi.advanceTimersByTimeAsync(5000); });
    expect(fetchImage).toHaveBeenCalledTimes(1);
    expect(api.get).toHaveBeenCalledTimes(2);
    unmount();
  } finally {
    vi.useRealTimers();
  }
});

it("aborts an in-flight status request and leaves the artifact unread", async () => {
  vi.clearAllMocks();
  vi.mocked(api.post).mockResolvedValue({ task_id: "task_test" });
  vi.mocked(api.get).mockImplementation(() => new Promise(() => {}));
  const fetchImage = vi.fn();
  vi.stubGlobal("fetch", fetchImage);
  const { unmount } = render(<ScreenCapture agentId="agt_test" />);
  fireEvent.click(screen.getByRole("button", { name: "دریافت تصویر صفحه" }));
  await waitFor(() => expect(api.get).toHaveBeenCalled());
  const calls = vi.mocked(api.get).mock.calls;
  const signal = calls[calls.length - 1]?.[1]?.signal;
  unmount();
  expect(signal?.aborted).toBe(true);
  expect(fetchImage).not.toHaveBeenCalled();
});

it("opens the original PNG in a viewport viewer with a native-size option", async () => {
  vi.mocked(api.post).mockResolvedValue({ task_id: "task_test" });
  vi.mocked(api.get).mockResolvedValue({ status: "succeeded" });
  const fetchImage = vi.fn().mockResolvedValue({ ok: true, blob: async () => new Blob(["image"]) });
  vi.stubGlobal("fetch", fetchImage);
  vi.stubGlobal("URL", Object.assign(class extends URL {}, {
    createObjectURL: vi.fn().mockReturnValue("blob:wide"), revokeObjectURL: vi.fn(),
  }));
  const { unmount } = render(<ScreenCapture agentId="agt_test" />);
  fireEvent.click(screen.getByRole("button", { name: "دریافت تصویر صفحه" }));
  fireEvent.click(await screen.findByRole("button", { name: "باز کردن تصویر در نمایشگر بزرگ" }));
  expect(screen.getByRole("dialog")).toHaveClass("screenshot-dialog");
  expect(screen.getByAltText("تصویر بزرگ صفحهٔ عامل")).toHaveAttribute("src", "blob:wide");
  fireEvent.click(screen.getByRole("button", { name: "اندازه اصلی (۱:۱)" }));
  expect(screen.getByAltText("تصویر بزرگ صفحهٔ عامل")).toHaveClass("original-size");
  fireEvent.click(screen.getByRole("button", { name: "بستن پنجره" }));
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(fetchImage).toHaveBeenCalledTimes(1);
  unmount();
});
