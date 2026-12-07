import { act, renderHook } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { api, setToken } from "../lib/api";
import { usePolling } from "../lib/polling";

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  localStorage.clear();
});

it("shares an in-flight read and lets one caller abort without cancelling other callers", async () => {
  let finish!: (value: Response) => void;
  const fetcher = vi.fn((_path: string, _options: RequestInit) => new Promise<Response>(resolve => { finish = resolve; }));
  vi.stubGlobal("fetch", fetcher);
  const controller = new AbortController();
  const first = api.get("/fixture/shared", { signal: controller.signal });
  const second = api.get("/fixture/shared");
  await Promise.resolve();
  expect(fetcher).toHaveBeenCalledTimes(1);
  controller.abort();
  await expect(first).rejects.toHaveProperty("name", "AbortError");
  expect(fetcher.mock.calls[0][1].signal?.aborted).toBe(false);
  finish(new Response('{"ok":true}'));
  await expect(second).resolves.toEqual({ ok: true });
});

it("discards the shared fetch when the last caller cancels and keeps credentials isolated", async () => {
  const fetcher = vi.fn((_path: string, options: RequestInit) => {
    if ((options.headers as Record<string, string>).Authorization === "Bearer other") {
      return Promise.resolve(new Response('{"agent":"other"}'));
    }
    return new Promise<Response>(() => {});
  });
  vi.stubGlobal("fetch", fetcher);
  setToken("first");
  const controller = new AbortController();
  const first = api.get("/fixture/credentials", { signal: controller.signal });
  setToken("other");
  const second = api.get("/fixture/credentials");
  await expect(second).resolves.toEqual({ agent: "other" });
  expect(fetcher).toHaveBeenCalledTimes(2);
  controller.abort();
  await expect(first).rejects.toHaveProperty("name", "AbortError");
  expect(fetcher.mock.calls[0][1].signal?.aborted).toBe(true);
});

it("suspends polling while hidden, refreshes on visibility and cleans up on unmount", async () => {
  vi.useFakeTimers();
  let hidden = false;
  vi.spyOn(document, "hidden", "get").mockImplementation(() => hidden);
  const load = vi.fn((_signal: AbortSignal) => Promise.resolve());
  const { unmount } = renderHook(() => usePolling(load, 1000, true, 0));
  await act(async () => {});
  expect(load).toHaveBeenCalledTimes(1);
  hidden = true;
  document.dispatchEvent(new Event("visibilitychange"));
  await act(async () => { await vi.advanceTimersByTimeAsync(5000); });
  expect(load).toHaveBeenCalledTimes(1);
  hidden = false;
  document.dispatchEvent(new Event("visibilitychange"));
  await act(async () => {});
  expect(load).toHaveBeenCalledTimes(2);
  unmount();
  await act(async () => { await vi.advanceTimersByTimeAsync(5000); });
  expect(load).toHaveBeenCalledTimes(2);
});
