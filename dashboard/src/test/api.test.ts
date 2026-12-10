import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { api, ApiError, getToken, setToken } from "../lib/api";

beforeEach(() => { localStorage.clear(); });
afterEach(() => vi.unstubAllGlobals());

it("clears a rejected stored token and notifies the application", async () => {
  setToken("expired-token");
  const changed = vi.fn();
  window.addEventListener("netagent-auth", changed);
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response('{"detail":"توکن نامعتبر"}', { status: 401 })));
  await expect(api.get("/api/dashboard/v1/healthz")).rejects.toThrow("توکن نامعتبر");
  expect(getToken()).toBe("");
  expect(changed).toHaveBeenCalledTimes(1);
  window.removeEventListener("netagent-auth", changed);
});

it("validates a login candidate without storing it or clearing another session", async () => {
  setToken("existing-session");
  const fetcher = vi.fn().mockResolvedValue(new Response('{"detail":"invalid"}', { status: 401 }));
  vi.stubGlobal("fetch", fetcher);
  await expect(api.get("/api/dashboard/v1/healthz", { token: "candidate" })).rejects.toBeInstanceOf(ApiError);
  expect(getToken()).toBe("existing-session");
  expect(fetcher.mock.calls[0][1].headers.Authorization).toBe("Bearer candidate");
});

it("shows validation messages and rejects non-JSON successful responses", async () => {
  const fetcher = vi.fn().mockResolvedValueOnce(new Response('{"detail":[{"msg":"Invalid IP"}]}', { status: 422 }))
    .mockResolvedValueOnce(new Response("<html>proxy error</html>"));
  vi.stubGlobal("fetch", fetcher);
  await expect(api.post("/api/test", {})).rejects.toThrow("Invalid IP");
  await expect(api.get("/api/test")).rejects.toThrow("JSON");
});

it("shares only in-flight GETs and releases each subscriber independently", async () => {
  let release!: () => void;
  const fetcher = vi.fn((_path, opts) => new Promise<Response>((resolve) => {
    release = () => resolve(new Response('{"status":"current"}'));
    opts.signal.addEventListener("abort", () => { throw Error("remaining subscriber cancelled"); });
  }));
  vi.stubGlobal("fetch", fetcher);
  const one = new AbortController();
  const a = api.get("/api/current", {signal: one.signal});
  const b = api.get("/api/current");
  await Promise.resolve();
  expect(fetcher).toHaveBeenCalledTimes(1);
  one.abort();
  await expect(a).rejects.toHaveProperty("name", "AbortError");
  release();
  await expect(b).resolves.toEqual({status:"current"});
  const next = api.get("/api/current");
  await Promise.resolve();
  expect(fetcher).toHaveBeenCalledTimes(2);
  release();
  await next;
});

it("cancels obsolete reads before dispatch and isolates credentials", async () => {
  const fetcher = vi.fn(async () => new Response('{"ok":true}'));
  vi.stubGlobal("fetch", fetcher);
  const controller = new AbortController();
  const old = api.get("/api/current", {signal:controller.signal});
  controller.abort();
  await expect(old).rejects.toHaveProperty("name", "AbortError");
  expect(fetcher).not.toHaveBeenCalled();
  await Promise.all([api.get("/api/current", {token:"one"}), api.get("/api/current", {token:"two"})]);
  expect(fetcher).toHaveBeenCalledTimes(2);
});
