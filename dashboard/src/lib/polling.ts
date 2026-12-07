import { useEffect } from "react";

/** Poll after the previous read settles, and suspend reads while the page is hidden. */
export function usePolling(load: (signal: AbortSignal) => Promise<void>, interval: number,
  live: boolean, refreshKey: number, immediate = true) {
  useEffect(() => {
    let stopped = false;
    let initial = immediate;
    let active: AbortController | undefined;
    let running = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let delay = interval;

    const schedule = () => {
      if (!stopped && live && !document.hidden) timer = setTimeout(() => void refresh(), delay);
    };
    const refresh = async () => {
      if (stopped || running || document.hidden) return;
      clearTimeout(timer);
      const controller = new AbortController();
      active = controller;
      running = true;
      let failed = false;
      try {
        await load(controller.signal);
      } catch {
        failed = true;
      } finally {
        if (active === controller) {
          running = false;
          initial = false;
          delay = failed ? Math.min(delay * 2, interval * 4) : interval;
          schedule();
        }
      }
    };
    const suspend = () => {
      clearTimeout(timer);
      active?.abort();
      active = undefined;
      running = false;
    };
    const onVisibility = () => {
      if (document.hidden) suspend();
      else if (live || initial) void refresh();
    };

    document.addEventListener("visibilitychange", onVisibility);
    if (initial) void refresh();
    else schedule();
    return () => {
      stopped = true;
      suspend();
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [load, interval, live, refreshKey, immediate]);
}
