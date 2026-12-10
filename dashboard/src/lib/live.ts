import { useCallback, useRef, useState } from "react";
import { usePolling } from "./polling";

export interface Feed {
  checked: boolean;
  ok: boolean;
  lastSync: number | null;
}

export function useLiveFeed(pollMs = 60000, asyncCheck: (signal: AbortSignal) => Promise<boolean>) {
  const [feed, setFeed] = useState<Feed>({ checked: false, ok: false, lastSync: null });
  const [tick, setTick] = useState(0);
  const check = useRef(asyncCheck);
  check.current = asyncCheck;
  const load = useCallback(async (signal: AbortSignal) => {
    const ok = await check.current(signal).catch(() => false);
    if (!signal.aborted) setFeed(f => ({ checked: true, ok, lastSync: ok ? Date.now() : f.lastSync }));
  }, []);
  usePolling(load, pollMs, true, tick);
  const forceRefresh = useCallback(() => setTick(t => t + 1), []);
  return { ...feed, forceRefresh };
}
