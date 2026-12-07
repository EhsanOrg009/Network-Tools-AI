import { useCallback, useRef, useState } from "react";
import { usePolling } from "./polling";

export interface Feed {
  checked: boolean;
  ok: boolean;
  lastSync: number | null;
}

export function useLiveFeed(pollMs: number, asyncCheck: (signal: AbortSignal) => Promise<boolean>) {
  const [feed, setFeed] = useState<Feed>({ checked: false, ok: false, lastSync: null });
  const [refresh, setRefresh] = useState(0);
  const check = useRef(asyncCheck);
  check.current = asyncCheck;

  const load = useCallback(async (signal: AbortSignal) => {
    const ok = await check.current(signal).catch(() => false);
    if (!signal.aborted) setFeed(previous => ({ checked: true, ok, lastSync: ok ? Date.now() : previous.lastSync }));
  }, []);
  usePolling(load, pollMs, true, refresh);
  const forceRefresh = useCallback(() => setRefresh(n => n + 1), []);
  return { ...feed, forceRefresh };
}
