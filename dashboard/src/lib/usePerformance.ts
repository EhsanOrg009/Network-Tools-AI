import { useCallback, useRef, useState } from "react";
import { api } from "./api";
import { validPerformance, type AgentPerformanceBundle } from "./monitoring";
import { usePolling } from "./polling";

const POINTS = 240;
const HISTORY_INTERVAL = 120_000;

export function usePerformance(agentId: string, hours: number, disk: string, iface: string) {
  const [latest, setLatest] = useState<AgentPerformanceBundle | null>(null);
  const [history, setHistory] = useState<{ key: string; bundle: AgentPerformanceBundle } | null>(null);
  const [failure, setFailure] = useState<{ key: string; message: string } | null>(null);
  const [refresh, setRefresh] = useState(0);
  const cache = useRef<{ key: string; at: number; disk: string | null; iface: string | null } | null>(null);
  const key = JSON.stringify([agentId, hours, disk, iface]);
  const load = useCallback(async (signal: AbortSignal) => {
    const previous = cache.current;
    const full = !previous || previous.key !== key || Date.now() - previous.at >= HISTORY_INTERVAL;
    const query = new URLSearchParams({ hours: String(hours), points: String(POINTS) });
    if (disk) query.set("disk_resource", disk);
    if (iface) query.set("interface_resource", iface);
    if (!full) query.set("include_history", "false");
    try {
      const response = await api.get<unknown>(`/api/dashboard/v1/agents/${encodeURIComponent(agentId)}/performance?${query}`, { signal });
      if (signal.aborted) return;
      if (!validPerformance(response, agentId, hours, POINTS) ||
          (disk && response.disk_history_resource !== disk) || (iface && response.interface_history_resource !== iface)) {
        throw new Error("پاسخ عملکرد با عامل، منبع یا بازهٔ درخواستی سازگار نیست.");
      }
      setLatest(response);
      setFailure(null);
      if (full) {
        cache.current = { key, at: Date.now(), disk: response.disk_history_resource, iface: response.interface_history_resource };
        setHistory({ key, bundle: response });
      } else if (previous.disk !== response.disk_history_resource || previous.iface !== response.interface_history_resource) {
        // Discovery changed the server's automatic selection. Fetch its own series immediately.
        cache.current = null;
        setHistory(null);
        setRefresh((n) => n + 1);
      }
    } catch (error) {
      if (!signal.aborted) setFailure({ key, message: error instanceof Error ? error.message : "خواندن دادهٔ عملکرد ناموفق بود." });
    }
  }, [agentId, hours, disk, iface, key]);

  usePolling(load, 30_000, true, refresh);
  return {
    latest: latest?.agent_id === agentId ? latest : null,
    history: history?.key === key ? history.bundle : null,
    error: failure?.key === key ? failure.message : null,
    retry: () => { cache.current = null; setRefresh((n) => n + 1); },
  };
}
