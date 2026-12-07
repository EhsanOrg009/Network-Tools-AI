import { useCallback, useRef, useState } from "react";
import { api } from "./api";
import { validPerformance, validTrafficHistory, type AgentPerformanceBundle, type AgentTrafficHistory } from "./monitoring";
import { usePolling } from "./polling";
import { RecentReads } from "./recentReads";

const POINTS = 240;
const LIVE_INTERVAL = 30_000;
const HISTORY_INTERVAL = 120_000;

function useTelemetry<T extends AgentTrafficHistory>(
  agentId: string, hours: number, disk: string, iface: string, traffic: boolean,
  validate: (value: unknown, id: string, hours: number, points: number) => value is T,
  sharedReads?: RecentReads<T>,
) {
  const [localReads] = useState(() => new RecentReads<T>());
  const reads = sharedReads ?? localReads;
  const [latest, setLatest] = useState<T | null>(null);
  const [failure, setFailure] = useState<{ key: string; message: string } | null>(null);
  const [refresh, setRefresh] = useState(0);
  const visited = useRef("");
  const key = JSON.stringify([agentId, hours, disk, iface]);
  const load = useCallback(async (signal: AbortSignal) => {
    const previous = reads.get(key);
    const age = previous ? Date.now() - previous.at : Infinity;
    if (visited.current !== key && previous && age < LIVE_INTERVAL) {
      visited.current = key;
      setLatest(previous.value);
      setFailure(null);
      return;
    }
    const full = age >= HISTORY_INTERVAL;
    const query = new URLSearchParams({ hours: String(hours), points: String(POINTS) });
    if (traffic) query.set("scope", "traffic");
    if (disk) query.set("disk_resource", disk);
    if (iface) query.set("interface_resource", iface);
    if (!full) query.set("include_history", "false");
    try {
      const response = await api.get<unknown>(`/api/dashboard/v1/agents/${encodeURIComponent(agentId)}/performance?${query}`, { signal });
      if (signal.aborted) return;
      if (!validate(response, agentId, hours, POINTS) ||
          (disk && diskResource(response) !== disk) || (iface && response.interface_history_resource !== iface)) {
        throw new Error("پاسخ عملکرد با عامل، منبع یا بازهٔ درخواستی سازگار نیست.");
      }
      visited.current = key;
      if (full) reads.set(key, response);
      else if (previous && (diskResource(previous.value) !== diskResource(response) ||
                            previous.value.interface_history_resource !== response.interface_history_resource)) {
        // The server's automatic resource selection changed. Refresh history for the new resource.
        reads.delete(key);
        setRefresh(n => n + 1);
      }
      setLatest(response);
      setFailure(null);
    } catch (error) {
      if (!signal.aborted) setFailure({ key, message: error instanceof Error ? error.message : "خواندن دادهٔ عملکرد ناموفق بود." });
    }
  }, [agentId, hours, disk, iface, traffic, validate, key, reads]);

  usePolling(load, LIVE_INTERVAL, true, refresh);
  const history = reads.get(key)?.value ?? null;
  return {
    latest: latest?.agent_id === agentId ? latest : history,
    history,
    error: failure?.key === key ? failure.message : null,
    retry: () => { reads.delete(key); setRefresh(n => n + 1); },
  };
}

function diskResource(bundle: AgentTrafficHistory) {
  return "disk_history_resource" in bundle ? bundle.disk_history_resource : null;
}

export function usePerformance(agentId: string, hours: number, disk: string, iface: string, reads?: RecentReads<AgentPerformanceBundle>) {
  return useTelemetry(agentId, hours, disk, iface, false, validPerformance, reads);
}

export function useTrafficHistory(agentId: string, hours: number, iface: string, reads?: RecentReads<AgentTrafficHistory>) {
  return useTelemetry(agentId, hours, "", iface, true, validTrafficHistory, reads);
}
