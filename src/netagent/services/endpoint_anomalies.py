"""Sustained endpoint observations with durable evidence and incident recovery."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass

from netagent.config import Settings
from netagent.database import Database
from netagent.services.intelligence.correlation import change_state
from netagent.services.intelligence.policy import Rule

INCIDENT_RULE = "endpoint-telemetry"
TRAFFIC_KEYS = {"network.interface.rx_bytes", "network.interface.tx_bytes"}
ERROR_KEYS = {"network.interface." + field for field in (
    "rx_errors_total", "tx_errors_total", "rx_dropped_total", "tx_dropped_total",
)}
STATE_RULES = {"system.service.status": ("RUNNING", "STOPPED"), "network.interface.oper_state": ("up", "down")}


@dataclass(frozen=True)
class Signal:
    value: float
    boundary: float
    clear: bool
    severity: int
    baseline: float | None = None
    reason: str = "sustained_threshold"

    @property
    def breached(self) -> bool:
        return self.value >= self.boundary


class Detector:
    """Runs under the history worker's transaction and append checkpoint."""

    def __init__(self, db: Database, settings: Settings, now: float):
        self.db, self.settings, self.now = db, settings, now
        self.sql = db._conn
        self.thresholds = {
            "system.cpu.utilization": settings.endpoint_cpu_threshold,
            "system.memory.used_percent": settings.endpoint_memory_threshold,
            "system.swap.used_percent": settings.endpoint_swap_threshold,
            "system.disk.filesystem.used_percent": settings.endpoint_filesystem_threshold,
        }
        self.keys = self.thresholds.keys() | TRAFFIC_KEYS | ERROR_KEYS | STATE_RULES.keys()

    def _signal(self, key, value, row, metadata, state) -> Signal | None:
        if key in STATE_RULES:
            healthy, unhealthy = STATE_RULES[key]
            observed = row["value_text"]
            if not metadata.get("resource_active", True) or metadata.get("collection_status", "available") != "available":
                return None
            if observed == healthy:
                state["seen_healthy"] = True
                return Signal(0, 1, True, 2, reason="state_transition")
            if observed == unhealthy and state.get("seen_healthy"):
                return Signal(1, 1, False, 2, reason="state_transition")
            return None
        if value is None or not math.isfinite(value) or abs(value) > 1e100:
            return None
        if key in self.thresholds:
            threshold = self.thresholds[key]
            return Signal(value, threshold, value < threshold - 5, 1 if value >= min(100, threshold + 9) else 2)
        if key in ERROR_KEYS:
            return Signal(value, 5, value < 1, 1 if value >= 50 else 2, reason="interface_errors_or_drops")

        n, mean, variance = state.get("n", 0), state.get("mean", 0.0), state.get("variance", 0.0)
        deviation = math.sqrt(variance)
        boundary = max(3 * mean, mean + max(128 * 1024, 4 * deviation))
        breached = n >= 12 and value >= boundary
        if not breached:
            delta = value - mean
            alpha = 1 / min(n + 1, 30)
            state.update(n=min(30, n + 1), mean=mean + alpha * delta,
                         variance=(1 - alpha) * (variance + alpha * delta * delta))
        if n < 12:
            return None
        return Signal(value, boundary, value < mean + max(64 * 1024, 2 * deviation),
                      2, mean, "throughput_above_baseline")

    def observe(self, row, value, metadata, max_gap: float) -> None:
        key, sid, epoch = row["metric_key"], row["series_id"], row["ts_epoch"]
        if key not in self.keys:
            return
        previous = self.sql.execute("SELECT state FROM endpoint_detector_state WHERE series_id=?", (sid,)).fetchone()
        state = json.loads(previous["state"]) if previous else {}
        last = state.get("at")
        if last is not None and epoch <= last:
            return
        if last is not None and epoch - last > max_gap:
            state.update(high=0, clear=0)
            if key in TRAFFIC_KEYS and epoch - last > max(86400, max_gap):
                state.update(n=0, mean=0, variance=0)
        state["at"] = epoch
        signal = self._signal(key, value, row, metadata, state)
        active = self.sql.execute(
            "SELECT * FROM endpoint_anomalies WHERE series_id=? AND recovered_at IS NULL", (sid,)
        ).fetchone()
        if signal and signal.breached:
            state["high"] = state.get("high", 0) + 1
            if state["high"] == 1:
                state.update(first_at=epoch, sample_first=row["id"], peak_at=epoch,
                             sample_peak=row["id"], peak_value=signal.value, severity=signal.severity)
            if signal.value > state["peak_value"]:
                state.update(peak_at=epoch, sample_peak=row["id"], peak_value=signal.value)
            state.update(clear=0, severity=min(state["severity"], signal.severity))
            if active:
                self._ongoing(active, epoch, row["id"], signal)
            elif state["high"] >= self.settings.endpoint_anomaly_samples:
                self._detect(row, signal, state)
        elif signal and signal.clear and active:
            state.update(high=0, clear=state.get("clear", 0) + 1)
            if state["clear"] >= 2:
                self._recover(active, epoch)
        else:
            # Missing readings and hysteresis never prove recovery.
            state.update(high=0, clear=0)
        self.sql.execute("INSERT OR REPLACE INTO endpoint_detector_state VALUES(?,?)", (sid, json.dumps(state)))

    def _detect(self, row, signal: Signal, state: dict) -> None:
        agent_id, key, epoch = row["agent_id"], row["metric_key"], row["ts_epoch"]
        family = "network" if key.startswith("network.") else "performance"
        anomaly = self.sql.execute("""INSERT INTO endpoint_anomalies(
            series_id,agent_id,family,severity,reason,status,first_at,detected_at,last_at,sample_first,
            sample_peak,peak_at,peak_value,boundary,baseline,observations)
            VALUES(?,?,?,?,?,'DETECTED',?,?,?,?,?,?,?,?,?,?) RETURNING *""",
            (row["series_id"], agent_id, family, state["severity"], signal.reason, state["first_at"], self.now,
             epoch, state["sample_first"], state["sample_peak"], state["peak_at"], state["peak_value"],
             signal.boundary, signal.baseline, state["high"])).fetchone()
        self._link(anomaly)

    def _ongoing(self, anomaly, epoch, sample_id, signal: Signal) -> None:
        peak = signal.value > anomaly["peak_value"]
        current = self.sql.execute("""UPDATE endpoint_anomalies SET status='ONGOING',last_at=?,
            severity=MIN(severity,?),observations=observations+1,peak_value=MAX(peak_value,?),
            peak_at=CASE WHEN ? THEN ? ELSE peak_at END,
            sample_peak=CASE WHEN ? THEN ? ELSE sample_peak END WHERE id=? RETURNING *""",
            (epoch, signal.severity, signal.value, peak, epoch, peak, sample_id, anomaly["id"])).fetchone()
        self._link(current, new_observations=1)

    def _link(self, anomaly, *, new_observations=0) -> None:
        store = self.db.intel
        mode = store.mode()
        incident = anomaly["incident_id"]
        if incident is None:
            if mode == "disabled" or not store.policy().correlation_enabled:
                return
            incident = self._attach(anomaly)
            if incident is None:
                return
            new_observations = anomaly["observations"]
        updated = self.sql.execute("""UPDATE intel_subjects SET
            severity=MIN(COALESCE(severity,?),?),occurrences=occurrences+?,
            first_seen=MIN(COALESCE(first_seen,?),?),last_seen=MAX(COALESCE(last_seen,?),?),updated_at=?
            WHERE id=? AND status IN ('OPEN','ACKNOWLEDGED') RETURNING id""",
            (anomaly["severity"], anomaly["severity"], new_observations, anomaly["first_at"], anomaly["first_at"],
             anomaly["last_at"], anomaly["last_at"], self.now, incident)).fetchone()
        if (updated and anomaly["severity"] == 1 and self.settings.endpoint_auto_analysis_enabled and
                mode == "enforced" and self.db.security_ai_auto_enabled()):
            from netagent.services.endpoint_analysis import admit_automatic

            admit_automatic(self.db, self.settings, anomaly, incident, self.now)

    def _attach(self, anomaly) -> int | None:
        agent_id, family = anomaly["agent_id"], anomaly["family"]
        agent = self.sql.execute("SELECT status FROM endpoint_agents WHERE id=?", (agent_id,)).fetchone()
        if not agent or agent["status"] == "revoked":
            return None
        previous = self.sql.execute("""SELECT e.incident_id,s.status,i.state_at
            FROM endpoint_incidents e JOIN intel_subjects s ON s.id=e.incident_id JOIN incidents i ON i.id=s.id
            WHERE e.agent_id=? AND e.family=? ORDER BY e.incident_id DESC LIMIT 1""", (agent_id, family)).fetchone()
        if previous and previous["status"] in ("OPEN", "ACKNOWLEDGED"):
            iid = previous["incident_id"]
        elif previous and self.now - previous["state_at"] < self.settings.endpoint_incident_cooldown_seconds:
            if previous["status"] == "CLOSED":
                return None
            iid = previous["incident_id"]
            change_state(self.db.intel, iid, "OPEN", "endpoint-monitor", "metric_recurrence", self.now)
        else:
            iid = self.sql.execute("""INSERT INTO intel_subjects(kind,status,created_at,updated_at)
                VALUES('INCIDENT','OPEN',?,?)""", (self.now, self.now)).lastrowid
            rule = Rule(rule_id=INCIDENT_RULE, version=1, title="Endpoint telemetry",
                        kind="threshold", enabled=False)
            self.sql.execute("INSERT OR IGNORE INTO correlation_rules VALUES(?,?,?,0)",
                             (rule.rule_id, rule.version, rule.model_dump_json()))
            title = "ناهنجاری شبکهٔ عامل" if family == "network" else "فشار منابع یا اختلال سرویس عامل"
            self.sql.execute("""INSERT INTO incidents(
                id,rule_id,version,identity,bucket,title,description,src_ip,dest_ip,state_at)
                VALUES(?,?,1,?,?,?,?, '', '',?)""",
                (iid, INCIDENT_RULE, f"{agent_id}:{family}:{iid}", int(anomaly["first_at"]), title,
                 "sustained_endpoint_evidence", self.now))
            self.sql.execute("""INSERT INTO incident_history(incident_id,status,at,actor,reason)
                VALUES(?,'OPEN',?,'endpoint-monitor','sustained_endpoint_evidence')""", (iid, self.now))
            self.sql.execute("INSERT INTO endpoint_incidents VALUES(?,?,?)", (iid, agent_id, family))
        self.sql.execute("UPDATE endpoint_anomalies SET incident_id=? WHERE id=?", (iid, anomaly["id"]))
        return iid

    def _recover(self, anomaly, epoch: float) -> None:
        self.sql.execute("UPDATE endpoint_anomalies SET status='RECOVERED',recovered_at=? WHERE id=?",
                         (epoch, anomaly["id"]))
        iid = anomaly["incident_id"]
        if iid is None:
            return
        still_open = self.sql.execute(
            "SELECT 1 FROM endpoint_anomalies WHERE incident_id=? AND recovered_at IS NULL LIMIT 1", (iid,)
        ).fetchone()
        if not still_open and self.db.intel.subject(iid)["status"] in ("OPEN", "ACKNOWLEDGED"):
            change_state(self.db.intel, iid, "RECOVERED", "endpoint-monitor", "metric_recovered", self.now)


def findings(sql, agent_id, start, end, limit, offset=0, *, incident_id=None):
    incident_filter = "AND a.incident_id=?" if incident_id is not None else ""
    extra = (incident_id,) if incident_id is not None else ()
    return [dict(row) for row in sql.execute(f"""SELECT a.*,m.metric_key,m.resource_name
          FROM endpoint_anomalies a JOIN metric_series m ON m.id=a.series_id
          WHERE a.agent_id=? AND a.first_at<? AND COALESCE(a.recovered_at,1e18)>=? {incident_filter}
          ORDER BY a.last_at DESC,a.id DESC LIMIT ? OFFSET ?""", (agent_id, end, start, *extra, limit, offset))]
