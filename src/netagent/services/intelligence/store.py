"""Observe an accepted Alert under its caller's SQLite transaction."""

from __future__ import annotations

import json
import time
from functools import lru_cache
from typing import TYPE_CHECKING

from .grouping import GROUP_POLICY_ID, GROUP_POLICY_VERSION, group_identity
from .policy import Mode, Policy, Rule

if TYPE_CHECKING:
    from netagent.database import Database

parse_policy = lru_cache(maxsize=16)(Policy.model_validate_json)
parse_rule = lru_cache(maxsize=32)(Rule.model_validate_json)


class Conflict(ValueError):
    """The requested update conflicts with the durable state."""


class IntelligenceStore:
    def __init__(self, db: Database, capacity: int):
        self.db = db
        self.sql = db._conn
        self.capacity = capacity
        self.clock = time.time

    def mode(self) -> Mode:
        value = self.db.get_meta("intel_mode")
        return value if value in ("shadow", "enforced") else "disabled"

    def policy(self) -> Policy:
        return parse_policy(self.db.get_meta("intel_policy") or "{}")

    def configure(self, mode: Mode, policy: Policy, expected: int, actor: str):
        if mode not in ("disabled", "shadow", "enforced"):
            raise ValueError("unknown processing mode")
        with self.db.transaction():
            version = int(self.db.get_meta("intel_config_version") or 0)
            if version != expected:
                raise Conflict("تنظیمات هم‌زمان تغییر کرده است")
            old_mode, old_policy = self.mode(), self.policy()
            if (old_mode, old_policy) == (mode, policy):
                return
            self.db.set_meta("intel_mode", mode)
            self.db.set_meta("intel_policy", policy.model_dump_json())
            self.db.set_meta("intel_config_version", str(version + 1))
            self.db.record_audit(
                actor=actor,
                action="intel.configure",
                target="security",
                detail={
                    "from": old_mode,
                    "to": mode,
                    "before": old_policy.model_dump(),
                    "after": policy.model_dump(),
                    "version": version + 1,
                },
            )

    def rules(self):
        return [
            parse_rule(row[0])
            for row in self.sql.execute(
                "SELECT definition FROM correlation_rules WHERE current=1 ORDER BY rule_id"
            )
        ]

    def put_rule(self, rule: Rule, actor: str):
        if rule.rule_id == "endpoint-telemetry":
            raise Conflict("این شناسه برای قواعد متریک عامل رزرو شده است")
        with self.db.transaction():
            existing = {r.rule_id: r for r in self.rules()}
            old = existing.get(rule.rule_id)
            if old == rule:
                return
            if (old is None and len(existing) >= 16) or rule.version != (old.version + 1 if old else 1):
                raise Conflict("نسخه یا تعداد قواعد مجاز نیست")
            self.sql.execute("UPDATE correlation_rules SET current=0 WHERE rule_id=?", (rule.rule_id,))
            self.sql.execute(
                "INSERT INTO correlation_rules VALUES(?,?,?,1)",
                (rule.rule_id, rule.version, rule.model_dump_json()),
            )
            self.db.record_audit(
                actor=actor,
                action="intel.rule",
                target=rule.rule_id,
                detail={"version": rule.version, "enabled": rule.enabled},
            )

    def subject(self, sid):
        row = self.sql.execute("SELECT * FROM intel_subjects WHERE id=?", (sid,)).fetchone()
        if row is None:
            raise KeyError(sid)
        return dict(row)

    def observe(self, aid, alert, mode):
        from .correlation import correlate
        from .gate import evaluate

        if self.sql.execute("SELECT 1 FROM alert_group_members WHERE alert_id=?", (aid,)).fetchone():
            return
        policy, now = self.policy(), self.clock()
        group, changed, escalated = self._group(aid, alert, policy, now)
        automatic = self.db.security_ai_auto_enabled()
        if mode == "shadow" or automatic:
            self.db._increment_counter("intel:observed:" + mode, 1)
        evaluate(self, group, policy, mode, now, changed, automatic)
        if policy.correlation_enabled and group["scope"] != "isolated" and group["timely"]:
            correlate(self, group, aid, alert, escalated, policy, mode, now, automatic)

    def _group(self, aid, a, policy, now):
        key = group_identity(aid, a, policy, now)
        epoch = key.observed
        g = self.sql.execute(
            "SELECT * FROM alert_groups WHERE fingerprint=? AND window_start=?",
            (key.fingerprint, key.window_start),
        ).fetchone()
        if g is None:
            gid = self.sql.execute(
                "INSERT INTO intel_subjects(kind,status,created_at,updated_at) VALUES('GROUP','OPEN',?,?)",
                (now, now),
            ).lastrowid
            self.sql.execute(
                """INSERT INTO alert_groups(id,fingerprint,scope,policy_id,policy_version,window_start,window_end,archive_at,timely,
                signature_id,signature,category,sensor,ingress,direction,src_ip,dest_ip,proto,app_proto,src_port,dest_port)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    gid,
                    key.fingerprint,
                    key.scope,
                    GROUP_POLICY_ID,
                    GROUP_POLICY_VERSION,
                    key.window_start,
                    key.window_end,
                    key.archive_at,
                    int(key.timely),
                    a.get("signature_id"),
                    a.get("signature"),
                    a.get("category"),
                    key.sensor,
                    key.ingress,
                    key.direction,
                    key.src_ip,
                    key.dest_ip,
                    key.proto,
                    key.app_proto,
                    key.src_port,
                    key.dest_port,
                ),
            )
            g = self.sql.execute("SELECT * FROM alert_groups WHERE id=?", (gid,)).fetchone()
        gid = g["id"]
        sub = self.subject(gid)
        count = sub["occurrences"] + 1
        flow_key, pair_key = key.flow, key.pair

        def novel(column, value):
            return (
                value is not None
                and not self.sql.execute(
                    f"SELECT 1 FROM alert_group_members WHERE group_id=? AND {column}=? LIMIT 1", (gid, value)
                ).fetchone()
            )

        sev = a.get("severity")
        sev = sev if type(sev) is int and 1 <= sev <= 255 else None
        new_flow, new_pair = novel("flow_key", flow_key), novel("pair_key", pair_key)
        more_severe = sev is not None and (sub["severity"] is None or sev < sub["severity"])
        escalated = more_severe and sub["severity"] is not None
        self.sql.execute(
            "INSERT INTO alert_group_members VALUES(?,?,?,?,?,?,?)",
            (aid, gid, epoch, flow_key, pair_key, int(escalated), sev),
        )
        actions = json.loads(g["dispositions"])
        action = a.get("action")
        new_action = action in ("allowed", "blocked", "drop", "reject", "pass") and action not in actions
        if new_action:
            actions.append(action)
        rev = a.get("signature_rev")
        new_rev = rev is not None and (g["max_rev"] is None or rev > g["max_rev"])
        reason = None
        if count == 1:
            reason = "first"
        elif escalated:
            reason = "escalation"
        elif count in policy.thresholds:
            reason = "threshold"
        elif new_action or new_rev or more_severe:
            reason = "evidence"
        peak = sev if more_severe else sub["severity"]
        first = not g["first_alert"] or (epoch is not None and epoch < sub["first_seen"])
        latest = not g["latest_alert"] or (epoch is not None and epoch >= sub["last_seen"])
        samples = json.loads(g["samples"])
        if len(samples) < policy.max_samples:
            samples.append(aid)
        self.sql.execute(
            """UPDATE alert_groups SET distinct_flows=distinct_flows+?,distinct_pairs=distinct_pairs+?,
            first_alert=?,latest_alert=?,peak_alert=?,revision_alert=COALESCE(?,revision_alert),samples=?,escalations=escalations+?,max_rev=?,dispositions=? WHERE id=?""",
            (
                int(new_flow),
                int(new_pair),
                aid if first else g["first_alert"],
                aid if latest else g["latest_alert"],
                aid if more_severe or count == 1 else g["peak_alert"],
                aid if reason else None,
                json.dumps(samples),
                int(escalated),
                rev if new_rev else g["max_rev"],
                json.dumps(actions),
                gid,
            ),
        )
        self.sql.execute(
            """UPDATE intel_subjects SET occurrences=?, severity=?, status=?, first_seen=?,last_seen=?,
            updated_at=?, revision=revision+?,revision_reason=COALESCE(?,revision_reason) WHERE id=?""",
            (
                count,
                peak,
                "ESCALATED" if escalated else sub["status"],
                epoch if first else sub["first_seen"],
                epoch if latest else sub["last_seen"],
                now,
                int(count > 1 and reason is not None),
                reason,
                gid,
            ),
        )
        # Only immutable group dimensions are used by correlation and admission.
        return {**dict(g), **self.subject(gid)}, bool(reason), escalated
