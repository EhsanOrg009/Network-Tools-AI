"""Match declarative rules against bounded, event-time evidence in SQLite."""

import json

from .policy import address, digest
from .store import Conflict


def witnesses(rule, previous, hit):
    """Keep the smallest set needed to prove the predicate, including reordered EVE."""
    if rule.kind == "sequence":
        by_stage = {item["stage"]: item for item in previous}
        stage = hit["stage"]
        old = by_stage.get(stage)
        if not old or (hit["at"] < old["at"] if stage == 1 else hit["at"] > old["at"]):
            by_stage[stage] = hit
        result = list(by_stage.values())
        match = 1 in by_stage and 2 in by_stage and by_stage[1]["at"] < by_stage[2]["at"]
        belongs = match and (hit["at"] < by_stage[2]["at"] if stage == 1 else hit["at"] > by_stage[1]["at"])
        return result, belongs
    if rule.kind == "cooccurrence":
        distinct = all(item["signature"] != hit["signature"] for item in previous)
    elif rule.kind == "escalation":
        distinct = all(item["group"] != hit["group"] for item in previous)
    else:
        distinct = True
    if distinct and len(previous) < rule.minimum:
        previous = [*previous, hit]
    return previous, len(previous) >= rule.minimum


def correlate(store, group, aid, alert, escalated, policy, mode, now, automatic):
    from .gate import evaluate

    src, dest = address(alert.get("src_ip")), address(alert.get("dest_ip"))
    ts, sig = alert.get("ts_epoch"), group["signature_id"]
    if not src or not dest or src == dest or ts is None or not sig:
        return
    sql = store.sql
    sql.execute(
        "DELETE FROM intel_rule_windows WHERE rowid IN "
        "(SELECT rowid FROM intel_rule_windows WHERE expires<=? LIMIT 16)",
        (now,),
    )
    for rule in store.rules():
        if not rule.enabled or (rule.direction and rule.direction != group["direction"]):
            continue
        bucket = int(ts // rule.window_seconds) * rule.window_seconds
        expiry = bucket + rule.window_seconds + policy.late_grace_seconds
        if now >= expiry:
            continue
        key = [group["sensor"], group["ingress"], group["direction"], src, dest]
        if rule.kind == "threshold":
            # Recovery has its own signature. Rules with explicit recovery use
            # the configured signature family as their documented dimension.
            service_port = None
            if group["proto"] in ("TCP", "UDP", "SCTP"):
                side = "src_port" if group["direction"] == "to_client" else "dest_port"
                service_port = alert.get(side)
            key.extend(
                [
                    rule.signatures if rule.recovery_signatures else sig,
                    group["proto"],
                    service_port,
                ]
            )
        ident = (rule.rule_id, rule.version, digest(key), bucket)
        lookup = " WHERE rule_id=? AND version=? AND identity=? AND bucket=?"
        incident = sql.execute("SELECT * FROM incidents" + lookup, ident).fetchone()
        if sig in rule.recovery_signatures:
            if incident:
                sub = store.subject(incident["id"])
                if sub["status"] in ("OPEN", "ACKNOWLEDGED") and ts > sub["last_seen"]:
                    _link(store, incident["id"], group["id"], aid, ts, "recovery_signature", now)
                    change_state(
                        store, incident["id"], "RECOVERED", "correlation", "recovery_signature", now, aid
                    )
                    evaluate(store, store.subject(incident["id"]), policy, mode, now, True, automatic)
            continue
        sev = alert.get("severity")
        if not isinstance(sev, int) or not 1 <= sev <= rule.max_severity:
            continue
        if rule.signatures and sig not in rule.signatures and sig not in rule.subsequent:
            continue
        if rule.kind == "escalation" and not escalated:
            continue
        hit = {
            "group": group["id"],
            "alert": aid,
            "at": ts,
            "signature": sig,
            "stage": 2 if sig in rule.subsequent else 1,
        }
        row = sql.execute("SELECT witnesses FROM intel_rule_windows" + lookup, ident).fetchone()
        previous = json.loads(row[0]) if row else []
        proof, match = witnesses(rule, previous, hit)
        if proof != previous:
            sql.execute(
                """INSERT INTO intel_rule_windows VALUES(?,?,?,?,?,?) ON CONFLICT DO UPDATE SET
                           witnesses=excluded.witnesses""",
                (*ident, expiry, json.dumps(proof)),
            )
        if not match:
            continue
        reason = {
            "threshold": "repeated_signature",
            "sequence": "ordered_signatures",
            "cooccurrence": "distinct_signatures",
            "escalation": "distinct_escalated_groups",
        }[rule.kind]
        if not incident:
            iid = sql.execute(
                "INSERT INTO intel_subjects(kind,status,created_at,updated_at) VALUES('INCIDENT','OPEN',?,?)",
                (now, now),
            ).lastrowid
            sql.execute(
                """INSERT INTO incidents(id,rule_id,version,identity,bucket,title,description,src_ip,dest_ip,state_at)
                           VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (iid, *ident, rule.title, reason, src, dest, now),
            )
            sql.execute(
                "INSERT INTO incident_history(incident_id,status,at,actor,reason,alert_id) VALUES(?,?,?,?,?,?)",
                (iid, "OPEN", now, "correlation", reason, aid),
            )
            for item in proof:
                _link(store, iid, item["group"], item["alert"], item["at"], reason, now)
            _link(store, iid, group["id"], aid, ts, reason, now)
            evaluate(store, store.subject(iid), policy, mode, now, True, automatic)
        else:
            iid = incident["id"]
            sub = store.subject(iid)
            if sub["status"] == "CLOSED":
                continue
            reopened = sub["status"] == "RECOVERED"
            if reopened:
                recovery = sql.execute(
                    "SELECT at,alert_id FROM incident_history WHERE incident_id=? "
                    "AND status='RECOVERED' ORDER BY id DESC LIMIT 1",
                    (iid,),
                ).fetchone()
                boundary = recovery["at"] if recovery["alert_id"] is None else sub["last_seen"]
                if not rule.reopen or ts <= boundary:
                    continue
                change_state(store, iid, "OPEN", "correlation", "new_matching_evidence", now, aid)
            new_group = _link(store, iid, group["id"], aid, ts, reason, now)
            more_severe = sub["severity"] is not None and sev < sub["severity"]
            change = "escalation" if more_severe else "evidence" if new_group else None
            if change and not reopened:
                sql.execute(
                    "UPDATE intel_subjects SET revision=revision+1,revision_reason=? WHERE id=?",
                    (change, iid),
                )
            evaluate(store, store.subject(iid), policy, mode, now, bool(change or reopened), automatic)


def _link(store, iid, gid, aid, ts, reason, now):
    sql = store.sql
    sev = sql.execute("SELECT severity FROM alert_group_members WHERE alert_id=?", (aid,)).fetchone()[0]
    cur = sql.execute(
        "INSERT OR IGNORE INTO incident_observations VALUES(?,?,?,?,?)", (iid, aid, ts, reason, sev)
    )
    if not cur.rowcount:
        return False
    new = sql.execute(
        "INSERT OR IGNORE INTO incident_members VALUES(?,?,?,?,?)", (iid, gid, reason, now, aid)
    ).rowcount
    sql.execute(
        """UPDATE intel_subjects SET occurrences=occurrences+1, first_seen=min(COALESCE(first_seen,?),?),
        last_seen=max(COALESCE(last_seen,?),?),severity=COALESCE(min(severity,?),severity,?),updated_at=? WHERE id=?""",
        (ts, ts, ts, ts, sev, sev, now, iid),
    )
    return bool(new)


TRANSITIONS = {
    "OPEN": {"ACKNOWLEDGED", "RECOVERED", "CLOSED"},
    "ACKNOWLEDGED": {"RECOVERED", "CLOSED"},
    "RECOVERED": {"CLOSED", "OPEN"},
    "CLOSED": {"OPEN"},
}


def change_state(store, iid, status, actor, reason, now, aid=None):
    sub = store.subject(iid)
    if sub["kind"] != "INCIDENT":
        raise KeyError(iid)
    if status not in TRANSITIONS[sub["status"]]:
        raise Conflict("این گذار وضعیت مجاز نیست")
    revision_reason = {"OPEN": "reopened", "RECOVERED": "recovery", "CLOSED": "closure"}.get(status)
    store.sql.execute(
        """UPDATE intel_subjects SET status=?,updated_at=?,revision=revision+?,
                        revision_reason=COALESCE(?,revision_reason) WHERE id=?""",
        (status, now, int(revision_reason is not None), revision_reason, iid),
    )
    store.sql.execute(
        "UPDATE incidents SET actor=?,state_at=?,state_version=state_version+1,reopen_count=reopen_count+? WHERE id=?",
        (actor, now, int(status == "OPEN"), iid),
    )
    store.sql.execute(
        "INSERT INTO incident_history(incident_id,status,at,actor,reason,alert_id) VALUES(?,?,?,?,?,?)",
        (iid, status, now, actor, reason, aid),
    )


def transition(store, iid, status, expected, actor, reason):
    from .gate import evaluate

    with store.db.transaction():
        row = store.sql.execute("SELECT state_version,rule_id FROM incidents WHERE id=?", (iid,)).fetchone()
        if not row:
            raise KeyError(iid)
        if row[0] != expected:
            raise Conflict("وضعیت رخداد هم‌زمان تغییر کرده است")
        now = store.clock()
        change_state(store, iid, status, actor, reason, now)
        store.db.record_audit(
            actor=actor,
            action="intel.transition",
            target=str(iid),
            detail={"status": status, "reason": reason, "previous_version": expected},
        )
        if row["rule_id"] != "endpoint-telemetry" and status != "ACKNOWLEDGED" and store.mode() != "disabled":
            evaluate(
                store,
                store.subject(iid),
                store.policy(),
                store.mode(),
                now,
                True,
                store.db.security_ai_auto_enabled(),
            )
