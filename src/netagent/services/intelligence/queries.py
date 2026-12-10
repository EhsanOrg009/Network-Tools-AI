"""Paged administrator views. All query fragments are selected in code."""

import json

from .evidence import snapshot
from .policy import subject_column

GROUP_STATUS = "CASE WHEN g.archive_at<=:now THEN 'ARCHIVED' ELSE s.status END"
JOB_FIELDS = (
    "id,subject_id,origin,revision,reason,status,priority,created_at,started_at,completed_at,duration_ms,"
    "attempts,provider_failures,next_retry,model,prompt_version,fingerprint,error,investigation_id,result"
)


def summary(store):
    sql = store.sql
    with store.db._lock:

        def count(query, *params):
            return sql.execute(query, params).fetchone()[0]

        groups = count("SELECT count(*) FROM alert_groups")
        grouped = count("SELECT count(*) FROM alert_group_members")
        estimates = {}
        counters = dict(sql.execute("SELECT key,value FROM meta WHERE key GLOB 'intel:*'"))
        for mode in ("shadow", "enforced"):
            observed = int(counters.get("intel:observed:" + mode) or 0)
            admitted = int(counters.get("intel:admissions:" + mode) or 0)
            blocked = int(counters.get("intel:capacity_refusals:" + mode) or 0)
            estimates[mode] = {
                "observed": observed,
                "admissions": admitted,
                "estimated_jobs_avoided": max(0, observed - admitted - blocked),
            }
        return {
            "mode": store.mode(),
            "version": int(store.db.get_meta("intel_config_version") or 0),
            "policy": store.policy().model_dump(),
            "auto_enabled": store.db.security_ai_auto_enabled(),
            "queue_capacity": store.capacity,
            "raw_alerts": count("SELECT count(*) FROM alerts"),
            "groups": groups,
            "grouped_alerts": grouped,
            "active_incidents": count(
                "SELECT count(*) FROM intel_subjects WHERE kind='INCIDENT' AND status IN ('OPEN','ACKNOWLEDGED')"
            ),
            "awaiting_groups": count("""SELECT count(DISTINCT a.subject_id) FROM intel_analyses a JOIN alert_groups g
                                            ON a.subject_id=g.id WHERE a.status IN ('PENDING','PROCESSING','DEFERRED')"""),
            "completed_group_analyses": count(
                "SELECT count(*) FROM intel_analyses a JOIN alert_groups g ON g.id=a.subject_id "
                "WHERE a.status='COMPLETED'"
            ),
            "exact_duplicates": store.db.get_total_duplicates_skipped(),
            "estimates": estimates,
            "estimated_repetitive_ratio": (grouped - groups) / grouped if grouped else None,
        }


def subjects(
    store,
    kind,
    *,
    limit,
    offset,
    severity=None,
    q=None,
    src_ip=None,
    dest_ip=None,
    since=None,
    until=None,
    status=None,
    ai=None,
):
    group = kind == "GROUP"
    table = subject_column(kind)
    status_expr = GROUP_STATUS if group else "s.status"
    latest_ai = "(SELECT a.status FROM intel_analyses a WHERE a.subject_id=s.id ORDER BY a.id DESC LIMIT 1)"
    where = ["s.kind=:kind"]
    params = {"kind": kind, "now": store.clock(), "limit": limit, "offset": offset}
    for value, expr, name in (
        (severity, "s.severity=", "sev"),
        (src_ip, "g.src_ip=", "src"),
        (dest_ip, "g.dest_ip=", "dest"),
        (since, "s.last_seen>=", "since"),
        (until, "s.first_seen<=", "until"),
        (status, status_expr + "=", "status"),
        (ai, f"COALESCE({latest_ai},'NONE')=", "ai"),
    ):
        if value is not None:
            where.append(expr + ":" + name)
            params[name] = value
    if q:
        columns = (
            ("g.signature", "g.category", "CAST(g.signature_id AS TEXT)")
            if group
            else ("g.title", "g.rule_id")
        )
        where.append("(" + " OR ".join(f"instr(lower({col}), lower(:q))>0" for col in columns) + ")")
        params["q"] = q
    fields = (
        "g.signature,g.signature_id,g.category,g.proto,g.app_proto,g.distinct_flows,g.scope"
        if group
        else "g.title,g.rule_id,g.version,g.description,g.state_version,g.actor,g.reopen_count,"
        "(SELECT count(*) FROM incident_members m WHERE m.incident_id=s.id) AS group_count"
    )
    query = f" FROM intel_subjects s JOIN {table} g ON s.id=g.id WHERE " + " AND ".join(where)
    with store.db._lock:
        rows = store.sql.execute(
            f"SELECT s.id,s.kind,s.severity,s.occurrences,s.first_seen,s.last_seen,s.revision,"
            f"s.revision_reason,g.src_ip,g.dest_ip,{status_expr} AS status,{latest_ai} AS ai_status,{fields}"
            + query
            + " ORDER BY s.last_seen DESC,s.id DESC LIMIT :limit OFFSET :offset",
            params,
        )
        return {
            "items": [dict(r) for r in rows],
            "total": store.sql.execute("SELECT COUNT(*)" + query, params).fetchone()[0],
            "limit": limit,
            "offset": offset,
        }


def page(store, sid, section, limit, offset):
    with store.db._lock:
        sub = store.subject(sid)
        group = sub["kind"] == "GROUP"
        if section == "members":
            if group:
                query = """ FROM alert_group_members m JOIN alerts a ON a.id=m.alert_id WHERE m.group_id=?"""
                fields = "m.alert_id,a.event_id,m.observed,m.severity,m.escalated,a.signature,a.action,a.src_ip,a.dest_ip"
            else:
                query = (
                    """ FROM incident_observations m JOIN alerts a ON a.id=m.alert_id WHERE m.incident_id=?"""
                )
                fields = "m.alert_id,a.event_id,m.observed,m.severity,m.reason,a.signature,a.action,a.src_ip,a.dest_ip"
            order = "m.observed DESC,m.alert_id DESC"
        elif section == "related":
            if group:
                query = " FROM incident_members m JOIN incidents i ON i.id=m.incident_id WHERE m.group_id=?"
                fields = "i.id,i.title,i.rule_id,i.version,m.reason,m.added_at,m.alert_id"
            else:
                query = (
                    " FROM incident_members m JOIN alert_groups g ON g.id=m.group_id WHERE m.incident_id=?"
                )
                fields = "g.id,g.signature,g.signature_id,m.reason,m.added_at,m.alert_id"
            order = "m.added_at DESC,m.group_id,m.incident_id"
        elif section == "decisions":
            fields, query, order = "*", " FROM intel_decisions WHERE subject_id=?", "last_at DESC,rowid DESC"
        elif section == "analyses":
            fields, query, order = JOB_FIELDS, " FROM intel_analyses WHERE subject_id=?", "id DESC"
        elif section == "lifecycle" and not group:
            fields, query, order = "*", " FROM incident_history WHERE incident_id=?", "id DESC"
        else:
            raise KeyError(section)
        rows = [
            dict(r)
            for r in store.sql.execute(
                "SELECT " + fields + query + " ORDER BY " + order + " LIMIT ? OFFSET ?", (sid, limit, offset)
            )
        ]
        if section == "analyses":
            for row in rows:
                row["result"] = json.loads(row["result"]) if row["result"] else None
        return {
            "items": rows,
            "total": store.sql.execute("SELECT COUNT(*)" + query, (sid,)).fetchone()[0],
            "limit": limit,
            "offset": offset,
        }


def detail(store, sid):
    with store.db._lock:
        sub = store.subject(sid)
        other = dict(
            store.sql.execute(f"SELECT * FROM {subject_column(sub['kind'])} WHERE id=?", (sid,)).fetchone()
        )
        if sub["kind"] == "GROUP":
            for field in ("samples", "dispositions"):
                other.pop(field)
            if other["archive_at"] <= store.clock():
                sub["status"] = "ARCHIVED"
        else:
            other["rule"] = json.loads(
                store.sql.execute(
                    "SELECT definition FROM correlation_rules WHERE rule_id=? AND version=?",
                    (other["rule_id"], other["version"]),
                ).fetchone()[0]
            )
        endpoint = store.sql.execute(
            "SELECT agent_id,family FROM endpoint_incidents WHERE incident_id=?", (sid,)
        ).fetchone()
        if endpoint:
            from netagent.services.endpoint_anomalies import findings

            other["endpoint"] = dict(endpoint)
            other["endpoint"]["anomalies"] = findings(
                store.sql, endpoint["agent_id"], 0, 1e18, store.policy().max_samples, incident_id=sid,
            )
        evidence = snapshot(store, sid, store.policy().max_samples)
        job = store.sql.execute(
            "SELECT id,result,model,completed_at FROM intel_analyses WHERE subject_id=? "
            "AND status='COMPLETED' ORDER BY completed_at DESC,id DESC LIMIT 1",
            (sid,),
        ).fetchone()
        decision = page(store, sid, "decisions", 1, 0)["items"]
        return {
            **other,
            **sub,
            "evidence": evidence.model_dump(),
            "last_decision": next(iter(decision), None),
            "latest_analysis": {**dict(job), "result": json.loads(job["result"])} if job else None,
        }
