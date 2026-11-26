"""Deterministic admission and bounded durable analysis snapshots."""

from __future__ import annotations

from netagent.database import AnalysisQueueFull
from netagent.services.ai_analysis import analysis_priority

from .evidence import snapshot
from .policy import digest
from .store import Conflict

PROMPT_VERSION = "event-intelligence-v1"
ACTIVE = "('PENDING','PROCESSING','DEFERRED')"


def _admit(store, sub, reason, now, *, origin, key=None):
    sql = store.sql
    if (
        sql.execute(f"SELECT count(*) FROM intel_analyses WHERE status IN {ACTIVE}").fetchone()[0]
        >= store.capacity
    ):
        raise AnalysisQueueFull("صف تحلیل رخدادها پر است")
    evidence = snapshot(store, sub["id"], store.policy().max_samples)
    return sql.execute(
        """INSERT INTO intel_analyses(subject_id,revision,origin,reason,status,priority,created_at,
        prompt_version,fingerprint,evidence,request_key) VALUES(?,?,?,?,'PENDING',?,?,?,?,?,?)""",
        (
            sub["id"],
            sub["revision"],
            origin,
            reason,
            analysis_priority(sub),
            now,
            PROMPT_VERSION,
            digest(evidence.model_dump()),
            evidence.model_dump_json(),
            key,
        ),
    ).lastrowid


def evaluate(store, sub, policy, mode, now, changed, automatic):
    sql = store.sql
    sid, revision = sub["id"], sub["revision"]
    reason = sub["revision_reason"]
    accepted = "would_admit" if mode == "shadow" else "admitted"
    last = sql.execute(
        """SELECT last_at,revision FROM intel_decisions WHERE subject_id=? AND mode=?
                        AND outcome=? ORDER BY last_at DESC,revision DESC LIMIT 1""",
        (sid, mode, accepted),
    ).fetchone()
    eligible = last["last_at"] + policy.cooldown_seconds if last else None
    if sub.get("scope") == "isolated" or not sub.get("timely", True):
        outcome = "insufficient_identity" if sub.get("scope") == "isolated" else "late_evidence"
    elif mode == "enforced" and not automatic:
        outcome = "automatic_off"
    elif sub["severity"] is None or sub["severity"] > policy.max_severity:
        outcome = "below_severity"
    elif last and last["revision"] >= revision:
        outcome = "unchanged"
    elif (
        not changed
        and not sql.execute(
            "SELECT 1 FROM intel_decisions WHERE subject_id=? AND mode=? AND revision=? "
            "AND outcome IN ('cooldown','queue_full') LIMIT 1",
            (sid, mode, revision),
        ).fetchone()
    ):
        outcome = "unchanged"
    elif (
        eligible
        and now < eligible
        and reason not in ("recovery", "closure")
        and not (policy.escalation_override and reason in ("escalation", "reopened"))
    ):
        outcome = "cooldown"
    elif mode == "shadow":
        outcome = accepted
    else:
        try:
            _admit(store, sub, reason, now, origin="automatic")
            outcome = accepted
        except AnalysisQueueFull:
            outcome = "queue_full"
    if outcome == accepted:
        eligible = now + policy.cooldown_seconds
        store.db._increment_counter("intel:admissions:" + mode, 1)
    elif outcome == "queue_full":
        store.db._increment_counter("intel:capacity_refusals:" + mode, 1)
    sql.execute(
        """INSERT INTO intel_decisions(subject_id,mode,revision,reason,outcome,first_at,last_at,next_eligible)
        VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(subject_id,mode,revision,reason,outcome) DO UPDATE SET
        hits=hits+1,last_at=excluded.last_at,next_eligible=excluded.next_eligible""",
        (sid, mode, revision, reason, outcome, now, now, eligible),
    )
    return outcome


def request_manual(store, sid, actor, request_key, investigation=False):
    reason = "investigation" if investigation else "manual"
    with store.db.transaction():
        existing = store.sql.execute(
            "SELECT id,subject_id,reason FROM intel_analyses WHERE request_key=?", (request_key,)
        ).fetchone()
        if existing:
            if existing["subject_id"] != sid or existing["reason"] != reason:
                raise Conflict("این شناسه برای درخواست دیگری استفاده شده است")
            return existing["id"]
        sub = store.subject(sid)
        jid = _admit(store, sub, reason, store.clock(), origin="manual", key=request_key)
        store.db.record_audit(
            actor=actor,
            action="intel." + reason,
            target=str(sid),
            detail={"job_id": jid, "revision": sub["revision"]},
        )
        return jid
