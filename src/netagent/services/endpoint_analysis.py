"""Durable endpoint health analyses handled by the existing AI worker."""

from __future__ import annotations

import json
import logging
import time
from typing import Annotated, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from netagent.agent.llm_client import LLMBusy, LLMStructuredUnsupported, LLMTimeout, LLMTruncated, LLMUnavailable
from netagent.config import Settings
from netagent.database import AnalysisQueueFull, Database
from netagent.services.agents import agent_public_view
from netagent.services.ai_activity import ActivityTrace, traced_chat
from netagent.services.endpoint_evidence import collect, prepare, sanitize
from netagent.services.intelligence.store import Conflict

log = logging.getLogger(__name__)
PROMPT_VERSION = "endpoint-health-v1"
STATUSES_RUNNING = "'PENDING','COLLECTING','PREPARING','ANALYZING'"
MAX_ATTEMPTS = 3
MANUAL_KIND = "endpoint_recommendation"
PUBLIC_FIELDS = """id,agent_id,incident_id,origin,created_at,started_at,completed_at,start_epoch,end_epoch,hours,
                   next_attempt,attempts,status,model,prompt_version,health,error"""
Sentence = Annotated[str, Field(min_length=1, max_length=500, pattern=r"\S")]
Title = Annotated[str, Field(min_length=1, max_length=160, pattern=r"\S")]
Reference = Annotated[str, Field(min_length=1, max_length=80)]
Confidence = Literal["low", "medium", "high"]
Severity = Literal["info", "warning", "critical"]


class Structured(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False, str_strip_whitespace=True)


class Finding(Structured):
    title: Title
    category: Literal["cpu", "memory", "swap", "disk", "network", "service", "connectivity", "security", "data_quality"]
    kind: Literal["observation", "anomaly", "hypothesis"]
    severity: Severity
    description: Sentence
    evidence: list[Reference] = Field(min_length=1, max_length=6)
    start: float
    end: float
    confidence: Confidence
    possible_causes: list[Sentence] = Field(max_length=4)
    next_steps: list[Sentence] = Field(max_length=4)
    needs_more_data: bool


class Correlation(Structured):
    evidence: list[Reference] = Field(min_length=2, max_length=6)
    description: Sentence
    uncertainty: Sentence


class Recommendation(Structured):
    title: Title
    description: Sentence
    priority: Severity
    suggested_action: Sentence
    impact: Sentence
    confidence: Confidence
    evidence: list[Reference] = Field(min_length=1, max_length=6)


class HealthReport(Structured):
    health: Literal["healthy", "warning", "critical", "unknown"]
    summary: Sentence
    findings: list[Finding] = Field(max_length=8)
    correlations: list[Correlation] = Field(max_length=5)
    recommendations: list[Recommendation] = Field(max_length=6)


HEALTH_RESPONSE_FORMAT = {"type": "json_schema", "json_schema": {
    "name": "endpoint_health", "strict": True, "schema": HealthReport.model_json_schema(),
}}


def _check_capacity(sql, settings: Settings) -> None:
    count = sql.execute(f"SELECT COUNT(*) FROM endpoint_analyses WHERE status IN ({STATUSES_RUNNING})").fetchone()[0]
    if count >= settings.endpoint_analysis_max_pending:
        raise AnalysisQueueFull("صف تحلیل عامل پر است")


def _insert(sql, agent_id, actor, request_key, start, end, hours, now, *, incident=None) -> str:
    job_id = "epa_" + uuid4().hex
    sql.execute("""INSERT INTO endpoint_analyses(
        id,agent_id,incident_id,request_key,origin,actor,start_epoch,end_epoch,hours,created_at,next_attempt,status,prompt_version)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,'PENDING',?)""",
        (job_id, agent_id, incident, request_key, "automatic" if incident else "manual",
         actor, start, end, hours, now, now, PROMPT_VERSION))
    return job_id


def admit_manual(db: Database, settings: Settings, agent_id, actor, key, hours, start, end, now) -> str:
    sql = db._conn
    with db.transaction():
        if not sql.execute("SELECT 1 FROM endpoint_agents WHERE id=?", (agent_id,)).fetchone():
            raise KeyError(agent_id)
        previous = sql.execute("SELECT * FROM endpoint_analyses WHERE agent_id=? AND request_key=?", (agent_id, key)).fetchone()
        if previous:
            if previous["hours"] != hours or (hours is None and (previous["start_epoch"], previous["end_epoch"]) != (start, end)):
                raise Conflict("شناسهٔ درخواست برای بازهٔ دیگری ثبت شده است")
            return previous["id"]
        if hours is not None:
            end, start = now, now - hours * 3600
        same = sql.execute(f"""SELECT id FROM endpoint_analyses WHERE agent_id=?
            AND status IN ({STATUSES_RUNNING}) AND ((? IS NOT NULL AND hours=?)
                OR (start_epoch=? AND end_epoch=?)) LIMIT 1""", (agent_id, hours, hours, start, end)).fetchone()
        if same:
            raise Conflict("تحلیل همین بازه در صف یا در حال اجراست")
        _check_capacity(sql, settings)
        job_id = _insert(sql, agent_id, actor, key, start, end, hours, now)
        db.record_audit(actor=actor, action="endpoint.analysis.request", target=agent_id,
                        detail={"id": job_id, "start": start, "end": end})
        return job_id


def admit_automatic(db: Database, settings: Settings, anomaly, incident: int, now: float) -> None:
    if not settings.ai_analysis_enabled or not settings.llm_enabled:
        return
    sql = db._conn
    if sql.execute("SELECT 1 FROM endpoint_analyses WHERE incident_id=? AND origin='automatic'",
                   (incident,)).fetchone():
        return
    try:
        _check_capacity(sql, settings)
    except AnalysisQueueFull:
        return
    _insert(sql, anomaly["agent_id"], "endpoint-monitor", None, max(now - 86400, anomaly["first_at"] - 3600),
            now + 0.001, None, now, incident=incident)


def get(db: Database, agent_id: str, job_id: str) -> dict | None:
    with db.read_connection() as sql:
        row = sql.execute(f"""SELECT {PUBLIC_FIELDS},evidence,report,usage FROM endpoint_analyses
            WHERE agent_id=? AND id=?""", (agent_id, job_id)).fetchone()
    if row is None:
        return None
    result = dict(row)
    for column in ("evidence", "report", "usage"):
        result[column] = json.loads(result[column]) if result[column] else None
    return result


def list_jobs(db: Database, agent_id: str, limit: int, offset: int) -> tuple[list[dict], bool]:
    with db.read_connection() as sql:
        rows = sql.execute(f"""SELECT {PUBLIC_FIELDS},
            CASE WHEN json_valid(report) THEN substr(json_extract(report, '$.summary'), 1, 240) END AS summary,
            CASE WHEN json_valid(report) THEN json_extract(report, '$.findings[0].title') END AS first_finding
            FROM endpoint_analyses WHERE agent_id=?
            ORDER BY created_at DESC,id LIMIT ? OFFSET ?""", (agent_id, limit + 1, offset)).fetchall()
    return [dict(row) for row in rows[:limit]], len(rows) > limit


def _automatic_enabled(db: Database, settings: Settings) -> bool:
    return bool(settings.endpoint_auto_analysis_enabled and db.intel.mode() == "enforced"
                and db.intel.policy().correlation_enabled and db.security_ai_auto_enabled())


def _claim(db: Database, settings: Settings, now: float) -> dict | None:
    sql = db._conn
    with db.transaction():
        abandoned = sql.execute("""SELECT id,status,attempts FROM endpoint_analyses
            WHERE claim IS NOT NULL AND lease_until<=? ORDER BY lease_until LIMIT 8""", (now,)).fetchall()
        for old in abandoned:
            # A dispatch may have succeeded before the process stopped.
            retry = old["status"] != "ANALYZING" and old["attempts"] < MAX_ATTEMPTS
            sql.execute("""UPDATE endpoint_analyses SET status=?,claim=NULL,lease_until=NULL,completed_at=?,
                error='Analysis interrupted before completion' WHERE id=?""",
                ("PENDING" if retry else "FAILED", None if retry else now, old["id"]))
        origin = "" if _automatic_enabled(db, settings) else "AND origin='manual'"
        row = sql.execute(f"""SELECT * FROM endpoint_analyses WHERE status='PENDING' AND next_attempt<=? {origin}
            ORDER BY next_attempt,created_at LIMIT 1""", (now,)).fetchone()
        if row is None:
            return None
        job = dict(row)
        job.update(claim=uuid4().hex, attempts=row["attempts"] + 1)
        sql.execute("""UPDATE endpoint_analyses SET status='COLLECTING',started_at=COALESCE(started_at,?),
            attempts=?,claim=?,lease_until=?,error=NULL WHERE id=?""",
            (now, job["attempts"], job["claim"], now + 2 * settings.llm_timeout_seconds + 120, job["id"]))
        return job


def _save(db: Database, job: dict, **fields) -> bool:
    columns = ",".join(key + "=?" for key in fields)
    with db.transaction():
        result = db._conn.execute(f"UPDATE endpoint_analyses SET {columns} WHERE id=? AND claim=?",
                                  (*fields.values(), job["id"], job["claim"]))
        return bool(result.rowcount)


def validate_report(raw: str, snapshot: dict, job: dict) -> dict:
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > 48_000:
        raise ValueError("analysis output size exceeded")
    report = HealthReport.model_validate_json(raw)
    allowed = {row["ref"] for row in snapshot["evidence"]}
    for record in [*report.findings, *report.correlations, *report.recommendations]:
        if not set(record.evidence) <= allowed or len(set(record.evidence)) != len(record.evidence):
            raise ValueError("analysis cited invalid evidence")
    for item in report.findings:
        if not job["start_epoch"] <= item.start <= item.end <= job["end_epoch"]:
            raise ValueError("analysis cited an invalid time range")
    result = report.model_dump()

    def clean(value):
        if isinstance(value, dict):
            return {key: clean(item) for key, item in value.items()}
        if isinstance(value, list):
            return [clean(item) for item in value]
        return sanitize(value) if isinstance(value, str) else value

    return clean(result)


def _finish(db: Database, job: dict, report: dict, usage: dict | None = None, *, evidence=()) -> bool:
    with db.transaction():
        if not _save(db, job, status="COMPLETED", error=None, health=report["health"],
                     completed_at=time.time(), claim=None, lease_until=None,
                     usage=json.dumps(usage) if usage else None, report=json.dumps(report, ensure_ascii=False)):
            return False
        for index, recommendation in enumerate(report["recommendations"]):
            cited = set(recommendation["evidence"])
            related = {row.get("incident_id") or row.get("incident") for row in evidence
                       if row["ref"] in cited and row["type"] in {"anomaly", "incident"}}
            related.discard(None)
            incident_id = job["incident_id"] or (next(iter(related)) if len(related) == 1 else None)
            db.propose_ai_action(action_id="actn_" + uuid4().hex[:16], kind=MANUAL_KIND,
                rationale=recommendation["description"], source="endpoint-analysis",
                dedupe_key=f"{job['id']}:{index}",
                target={**recommendation, "agent_id": job["agent_id"],
                        "analysis_id": job["id"], "incident_id": incident_id, "execution": "manual"})
    return True


def _dispatch(db: Database, settings: Settings, llm, job: dict, messages, snapshot):
    trace = ActivityTrace(db, task_type="endpoint_health", model=getattr(llm, "model", settings.llm_model),
                          refs=[{"type": "endpoint_analysis", "id": job["id"]}], prompt_version=PROMPT_VERSION,
                          context_summary=f"{len(snapshot['evidence'])} endpoint evidence records")
    try:
        output = traced_chat(llm, messages, trace=trace, max_tokens=_output_tokens(settings),
                             response_format=HEALTH_RESPONSE_FORMAT if settings.llm_structured_outputs else None)
        report = validate_report(output, snapshot, job)
        # Healthy requires more than a lone counter, inventory or a quiet alert stream.
        available = {row["key"] for row in snapshot["evidence"]
                     if row["type"] == "metric" and row["summary"]["count"]}
        core = {"system.cpu.utilization", "system.memory.used_percent", "system.disk.filesystem.used_percent"}
        if report["health"] == "healthy" and not core <= available:
            report["health"] = "unknown"
            snapshot["limitations"].append("Health was set to unknown because core resource observations were incomplete.")
            _save(db, job, evidence=json.dumps(snapshot, ensure_ascii=False))
        usage = getattr(llm, "last_usage", None)
        tokens = {field: getattr(usage, field, None) for field in ("prompt_tokens", "completion_tokens", "total_tokens")}
        if _finish(db, job, report, {key: value for key, value in tokens.items() if isinstance(value, int)},
                   evidence=snapshot["evidence"]):
            trace.complete(outcome_summary=report["health"])
    except Exception as exc:
        trace.fail(type(exc).__name__, timeout=isinstance(exc, LLMTimeout))
        raise


def _output_tokens(settings: Settings) -> int:
    return min(2400, max(1, settings.llm_max_output_tokens), settings.endpoint_analysis_context_tokens // 3)


def process_one(db: Database, settings: Settings, llm) -> bool:
    if llm is None:
        return False
    job = _claim(db, settings, time.time())
    if job is None:
        return False
    try:
        model = getattr(llm, "model", settings.llm_model)
        agent = db.get_agent(job["agent_id"])
        job["agent_status"] = agent_public_view(agent, settings)["status"]
        package = collect(db, job, settings.agent_heartbeat_timeout_seconds,
                          metric_interval=settings.agent_metrics_interval_seconds)
        if not _save(db, job, status="PREPARING", model=model):
            return True
        budget = min(settings.llm_max_input_chars,
                     settings.endpoint_analysis_context_tokens - _output_tokens(settings) - 256)
        messages, snapshot = prepare(package, budget)
        snapshot["input_bytes"] = sum(len(item["content"].encode("utf-8")) for item in messages)
        if not _save(db, job, evidence=json.dumps(snapshot, ensure_ascii=False)):
            return True

        usable = any(row["type"] in {"anomaly", "heartbeat_gap", "incident", "state"} or
                     (row["type"] == "metric" and row["summary"]["count"]) for row in snapshot["evidence"])
        if not usable:
            _finish(db, job, {"health": "unknown", "summary": "شواهد زمانی کافی برای ارزیابی سلامت عامل وجود ندارد.",
                              "findings": [], "correlations": [], "recommendations": []})
            return True
        with db.transaction():
            if job["origin"] == "automatic" and not _automatic_enabled(db, settings):
                _save(db, job, status="PENDING", claim=None, lease_until=None, attempts=job["attempts"] - 1)
                return True
            if not _save(db, job, status="ANALYZING"):
                return True
        _dispatch(db, settings, llm, job, messages, snapshot)
    except (LLMUnavailable, ValidationError, ValueError) as exc:
        transient = isinstance(exc, (LLMBusy, LLMTimeout)) or type(exc) is LLMUnavailable
        retry = transient and job["attempts"] < MAX_ATTEMPTS
        if isinstance(exc, LLMTruncated):
            error = "پاسخ مدل پیش از کامل‌شدن گزارش به سقف توکن خروجی رسید."
        elif isinstance(exc, LLMStructuredUnsupported):
            error = "سرویس مدل از قالب ساختارمند پیکربندی‌شده پشتیبانی نمی‌کند."
        else:
            error = ("Model busy or temporarily unavailable" if transient else
                     "Model report or configured evidence context did not satisfy analysis limits")
        _save(db, job, status="PENDING" if retry else "FAILED", error=error, claim=None, lease_until=None,
              completed_at=None if retry else time.time(),
              next_attempt=time.time() + max(10, settings.llm_timeout_cooldown_seconds) * job["attempts"])
    except Exception as exc:
        log.warning("endpoint analysis %s failed (%s)", job["id"], type(exc).__name__)
        _save(db, job, status="FAILED", error="Endpoint analysis could not be completed",
              claim=None, lease_until=None, completed_at=time.time())
    return True
