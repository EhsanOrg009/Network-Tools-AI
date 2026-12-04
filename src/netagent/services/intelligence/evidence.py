"""Only allowlisted EVE metadata enters the model context. Raw EVE stays in events."""

from __future__ import annotations

import json
from typing import Annotated, Literal

from pydantic import Field

from .policy import Definition, Rule

Short = Annotated[str, Field(max_length=240)]
Sentence = Annotated[str, Field(min_length=1, max_length=600)]
Statements = Annotated[list[Sentence], Field(max_length=8)]


class Sample(Definition):
    alert_id: int
    event_id: int
    observed: float | None
    signature_id: int | None
    signature: Short | None
    category: Short | None
    severity: int | None
    action: Short | None
    src_ip: Short | None
    dest_ip: Short | None
    src_port: int | None
    dest_port: int | None
    proto: Short | None
    app_proto: Short | None
    flow_id: str | None


class GroupReference(Definition):
    id: int
    occurrences: int
    distinct_flows: int
    distinct_pairs: int
    severity: int | None
    signature_id: int | None
    reason: str
    alert_id: int


class MetricReference(Definition):
    """Extension contract for a rule with a verified endpoint-to-observation binding."""

    sample_id: int
    agent_id: Short
    resource_key: Short
    observed: float
    binding_evidence: Short


class Evidence(Definition):
    subject_id: int
    kind: Literal["GROUP", "INCIDENT"]
    revision: int
    reason: str
    status: str
    severity: int | None
    occurrences: int
    first_seen: float | None
    last_seen: float | None
    src_ip: Short | None
    dest_ip: Short | None
    sensor: Short | None = None
    ingress: Short | None = None
    direction: Short | None = None
    distinct_flows: int | None = None
    distinct_pairs: int | None = None
    first_alert: int | None = None
    latest_alert: int | None = None
    peak_alert: int | None = None
    revision_alert: int | None = None
    samples: list[Sample] = Field(max_length=20)
    groups: list[GroupReference] = Field(default_factory=list, max_length=20)
    rule: Short | None = None
    rule_definition: Rule | None = None
    correlation_reason: Short | None = None
    transition_reason: Short | None = None
    metrics: list[MetricReference] = Field(default_factory=list, max_length=20)


class Diagnosis(Definition):
    summary: Sentence
    observed_facts: Statements
    hypotheses: Statements
    alternative_hypotheses: Statements
    severity_assessment: Sentence
    confidence: Literal["unknown", "low", "medium", "high"]
    evidence_alert_ids: list[int] = Field(min_length=1, max_length=20)
    investigation_steps: Statements
    suggested_remediation: Statements
    missing_information: Statements
    change_since_previous: Sentence


def _clip(value):
    return value[:240] if isinstance(value, str) else value


def snapshot(store, sid, limit):
    sql, sub = store.sql, store.subject(sid)
    base = {
        k: sub[k]
        for k in ("kind", "revision", "status", "severity", "occurrences", "first_seen", "last_seen")
    }
    base.update(subject_id=sid, reason=sub["revision_reason"])
    if sub["kind"] == "GROUP":
        row = sql.execute("SELECT * FROM alert_groups WHERE id=?", (sid,)).fetchone()
        base.update(
            {
                k: _clip(row[k])
                for k in (
                    "src_ip",
                    "dest_ip",
                    "sensor",
                    "ingress",
                    "direction",
                    "distinct_flows",
                    "distinct_pairs",
                    "first_alert",
                    "latest_alert",
                    "peak_alert",
                    "revision_alert",
                )
            }
        )
        if row["archive_at"] <= store.clock():
            base["status"] = "ARCHIVED"
        ids = [row["peak_alert"], row["first_alert"], row["latest_alert"], *json.loads(row["samples"])]
        if sub["revision_reason"] in ("evidence", "escalation"):
            ids.insert(0, row["revision_alert"])
    else:
        row = sql.execute("SELECT * FROM incidents WHERE id=?", (sid,)).fetchone()
        groups = [
            dict(r)
            for r in sql.execute(
                """SELECT m.group_id AS id,g.signature_id,m.reason,m.alert_id,
                    s.occurrences,s.severity,g.distinct_flows,g.distinct_pairs FROM incident_members m
                    JOIN alert_groups g ON g.id=m.group_id JOIN intel_subjects s ON s.id=m.group_id
                    WHERE m.incident_id=? ORDER BY m.group_id DESC LIMIT ?""",
                (sid, limit),
            )
        ]
        recent = sql.execute(
            "SELECT reason FROM incident_history WHERE incident_id=? ORDER BY id DESC LIMIT 1", (sid,)
        ).fetchone()

        def witness(order):
            row = sql.execute(
                f"SELECT alert_id FROM incident_observations WHERE incident_id=? ORDER BY {order} LIMIT 1",
                (sid,),
            ).fetchone()
            return row[0] if row else None

        first = witness("observed,alert_id")
        latest = witness("observed DESC,alert_id DESC")
        peak = sql.execute(
            "SELECT alert_id FROM incident_observations WHERE incident_id=? AND severity IS ? "
            "ORDER BY observed,alert_id LIMIT 1",
            (sid, sub["severity"]),
        ).fetchone()
        peak = peak[0] if peak else None
        definition = sql.execute(
            "SELECT definition FROM correlation_rules WHERE rule_id=? AND version=?",
            (row["rule_id"], row["version"]),
        ).fetchone()[0]
        base.update(
            src_ip=row["src_ip"],
            dest_ip=row["dest_ip"],
            groups=groups,
            rule_definition=Rule.model_validate_json(definition),
            rule=f"{row['rule_id']}@{row['version']}",
            correlation_reason=row["description"],
            transition_reason=_clip(recent[0]),
            first_alert=first,
            latest_alert=latest,
            peak_alert=peak,
        )
        ids = [peak, first, latest, *(g["alert_id"] for g in groups)]
        base["metrics"] = [MetricReference(
            sample_id=entry["sample_peak"], agent_id=entry["agent_id"], observed=entry["peak_at"],
            resource_key=(entry["metric_key"] + " " + entry["resource_name"]).strip()[:240],
            binding_evidence="Authenticated Agent metric series",
        ) for entry in sql.execute("""SELECT a.agent_id,a.sample_peak,a.peak_at,m.metric_key,m.resource_name
            FROM endpoint_anomalies a JOIN metric_series m ON m.id=a.series_id
            WHERE a.incident_id=? ORDER BY a.last_at DESC,a.id DESC LIMIT ?""", (sid, limit))]
    samples = []
    for aid in list(dict.fromkeys(aid for aid in ids if aid is not None))[:limit]:
        # Deliberately omit raw_json, arbitrary metadata, URLs, application payload and credentials.
        row = sql.execute(
            """SELECT a.id AS alert_id,a.event_id,m.observed,a.signature_id,a.signature,a.category,
                          m.severity,a.action,a.src_ip,a.dest_ip,a.src_port,a.dest_port,a.proto,a.app_proto,m.flow_key AS flow_id
                          FROM alerts a JOIN alert_group_members m ON m.alert_id=a.id WHERE a.id=?""",
            (aid,),
        ).fetchone()
        fields = {k: _clip(value) for k, value in dict(row).items()}
        samples.append(Sample(**fields))
    return Evidence(**base, samples=samples)
