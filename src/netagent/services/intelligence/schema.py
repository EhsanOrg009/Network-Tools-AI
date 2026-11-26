"""Additive schema installed by the numbered SQLite migration."""

from .policy import BUILTINS

DDL = """
CREATE TABLE IF NOT EXISTS intel_subjects (
 id INTEGER PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('GROUP','INCIDENT')),
 status TEXT NOT NULL, severity INTEGER, occurrences INTEGER NOT NULL DEFAULT 0,
 first_seen REAL, last_seen REAL, created_at REAL NOT NULL, updated_at REAL NOT NULL,
 revision INTEGER NOT NULL DEFAULT 1, revision_reason TEXT NOT NULL DEFAULT 'first'
);
CREATE INDEX IF NOT EXISTS intel_subject_time ON intel_subjects(kind,last_seen DESC,id DESC);
CREATE INDEX IF NOT EXISTS intel_subject_status ON intel_subjects(kind,status);
CREATE TABLE IF NOT EXISTS alert_groups (
 id INTEGER PRIMARY KEY REFERENCES intel_subjects, fingerprint TEXT NOT NULL, scope TEXT NOT NULL,
 policy_id TEXT NOT NULL, policy_version INTEGER NOT NULL,
 window_start INTEGER NOT NULL, window_end INTEGER NOT NULL, archive_at REAL NOT NULL, timely INTEGER NOT NULL,
 signature_id INTEGER, signature TEXT, category TEXT, sensor TEXT, ingress TEXT, direction TEXT,
 src_ip TEXT, dest_ip TEXT, proto TEXT, app_proto TEXT, src_port INTEGER, dest_port INTEGER,
 distinct_flows INTEGER NOT NULL DEFAULT 0, distinct_pairs INTEGER NOT NULL DEFAULT 0,
 escalations INTEGER NOT NULL DEFAULT 0, max_rev INTEGER, dispositions TEXT NOT NULL DEFAULT '[]',
 first_alert INTEGER REFERENCES alerts, latest_alert INTEGER REFERENCES alerts, peak_alert INTEGER REFERENCES alerts,
 revision_alert INTEGER REFERENCES alerts, samples TEXT NOT NULL DEFAULT '[]', UNIQUE(fingerprint,window_start)
);
CREATE TABLE IF NOT EXISTS alert_group_members (
 alert_id INTEGER PRIMARY KEY REFERENCES alerts, group_id INTEGER NOT NULL REFERENCES alert_groups,
 observed REAL, flow_key TEXT, pair_key TEXT, escalated INTEGER NOT NULL, severity INTEGER
);
CREATE INDEX IF NOT EXISTS intel_members_time ON alert_group_members(group_id,observed DESC,alert_id DESC);
CREATE INDEX IF NOT EXISTS intel_members_flow ON alert_group_members(group_id,flow_key);
CREATE INDEX IF NOT EXISTS intel_members_pair ON alert_group_members(group_id,pair_key);
CREATE TABLE IF NOT EXISTS correlation_rules (
 rule_id TEXT NOT NULL, version INTEGER NOT NULL, definition TEXT NOT NULL, current INTEGER NOT NULL,
 PRIMARY KEY(rule_id,version)
);
CREATE UNIQUE INDEX IF NOT EXISTS intel_current_rule ON correlation_rules(rule_id) WHERE current=1;
CREATE TABLE IF NOT EXISTS intel_rule_windows (
 rule_id TEXT NOT NULL, version INTEGER NOT NULL, identity TEXT NOT NULL, bucket INTEGER NOT NULL,
 expires REAL NOT NULL, witnesses TEXT NOT NULL, PRIMARY KEY(rule_id,version,identity,bucket),
 FOREIGN KEY(rule_id,version) REFERENCES correlation_rules
);
CREATE INDEX IF NOT EXISTS intel_rule_expiry ON intel_rule_windows(expires);
CREATE TABLE IF NOT EXISTS incidents (
 id INTEGER PRIMARY KEY REFERENCES intel_subjects, rule_id TEXT NOT NULL, version INTEGER NOT NULL,
 identity TEXT NOT NULL, bucket INTEGER NOT NULL, title TEXT NOT NULL, description TEXT NOT NULL,
 src_ip TEXT NOT NULL, dest_ip TEXT NOT NULL, reopen_count INTEGER NOT NULL DEFAULT 0,
 state_version INTEGER NOT NULL DEFAULT 1, state_at REAL NOT NULL, actor TEXT,
 UNIQUE(rule_id,version,identity,bucket), FOREIGN KEY(rule_id,version) REFERENCES correlation_rules
);
CREATE TABLE IF NOT EXISTS incident_members (
 incident_id INTEGER NOT NULL REFERENCES incidents, group_id INTEGER NOT NULL REFERENCES alert_groups,
 reason TEXT NOT NULL, added_at REAL NOT NULL, alert_id INTEGER NOT NULL REFERENCES alerts,
 PRIMARY KEY(incident_id,group_id)
);
CREATE INDEX IF NOT EXISTS intel_group_incidents ON incident_members(group_id,incident_id);
CREATE TABLE IF NOT EXISTS incident_observations (
 incident_id INTEGER NOT NULL REFERENCES incidents, alert_id INTEGER NOT NULL REFERENCES alert_group_members(alert_id),
 observed REAL NOT NULL, reason TEXT NOT NULL, severity INTEGER, PRIMARY KEY(incident_id,alert_id)
);
CREATE INDEX IF NOT EXISTS intel_obs_time ON incident_observations(incident_id,observed,alert_id);
CREATE INDEX IF NOT EXISTS intel_obs_peak ON incident_observations(incident_id,severity,observed,alert_id);
CREATE TABLE IF NOT EXISTS incident_history (
 id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL REFERENCES incidents, status TEXT NOT NULL,
 at REAL NOT NULL, actor TEXT NOT NULL, reason TEXT NOT NULL, alert_id INTEGER REFERENCES alerts
);
CREATE INDEX IF NOT EXISTS intel_incident_history ON incident_history(incident_id,id);
CREATE TABLE IF NOT EXISTS intel_decisions (
 subject_id INTEGER NOT NULL REFERENCES intel_subjects, mode TEXT NOT NULL, revision INTEGER NOT NULL,
 reason TEXT NOT NULL, outcome TEXT NOT NULL, first_at REAL NOT NULL, last_at REAL NOT NULL,
 next_eligible REAL, hits INTEGER NOT NULL DEFAULT 1,
 PRIMARY KEY(subject_id,mode,revision,reason,outcome)
);
CREATE INDEX IF NOT EXISTS intel_gate_admission ON intel_decisions(subject_id,mode,outcome,last_at DESC);
CREATE TABLE IF NOT EXISTS intel_analyses (
 id INTEGER PRIMARY KEY, subject_id INTEGER NOT NULL REFERENCES intel_subjects,
 revision INTEGER NOT NULL, origin TEXT NOT NULL, reason TEXT NOT NULL, status TEXT NOT NULL,
 priority INTEGER NOT NULL, created_at REAL NOT NULL, started_at REAL, completed_at REAL, duration_ms REAL,
 attempts INTEGER NOT NULL DEFAULT 0, provider_failures INTEGER NOT NULL DEFAULT 0,
 next_retry REAL NOT NULL DEFAULT 0, provider_outage INTEGER NOT NULL DEFAULT 0, error TEXT, claim TEXT,
 model TEXT, prompt_version TEXT NOT NULL, fingerprint TEXT NOT NULL, evidence TEXT NOT NULL, result TEXT,
 investigation_id INTEGER REFERENCES investigations, request_key TEXT UNIQUE
);
CREATE UNIQUE INDEX IF NOT EXISTS intel_auto_revision ON intel_analyses(subject_id,revision) WHERE origin='automatic';
CREATE INDEX IF NOT EXISTS intel_queue ON intel_analyses(status,next_retry,priority);
CREATE INDEX IF NOT EXISTS intel_subject_analysis ON intel_analyses(subject_id,id DESC);
"""


def migrate(connection):
    # executescript would commit the migration runner's enclosing transaction.
    for statement in DDL.split(";"):
        if statement.strip():
            connection.execute(statement)
    for rule in BUILTINS:
        connection.execute(
            "INSERT OR IGNORE INTO correlation_rules VALUES(?,?,?,1)",
            (rule.rule_id, rule.version, rule.model_dump_json()),
        )
