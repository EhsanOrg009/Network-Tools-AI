# Monitoring foundation and event observability

NetworkTools-ai now has a native monitoring foundation on its existing SQLite/WAL backend. It remains an independent platform; Zabbix is a conceptual reference, with no installation, integration, or runtime dependency. This phase prepares event intelligence without adding incident correlation or changing the existing security AI analysis policy.

| Capability | Status | Delivered behavior |
|---|---|---|
| Metric Engine and SQLite adapter | Fully implemented | Definitions, resource series, typed samples, latest values, queries, and delivery receipts |
| Generic monitoring scheduler | Fully implemented | Durable schedules, bounded shared workers, overlap prevention, retries, restart recovery, and shutdown |
| Endpoint telemetry contract | Fully implemented | Enrolled-agent authentication, fixed delivery IDs, durable offline buffering, and acknowledgments |
| Built-in endpoint hardware collection | Partially implemented | Memory, Linux load average, and existing per-interface counters; unavailable values stay unknown |
| Event and AI observability | Fully implemented | Persistent counters, hourly frequency, repetition measurements, real model calls, usage coverage, and queue age |
| Safe retention foundation | Fully implemented | Preview, explicit administrator confirmation, finite batches, evidence protection, and atomic audit |
| Dedicated time-series backend | Designed but not implemented | `MetricStore` is the replacement boundary; cross-backend delivery and retention need an adapter |
| Advanced collectors, incident correlation, and semantic AI gating | Intentionally postponed | No new automatic analysis policy, suppression, or autonomous network action |

**Metric storage.** A Metric Item describes a stable key, type, unit, recommended interval, preferred collection source, resource category, and metadata. Nineteen standard definitions cover CPU, memory, swap, disks, network interfaces, service state, and server ICMP. A definition does not imply that its collector exists. Unknown, valid keys can acquire a numeric fallback definition; custom text/state metrics should be registered before ingestion. Disabled items reject new samples. Type and unit cannot change after telemetry has been accepted, including after sample retention; use a new key for a different measurement.

A Metric Series identifies `(metric_key, agent_id, host_ip, resource_type, resource_name)`. A unique expression index also enforces identity when an optional agent or host is NULL. `eth0` and `eth1`, separate disks, filesystems, services, and CPU resources therefore have separate series. Collectors must supply the resource category/name and device identity explicitly. The preferred collection source is descriptive configuration, not an authorization grant.

```mermaid
erDiagram
    metric_items ||--o{ metric_series : defines
    endpoint_agents o|--o{ metric_series : optional_registered_source
    metric_series ||--o{ metric_samples : stores
    endpoint_agents ||--o{ metric_delivery_receipts : acknowledges
    metric_series {
        int id PK
        string metric_key FK
        string agent_id FK
        string host_ip
        string resource_type
        string resource_name
        float last_epoch
    }
    metric_samples {
        int id PK
        int series_id FK
        float ts_epoch
        float value_numeric
        string value_text
    }
```

The agent relationship remains a foreign key to `endpoint_agents(id)`. Agent API ingestion requires its enrolled bearer credential; administrator credentials cannot submit as an agent. Revocation invalidates the old credential. Server collectors may use `agent_id=NULL` and a numeric `host_ip`; they do not require a fabricated endpoint identity. Pre-enrollment telemetry is unsupported.

Samples contain UTC epoch seconds and a normalized UTC ISO timestamp, source, bounded JSON metadata, and numeric/text values. Naive ISO timestamps mean UTC. Invalid, non-finite, out-of-range datetime, or conflicting timestamp inputs are rejected. Numeric/counter/rate/gauge values must be finite, counters cannot be negative, text strings retain leading zeros, and boolean states can have both numeric and textual representations. Explicit typed values take precedence over the generic scalar `value`. Metadata is limited to 16 KiB and text to 4,096 characters.

`first_seen_at` records series creation. `last_epoch=NULL` means no sample has been accepted, irrespective of the creation-time placeholder in `last_seen_at`. Each accepted sample is stored in history; one atomic conditional UPDATE replaces the cache only when there is no accepted timestamp or the incoming timestamp is greater than or equal to it. Equal timestamps use the last accepted submission; older samples enter history without replacing newer numeric, text, or NULL values. Query ties use descending sample ID. Sample retention keeps the series and its latest cache.

**Endpoint contract.** `POST /api/agent/v1/metrics` accepts 1–500 samples. The default body limit is 256 KiB, enforced before JSON parsing. The server derives `agent_id` from the credential and forces `source=agent`, ignoring supplied agent/host identity overrides.

```json
{
  "delivery_id": "met_example_delivery_01",
  "samples": [
    {
      "metric_key": "system.memory.used_percent",
      "resource_type": "host",
      "value_numeric": 45.2,
      "timestamp": "2026-11-23T09:00:00+00:00"
    },
    {
      "metric_key": "network.interface.rx_bytes",
      "resource_type": "interface",
      "resource_name": "eth0",
      "value_numeric": 1024500,
      "timestamp": "2026-11-23T09:00:00+00:00"
    }
  ]
}
```

A keyed batch commits samples, cache updates, and a compact receipt together. Invalid keyed batches roll back entirely and receive no acknowledgment. Repeating the same ID/content returns the original acknowledgment without storing again, even if the original response was lost or samples have been retained away. Different content under the same agent/ID returns 409. An acknowledgment contains `status=stored`, the authenticated `agent_id`, and the exact `delivery_id`. Unkeyed callers retain the per-sample `stored`, `series_updated`, and `errors` contract; they must inspect errors and do not get delivery deduplication. Responses include 401/403 for invalid/revoked credentials, 409 for conflicting IDs or disabled telemetry, 413 for body limits, and 422 for invalid input. Non-finite diagnostic input is serialized safely in validation errors and is never accepted as a sample.

The standalone endpoint agent extends its existing private `ResultSpool` database with a metric outbox and reuses the existing delivery worker. It freezes timestamps/IDs before HTTP, retains unacknowledged batches through restart, retries with bounded backoff, and removes a payload only after an identity-matching acknowledgment. Telemetry reserves task capacity and pauses collection when its bound is reached; it never evicts pending task results or telemetry. Signed tasks, enrollment, inventory, and optional traffic APIs remain in use.

Heartbeat advertises `metrics_enabled`, `metrics_interval_seconds`, and `max_metric_payload_bytes`. A server without this advertisement does not trigger automatic metric collection. A previously advertised capability can continue collecting offline after restart. Local `--disable-metrics` prevents automatic collection; `--metrics-interval` supplies the initial cadence, which the server can update. Memory/interface collectors are shared with inventory/traffic collection. CPU utilization from a single `/proc/stat` read remains unavailable; load average is a separate measurement. Windows currently provides memory and byte counters; additional interface counters are emitted only when available.

**Scheduler.** The app owns one `MonitoringScheduler` and injects its existing `JobManager`; the scheduler does not create another worker pool. Built-in handlers are `server_icmp` and explicitly labeled `synthetic`. ICMP uses the existing bounded `ping` collector and the existing authorized scope, records actual latency/loss, and reports unavailable tools as a collection failure. Synthetic samples use a separate resource identity and are not evidence of physical device health. Other target types require `register_handler()` before use; agent-task, TCP, and SNMP collectors are extension points.

Schedules persist selected keys, interval, next due time, result/error, retry count, run token, and job ID. The due loop bounds dispatch, uses a durable owner token plus an in-process guard, and includes queued jobs in its capacity. Manual runs use the same claim. A deadline/cancellation cannot release overlap protection while the callable still runs. On completion, the next run advances from completion time; missed intervals are skipped rather than replayed. Failures use a bounded retry delay, reset on success. Queue saturation and invalid metric output are recorded as failures. Ingestion failures roll back a collector's sample batch.

Startup marks interrupted claims and waits one normal interval before collecting again. Shutdown stops admission, signals cooperative cancellation without waiting on a blocked job claim, joins outside the scheduler lock, and reports whether workers stopped. The app closes the database only after all owners stop. Custom collectors must use bounded operations and job checkpoints; Python cannot forcibly terminate an arbitrary uncooperative thread. Deployment supports one application process, not multiple independent ASGI workers.

Metric Item intervals are recommendations. Actual endpoint cadence is currently global per agent; actual scheduled cadence belongs to each schedule. Separate schedules can collect different key sets at different intervals. A per-item endpoint planner is postponed. Schedules can be updated through the service API; the HTTP API currently exposes creation, listing, manual dispatch, and deletion. Deleting a schedule removes future runs; an already dispatched collector may finish.

**Observability.** Administrator-only `GET /api/dashboard/v1/event-stats` exposes retained event totals/by type, alert totals/by signature/severity, 24 UTC hourly frequency buckets, and read-only repeated-alert groups using `(signature_id, src_ip, severity)`. Frequency uses valid event timestamps; ingestion buckets use server handling time. Exact duplicate skips remain separate from multiple distinct alerts that match the same grouping fields. No records are merged, suppressed, or excluded from AI because of these measurements.

Committed EVE polls update one hourly ingestion bucket and persistent lifetime counters in the same transaction as events/cursor progress. Reopening the database does not reset them. Bucket pruning preserves lifetime totals. Counters cover the instrumented period; they do not invent duplicate attempts before tracking began. Event totals describe retained rows; `lifetime_events_ingested` describes committed ingestion since its reported tracking start.

AI counters reuse `ai_activity` and actual lifecycle callbacks. A trace counts one activity attempt; one batch trace may cover multiple alerts. `MODEL_CALL_STARTED` fires after the client lock/cooldown check immediately before a provider invocation. Busy deferrals therefore do not count an unsent request; stream-to-plain fallback counts both invocations and any real usage from each. `ANALYSIS_DEFERRED` records the existing retry decision while keeping existing activity/queue status behavior. Per-alert results remain available through queue status counts. The dashboard labels both new milestones in Persian.

Persistent AI totals/buckets distinguish single-alert, batch, and other tasks and include outcomes and measured activity duration. They begin at the reported instrumentation timestamp. Legacy retained activity/token fields remain visible separately, with unknown historical model-call count. Prompt/completion sums include only the values actually provided; missing values are NULL. Total-token sums cover complete prompt/completion pairs, and coverage/partial flags identify incomplete accounting. Unknown usage is not estimated. Repeated termination/close calls do not inflate counters.

Queue depth/oldest age include durable intake and retryable failures, with processing reported separately. Repetition groups count a shared activity/provider call once, using the existing `alert_id` reference contract. Observability follows the existing analysis policy described in [security-ai-policy.fa.md](security-ai-policy.fa.md); it does not enable, disable, or replace that policy.

**Configuration.** Existing environment settings remain supported. New settings are:

| Setting | Default | Meaning |
|---|---|---|
| `AGENT_METRICS_ENABLED` | `true` | Accept/advertise endpoint telemetry |
| `AGENT_METRICS_INTERVAL_SECONDS` | `60` | Endpoint batch cadence, 5–86,400 seconds |
| `METRIC_MAX_PAYLOAD_BYTES` | `262144` | Sample request body cap, 4 KiB–4 MiB |
| `MONITORING_SCHEDULER_ENABLED` | `true` | Start the periodic scheduler loop |
| `MONITORING_SCHEDULER_POLL_SECONDS` | `5` | Due-loop polling, 0.1–300 seconds |
| `MONITORING_SCHEDULER_MAX_JOBS` | `4` | Bound owned queued/running schedules |
| `OBSERVABILITY_BUCKET_HOURS` | `2160` | Bucket history, 24–8,760 hours; lifetime totals survive |

Existing `JOB_WORKERS`, `JOB_QUEUE_SIZE`, `JOB_TIMEOUT_SECONDS`, and `JOB_SHUTDOWN_SECONDS` govern the shared worker pool. Item/schedule configuration is durable in SQLite. Scheduler enablement controls the background loop; administrator manual dispatch remains explicit.

**Safe housekeeping.** Retention is an administrator operation, not a default automatic evidence deletion task. `POST /api/admin/v1/retention/preview` always performs a dry run. `POST /api/admin/v1/retention/apply` requires an authenticated administrator and literal `confirmed=true`, `dry_run=false`; unknown policy fields are rejected.

| Policy field | Default | Eligible data |
|---|---|---|
| `keep_non_alert_events_days` | `null` | Explicit opt-in for old non-alert events; alert class, linked alerts, same-flow context, and malformed evidence are excluded |
| `keep_metric_samples_days` | `30` | Old metric samples; series/latest cache/receipts remain |
| `keep_finished_background_jobs_days` | `14` | Finished `monitoring` jobs without an active schedule claim; investigation/other jobs remain |
| `keep_ai_activity_records` | `1000` | Old ended operational traces without references; live, security, and referenced traces remain |
| `batch_size` | `500` | 1–2,000 deletions per batch/category |
| `max_batches` | `1` | 1–10 batches per category/request |

Each retention category can be disabled with NULL. The bounded operation uses one cutoff and transaction for deletions and successful administrative audit. Any cleanup/audit failure rolls back deletion; failed-run auditing is attempted separately and errors remain visible. Results include run ID, duration, deleted/remaining counts, and `more_eligible`. A new manager/database session can continue remaining rows safely. Preview is a current count, not a locked authorization token for a later run.

Alerts, raw alert JSON, associated flow evidence, analysis/history, investigations, referenced AI traces, audit records, enrolled identities, and delivery receipts are not cleanup targets. Existing inventory/traffic retention remains separate. Default raw JSON is neither compacted nor removed. Housekeeping does not VACUUM the database; freed pages can be reused. Operational AI tracing retains its existing bounded pruning behavior with the new evidence/live protections. Protected evidence, series/catalog cardinality, and receipt tombstones can still grow; their lifecycle and any future destructive historical operation require a separate explicit design and approval.

**Migrations.** Initialization applies ordered, marked migrations, with rollback on failure. `005_monitoring_foundation` creates/seeds the foundation. `006_metric_series_integrity` restores the registered-agent FK, nullable sample timestamp, and unique resource identity. SQLite rebuilds only the series table when necessary, preserving IDs, sample references, and AUTOINCREMENT high-water mark. Orphans/duplicate identities stop the upgrade for explicit review; they are never silently removed or merged, and no agents are invented. `foreign_key_check` validates references and FK enforcement is restored before workers start.

`007_metric_delivery_receipts`, `008_monitoring_schedule_jobs`, `009_bounded_observability`, `010_metric_latest_sample_repair`, and `011_housekeeping_evidence_index` add receipts, execution fields, counters, cache reconciliation, and the alert-flow index. The separate `010` marker repairs an installation that already applied an earlier nullable schema; editing an applied migration file alone does not change its table/cache. Cache reconciliation uses the newest accepted sample, with ID as the equality tie-breaker, while keeping cached state if history was pruned. An empty legacy NULL cache without accepted history cannot establish a sample timestamp from creation time. Raw events/alerts/sample evidence are preserved. Development validation uses temporary databases and does not open an operator database.

**Extension limits.** Numeric storage is SQLite REAL, so very large integer counters do not guarantee exact precision beyond 2^53. Queries currently return bounded recent rows without a full time-series rollup/downsampling API. Per-device cardinality limits, a distributed scheduler, pending telemetry, advanced CPU/swap/disk/service/device collectors, SNMP/TCP scheduler handlers, a hardware dashboard, event aggregation, incident correlation, semantic analysis gating, and autonomous management are not delivered in this phase. A future storage adapter must preserve latest-value, delivery, authorization, and evidence-retention guarantees.

**Validation commands.** Run from the repository root:

Write transactions reserve `BEGIN IMMEDIATE` before reading state to update, preventing WAL snapshot-upgrade conflicts between connections. Tests bind app-owned services to one fixture connection and also exercise competing SQLite connections. The validated working tree on 2026-11-23 passed 666 Python tests (4 existing live-Ollama opt-in skips), 58 focused metric/event/retention tests, and 70 dashboard tests across 14 files; the dashboard build succeeded.

```bash
.venv/bin/python -m pytest -q tests/test_metric_engine.py tests/test_event_observability.py tests/test_retention.py
.venv/bin/python -m pytest -q
```

Run `npm test` and `npm run build` in `dashboard/`. In a fresh checkout, build the dashboard before the full Python suite because an existing security-policy test reads the built SPA route. Pytest discovery is scoped to this project's `tests/`, excluding unrelated projects under the ignored `data/codex-work/` workspace. Default tests use temporary databases, fake provider responses, and mocked probes; live Ollama tests retain their existing explicit opt-in skips. No real network scans or live model dependency are required.

The subsequent endpoint phase adds the native collectors, per-resource bounds, performance tab and bucketed histories. [Advanced endpoint monitoring](endpoint-monitoring.md)
