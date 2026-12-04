# Endpoint Intelligence

Open an Agent and select **عملکرد** for resource history, **ترافیک** for per-interface rates and optional connection snapshots, or **تحلیل سلامت** for anomalies and AI reports. Charts provide 1 hour, 24 hours, 7 days and 30 days. The Performance tab also offers 6 hours. Analysis accepts those four presets or a custom interval of 1 minute to 30 days.

## Telemetry and storage

Existing Agents submit authenticated Metric Store deliveries through the same durable Agent outbox. A delivery ID is scoped to the Agent and acknowledged atomically with its samples. CPU, RAM, swap, filesystem, disk I/O, interface counters and state, uptime, service state and supported sensors continue using the native collectors and their availability flags. Availability depends on the platform, configured collectors, allowlisted services and installed providers.

The monitoring scheduler advances a persisted sample-ID checkpoint in bounded transactions. It summarizes native numeric samples into UTC one-hour buckets in the same SQLite database. Each bucket records observed and usable counts, sum, observed minimum and maximum, the time and sample ID of the peak, and a five-percentage-point histogram for approximate P95 for percentages. A value of zero counts as an observation. Missing values do not contribute to arithmetic. Counter summaries contain rates derived from adjacent observations with compatible counter epochs, including exact unsigned counter deltas where provided. Resets and long gaps are missing intervals. Delayed gauges update their original hour. Counter observations arriving behind their series checkpoint do not revise previously summarized rates. The available raw intervals can still be read chronologically.

Long chart requests combine completed hourly buckets and bounded raw reads, then limit the chart to the requested number of points. Chart peaks remain visible alongside averages. Scheduled cleanup considers native numeric raw observations only after their hourly summary is durable. Administrator-confirmed cleanup applies the same protection to those observations. Old state samples and other Metric Store data retain the existing administrator-confirmed housekeeping policy. A partial hour outside raw retention may lack observations. Very recent data can appear in the dashboard before rollup processing catches up. Historical figures are sample-weighted, and counts and bounded reads are reflected in the evidence package.

Traffic uses the native per-interface history. The optional `--enable-traffic` feed retains a bounded collection of counter reports and snapshots of TCP connections when available. This feed has a separate retention limit and the Traffic tab displays up to seven days of its retained reports. A connection snapshot describes a moment on the monitored machine. The Agent telemetry contract covers host-local counters and momentary connection metadata.

## Detection and incident lifecycle

Continuous detection runs independently of AI. It uses configurable percentage thresholds with hysteresis, a moving traffic-rate baseline after 12 usable intervals, sustained error or drop rates, and observed service or link deterioration after a healthy state. Three consecutive abnormal observations trigger an episode by default. Two normal readings recover it. Missing readings and long gaps reset consecutive counts. Known counter resets and delayed observations cannot prove a new spike or recovery. Long historical backfill feeds rollups without generating a flood of current incidents. Reconnects record the observed heartbeat gap after the configured staleness threshold.

With Event Intelligence correlation enabled and its mode set to Shadow or Enforced, signals for the same Agent group into an existing incident by resource performance or network activity. Incident detail links to the Agent and displays measured evidence. An incident recovers after its final linked anomaly recovers. A recurrence can reopen a recovered incident during cooldown. Closing an incident suppresses creation of a replacement during cooldown. Metric episode state represents observations, while ACKNOWLEDGED and CLOSED record operator decisions through the same versioned incident lifecycle.

## Analysis and recommendations

An administrator request returns HTTP 202 with a durable job ID. The existing AI worker alternates endpoint work with security work and uses the shared LLM client, its request timeout and its concurrency limit. A job moves through Pending, Collecting, Preparing, Analyzing and Completed or Failed. Identical retries of a request key return its original ID. Temporary provider failures retry up to three attempts, with backoff. An expired lease requeues unfinished preparation. An interruption after possible dispatch becomes a failed job. Claim tokens fence stale writers. Cancellation is not exposed.

The worker packages current platform and Agent metadata, historical resource statistics and dated extrema, selected state and inventory changes, heartbeat gaps, metric incidents, overlapping anomaly windows, before-and-after summaries, optional connection counts, task state and prior report health. It sends bounded evidence records with stable references. It never needs to stream raw historical samples to the model. An evidence snapshot records selected references, omissions, read caps, missing metrics and security scope. The byte budget reserves configured output tokens and request overhead, and respects `LLM_MAX_INPUT_CHARS`. Small context configurations can fail before dispatch with a recorded error. Raw resource data that has aged out is represented only by retained rollups and evidence snapshots.

Reports validate structured severity, confidence, observations, hypotheses, correlations, time ranges and source references. Insufficient observed evidence yields Unknown without a model call. Time proximity alone cannot establish causation. EVE events lack a verified association to an enrolled Agent in this deployment model, so IP matches do not become attributed security evidence. The report records that limitation and does not provide a comprehensive security assessment. Raw EVE, task output, inventories, connection endpoints, screenshots and credentials are excluded from prompts.

Mode defaults to `disabled`. Explicit manual analysis works in all modes when the worker and LLM are enabled. Shadow mode allows correlation under its existing policy without endpoint model dispatch. Automatic endpoint calls require Enforced, Event Intelligence correlation, the existing security AI switch and the explicit `ENDPOINT_AUTO_ANALYSIS_ENABLED` setting. Only critical incident evidence can admit an automatic job, at most one per incident. Endpoint analysis has read-only evidence and model access.

Validated recommendations and their completed report commit together. **پیشنهادهای هوشمند** lists their priority, impact, confidence, evidence and source Agent, report and incident where available. Approving an endpoint recommendation records an audited manual follow-up decision. Declining records REJECTED. Legacy investigation proposals retain their existing explicit approval path. Screenshot and console operations still use the established signed task channel and opt-in controls.

## Configuration

| Environment setting | Default | Purpose |
|---|---:|---|
| `ENDPOINT_RAW_DAYS` | 8 | Start expiry of summarized native numeric raw data. Use 0 to disable scheduled raw cleanup. |
| `ENDPOINT_ROLLUP_DAYS` | 90 | Retention for hourly summaries, extended as needed by the scheduled raw policy. |
| `ENDPOINT_HISTORY_BATCH` | 512 | Input and housekeeping batch size, from 32 to 2000. |
| `ENDPOINT_ANOMALIES_ENABLED` | true | Enable continuous detection. |
| `ENDPOINT_CPU_THRESHOLD` / `ENDPOINT_MEMORY_THRESHOLD` | 85 / 90 | Percentages, from 60 to 99. |
| `ENDPOINT_SWAP_THRESHOLD` / `ENDPOINT_FILESYSTEM_THRESHOLD` | 80 / 90 | Percentages, from 60 to 99. |
| `ENDPOINT_ANOMALY_SAMPLES` | 3 | Consecutive abnormal samples, from 2 to 10. |
| `ENDPOINT_INCIDENT_COOLDOWN_SECONDS` | 1800 | Incident recurrence and suppression window. |
| `ENDPOINT_AUTO_ANALYSIS_ENABLED` | false | Opt in to eligible automatic endpoint reports. |
| `ENDPOINT_ANALYSIS_MAX_PENDING` | 16 | Total pending and running endpoint analyses. |
| `ENDPOINT_ANALYSIS_CONTEXT_TOKENS` | 16000 | Conservative sizing of the context allowance. Set it at or below the model's effective context limit. |

Use `AI_ANALYSIS_ENABLED` and `LLM_ENABLED` to make the background worker available. A low context budget, limited provider or disabled worker is visible in analysis state. Sustained throughput and rate thresholds are heuristics that warrant review. The endpoint ledger records a connection interruption only where actual heartbeat timestamps support it.

## Administrator API

Existing administrator bearer access covers all paths below. Agent credentials can submit telemetry through their existing endpoints, and cannot read these views. All evidence reads constrain Agent ID. Requests use Unix seconds with a half-open interval for metric observations.

| Method and path | Purpose |
|---|---|
| GET `/api/dashboard/v1/agents/{agent_id}/performance` | Supports the existing hours 1–168 and the 720-hour preset. Adds filesystem history, peak values and history bounds. |
| GET `/api/admin/v1/agents/{agent_id}/anomalies` | Page anomalies by hours, limit and offset. |
| POST `/api/admin/v1/agents/{agent_id}/analyses` | Submit a UUID `request_key` and `hours`, or the key with `start_epoch` and `end_epoch`. |
| GET `/api/admin/v1/agents/{agent_id}/analyses` | Page report history with current mode and worker availability. |
| GET `/api/admin/v1/agents/{agent_id}/analyses/{analysis_id}` | Read status, result, token usage when returned, coverage and evidence. |
| GET `/api/admin/v1/intelligence/subjects/{sid}` | Returns metric incident evidence and its Agent link for endpoint incidents. |
| GET `/api/admin/v1/ai-actions` | Adds a `kind` filter and `has_more` with existing status, limit and offset. |

Migration `018_endpoint_metric_history` installs hourly summaries and cursors. Migration `019_endpoint_anomalies` adds episode, metric-incident and heartbeat evidence tables. Migration `020_endpoint_analysis` adds durable jobs and proposal indexes. Startup applies them in order. Existing rows and Agent credentials are preserved and old numeric telemetry is summarized in background batches. Back up the SQLite database before upgrading. Preserve the database backup for rollback, especially if automatic cleanup has already removed raw data now represented by rollups. Older versions cannot display endpoint findings or understand their incident evidence. There is no automatic downgrade or destructive migration.
