# Advanced endpoint monitoring — operating contract

Open **Dashboard → Agents → an endpoint → عملکرد** to inspect current measurements, collection health and history. The page reads the administrator performance API backed by the existing Metric Items, Series and Samples. Endpoint enrollment, ResultSpool, SQLite/WAL, the MonitoringScheduler and retention continue to own the delivery path.

## Collection and delivery

```mermaid
flowchart LR
    OS[Native OS observations] --> Collector[Linux or Windows platform collector]
    Collector --> Normalize[Shared normalization and resource identity]
    Policy[Existing MonitoringScheduler item policy] --> Normalize
    Normalize --> Outbox[Existing ResultSpool metric outbox]
    Outbox --> API[Authenticated Agent API]
    API --> Store[Existing MetricStore and SQLite/WAL]
    Store --> Query[Read-only performance and history API]
    Query --> Dashboard[Agent Detail performance and history]
```

The standalone agent remains standard-library-only. CPU, memory/swap and interface observations are shared within each due category. Native reads never access a database. One fixed collection worker uses the existing endpoint worker lifecycle; poll requests coalesce through a wake flag. Heartbeat and task polling do not execute these new native collectors synchronously. Delivery stays with the existing result worker. Missed intervals produce one current observation, without a backlog of stale collection jobs. Native subprocesses use `shell=False`, fixed executable paths, static scripts/arguments, 5–8 second typical deadlines, bounded stdout (256 KiB) and stderr (4 KiB), and UTF-8 output. A local kernel I/O call cannot be forcibly stopped by Python; the worker protects the poll loop and shutdown does not close an owned spool while workers remain alive.

Linux uses proc/sysfs, `statvfs`, and one read-only `systemctl show` call for the configured services. Windows uses GetSystemTimes/native processor performance information, GlobalMemoryStatusEx, GetTickCount64, drive/volume APIs and read-only SCM query rights. Built-in CIM/NetAdapter providers supply optional pagefile, disk and network statistics. Provider absence, permission errors or missing properties yield unavailable states, not fabricated zeroes. Windows runtime behavior has been checked with native API mocks and documented property names, **not on a physical Windows system**. Windows CPU utilization/per-core readings are conservatively unsupported above 64 logical processors when a complete native processor group cannot be established.

## Metric semantics

CPU utilization derives from successive valid cumulative counters. The first observation, non-positive elapsed time, reset, malformed input or decreasing component yields NULL/unavailable. Linux sums the eight base CPU fields without adding guest/guest_nice again; busy time excludes idle and iowait. Idle and iowait percentages remain separate. Linux load averages represent 1/5/15 minutes; Windows processor queue length is a separate gauge.

RAM used = total physical memory − available physical memory. Linux MemAvailable is preferred to MemFree. An explicitly labelled old-kernel estimate is used only with the required free/buffers/cache fields. Windows physical RAM comes from GlobalMemoryStatusEx, with a fixed CIM fallback. Linux swap uses SwapTotal/SwapFree; Windows pagefile capacity/usage comes from Win32_PageFileUsage in MiB precision. Windows commit limit is not treated as pagefile size. A configured capacity of zero has known zero byte values and an unavailable percentage, with `not_configured` status.

Filesystem total = blocks × fragment size, used = total − all free blocks, and available = blocks available to the collecting account. Reserved free space and quotas can make used + available less than total. Zero capacity has no percentage. Permission errors and disappearing mounts do not stop other resources. Pseudo, temporary, container overlay and known remote filesystem types are excluded by default. Windows fixed drives are the default; optional removable/remote drive policies exist. Windows metadata `fstype` currently identifies the drive category, not an NTFS/ReFS filesystem format.

Disk I/O and network byte/packet/error/drop values are cumulative counters. Linux disk sectors are always scaled by 512 bytes. Only whole devices are selected; partitions, dm/md, loop/ram/zram and other excluded layers are not summed with underlying disks. Windows raw PhysicalDisk fields named Persec are cumulative raw provider counters, not precomputed rates; no disk time/busy counter is claimed for Windows.

MetricStore owns stored counter-rate derivation. Current agents send monotonic observation time and a counter epoch that changes across restart, reset, absence or replacement. NULLs and invalid elapsed time break continuity. Legacy observations without either clock field can use labelled `legacy_utc` elapsed time. Latest rates use the latest two observations; a reset cannot expose an older valid rate as current. Historical rates use interval averages between bounded retained observations and preserve epoch gaps. SQLite numeric caches remain REAL; native uint64 decimal metadata preserves exact deltas above 2^53. API clients requiring exact raw totals must use `counter_value_decimal`.

Network bandwidth utilization is approximately `max(RX bps, TX bps) / nominal link bps × 100` for full duplex. Both traffic directions, fresh observations and an explicitly reliable current link speed are required. Unknown, asymmetric, virtual/unreliable or stale link capacity does not produce utilization. No default speed is assumed and results above capacity are not clamped into a healthy percentage.

## Resource identity and discovery

The existing Metric Series identity remains `(metric_key, authenticated_agent_id, host_ip, resource_type, resource_name)`. Host resources have an empty name. CPU resources are canonical `cpuN` names. Filesystem identities hash normalized mount/device/fsid or native Windows volume GUID; display names remain mount paths or drive letters. Interfaces use Windows GUIDs or native Linux index/permanent-address/device information, with a bounded name fallback when identity fields are unavailable. IP addresses are inventory context, never sole interface identities. Randomly assigned MAC addresses do not create new identities by themselves.

Disk resources identify an appropriate logical OS block device/Windows disk number, rather than a hardware asset serial. Linux kernel generations are recorded when diskseq/boot information is available and prevent rate continuity across a changed device instance. Detecting a physical replacement in an identical Windows disk slot while the agent is offline is not fully implemented. Hardware serial numbers are not collected. Readable sensors use native device/channel identity; specific CPU/disk sensor attribution is postponed.

Discovery extends existing inventory and Metric Series creation. Interface index/GUID and explicitly configured local services are included in the existing inventory payload. Successful discovery marks vanished resources unavailable/inactive without deleting history. Failed observations clear current values while preserving the timestamp of the last successful measurement. Lifetime series/resource ceilings bound growth; old histories are preserved. Reaching a ceiling refuses new identities atomically. Per-resource limits include 512 CPU series identities, 128 interfaces/disks/filesystems, 64 services/sensors, and 16 collectors; current collection/display limits are smaller (256 cores, 64 disks/interfaces/filesystems, 32 services/sensors).

## Configuration and intervals

Heartbeat projects enabled native Metric Items through the existing MonitoringScheduler. Each item keeps its configured cadence; a category snapshot serves multiple due items. `metric_items`, `metric_intervals` and the service allowlist are persisted in the agent state for offline restart. Effective native intervals are 5–86,400 seconds. Default examples are CPU/network 15s, RAM/swap/services 30s and filesystems/sensors 60s. Existing disk byte items retain their foundation 60s interval unless changed; other disk I/O items commonly use 15s. Collector status accompanies observations. Administrator intervals and disabled items are not reset by migration.

| Configuration | Meaning |
|---|---|
| `AGENT_METRICS_ENABLED` | Existing server acceptance and capability advertisement |
| `AGENT_METRICS_INTERVAL_SECONDS` | Global cadence for legacy agents/policies |
| `METRIC_MAX_PAYLOAD_BYTES` | Existing request cap; default 262144 |
| `AGENT_MONITORED_SERVICES` | Explicit server allowlist, comma-separated, no default services |
| `NETAGENT_MONITORED_SERVICES` / `run --services` | Explicit local allowlist; combined maximum 32 |
| `AGENT_METRIC_MAX_SERIES` | Per-agent lifetime series bound, default 8192 |
| `AGENT_METRIC_MAX_RESOURCES` | Per-agent lifetime resource bound, default 1024 |
| `ENDPOINT_FS_EXCLUDE_TYPES` / `ENDPOINT_FS_EXCLUDE_PREFIXES` | Additional exclusions |
| `ENDPOINT_FS_INCLUDE_TYPES` | Explicitly include otherwise excluded types, e.g. overlay |
| `ENDPOINT_FS_INCLUDE_REMOTE` / `ENDPOINT_FS_INCLUDE_REMOVABLE` | Opt in to applicable remote/removable storage |

For example, update an existing item through the existing administrator API:

```http
POST /api/admin/v1/metrics/items
Authorization: Bearer <administrator credential>
Content-Type: application/json

{"key":"system.disk.io.read_bytes","name":"Disk read bytes","interval_seconds":15}
```

Service identifiers are validated, bounded and read-only. Windows identifiers are normalized case-insensitively. States are RUNNING, STOPPED, START_PENDING, STOP_PENDING, UNKNOWN and UNAVAILABLE; unknown is never stopped. Startup states preserve automatic/manual/static/disabled distinctions. No process enumeration, command lines, environment/session collection, restart or control operation is added.

## Reliability and security

The authenticated credential owns agent identity and source; payload agent/host overrides cannot submit for another endpoint. Agent ingestion requires registered, enabled agent-push definitions with matching units/types/resources, finite values, valid ranges/states, normalized bounded identities and timestamps no more than five minutes in the future. Keyed batches are all-or-nothing and receipt/content-bound; replay returns the existing acknowledgement. Unkeyed submissions keep the foundation partial-error contract and cannot auto-register keys. Service telemetry must be in the server/local-inventory allowlist; a closing observation may age out an existing owned service.

One collection is partitioned by actual UTF-8 byte size and the 500-sample API limit inside the existing spool. All chunks are reserved and committed together; capacity failure preserves old deliveries and refuses the new collection rather than losing its tail. The spool does not evict pending telemetry or task results. A snapshot must fit the configured available spool capacity; very small payload ceilings combined with many resources may require increasing the existing bounds. Collection time/IDs remain frozen across offline retry and restart. Receipts and latest-value conditions are unchanged, so older deliveries cannot replace newer numeric, text or NULL values. Revocation still rejects delivery/replay.

## Read-only API and availability

`GET /api/dashboard/v1/agents/{agent_id}/performance` uses the existing administrator authentication. Parameters: `hours=1..168` (24 default), `points=2..1000` (240 default), and optional `interface_resource`/`disk_resource` selectors owned by this agent. Latest values for bounded resources and one selected interface/disk history are returned; existing `/api/admin/v1/metrics/items`, `/series` and `/samples` remain available.

When the native uptime metric has never arrived, the view reuses valid existing inventory uptime with its own collection timestamp and inventory cadence; it does not advance or fabricate the observation. Each measurement exposes `status`, `raw_status`, `last_seen_at`, `last_success_at`, `interval_seconds` and `stale`. A valid measurement is stale after `max(30 seconds, 3 × item interval)`. States distinguish never collected, unavailable, unsupported, permission denied, error, not configured, stale and agent offline. Global freshness describes recency of observations, not proof that every collector is healthy. Histories return actual latest observations per time bucket without interpolation or zero-filling.

Synthetic partial response example:

```json
{
  "agent_id": "agt_example",
  "agent_status": "active",
  "freshness": "fresh",
  "hours": 24,
  "points": 240,
  "last_collected_at": "2026-11-25T08:00:00+00:00",
  "summary": {"cpu_utilization_percent": 35.5, "memory_used_percent": 60, "swap_used_percent": null},
  "summary_metrics": {
    "cpu_utilization_percent": {"key":"system.cpu.utilization","value_numeric":35.5,"unit":"percent","status":"available","raw_status":"available","stale":false,"last_seen_at":"2026-11-25T08:00:00+00:00","last_success_at":"2026-11-25T08:00:00+00:00"},
    "swap_used_percent": {"value_numeric":null,"status":"not_configured","last_success_at":null}
  },
  "interfaces": [{"resource_id":"if:01234567-89ab-cdef-0123-456789abcdef","name":"Ethernet","rx_rate_bps":400000,"tx_rate_bps":200000,"link_speed_bps":1000000,"bandwidth_utilization_percent":40}],
  "services": [{"name":"spooler","state":"RUNNING","enabled":"enabled","configured":true}],
  "truncated": false
}
```

## Reading the Performance tab

The five summary cards show CPU utilization and logical core count, RAM, swap, discovered filesystems and interfaces. Storage highlights the most heavily used observed mount and its available capacity. The capacity bar changes color with the measured percentage. Each mount has its own capacity, account-available space and last successful observation. Disk devices and interface counters are kept separate. The network card uses the selected interface. The tables expose mount/device names, interface inventory addresses, MAC, index, classification, administrative and operational state, and link speed when supplied.

Use the interface and disk selectors to inspect their histories. The interface also shows cumulative bytes, packets, directional errors and drops, and the latest RX/TX rates. Capacities use binary units (KiB, MiB, GiB). Throughput uses bytes/s and link speeds use decimal bits/s. Large counter metadata supplies exact packet counts and the exact byte total on hover when available. Disk rates and IOPS come from the API. A missing or reset counter pair leaves the derived rate empty. Per-core CPU readings, supported load averages, I/O wait and optional sensor temperatures accompany host measurements. The service table includes the configured server and endpoint allowlists. A configured service without an observation has no state or last-observation time.

Select 1, 6 or 24 hours or 7 days. These are rolling UTC windows ending at the response generation time. Labels use Tehran time. A chart requests at most 240 time buckets. The newest observation in each bucket supplies its timestamp. Missing values and gaps longer than the larger of two buckets or the measurement freshness interval break the line. Arrow keys move between observations. Offline or disappeared resources can be inspected within the selected window and retention limits. Expand the time range to reach an older sample.

The performance query selects the native series by metric, agent, resource type and resource name with a null host IP. An administrative probe can share its label and still have independent counters.

The tab reads latest values every 30 seconds while mounted. The optional `include_history=false` query preserves current values, rate calculations and resource selectors while skipping chart queries. Its default is true. Full history refreshes on selection changes and every two minutes of polling. The response includes `configured_services`, a sorted union of configured identifiers, alongside the observed `services` rows. Resource lists use fixed display limits and report `truncated` when applicable. The route has no offset pagination.

Collection health lists the heartbeat, latest attempted observation, last successful observation and each collector's status/reason. A dash marks a missing or invalid value. A measured zero remains visible. Zero configured swap capacity has no utilization percentage. Statuses distinguish stale samples, unsupported capabilities, permission errors, transient failures, an offline agent, and metrics never collected. On a temporary API failure the page retains the last successful response with its time and a retry control.

The extension adds migration `013_endpoint_metric_observations` for latest metadata, last successful epoch, a resource index and catalog metadata/definitions. Migration `012_advanced_endpoint_monitoring` retains the earlier endpoint catalog entries. No operator database was opened during tests. Synthetic fixtures cover both OS collector boundaries, but no physical Windows execution is claimed. Remaining limits include Windows groups >64, optional CIM/NetAdapter availability, logical disk identity fallback, cgroup quotas, specific sensor attribution, lifetime cardinality and bounded/downsampled history. Trigger/problem engines, new AI gating/correlation and automatic remediation are intentionally postponed.

## Metric catalog

Stable foundation names are reused rather than creating duplicate aliases for suggested `_bytes`/`_total` spellings. `numeric` rows use gauge semantics; `counter` rows remain cumulative. Support below describes implemented native paths and conditional capability, verified with fixtures rather than physical Windows execution.

| Metric Key | Description | Unit | Type | Linux | Windows |
|---|---|---|---|---|---|
| `system.cpu.utilization` | Busy CPU time excluding idle and Linux iowait, from valid cumulative deltas | percent | numeric | Native | Native; ≤64 logical CPUs |
| `system.cpu.core.utilization_percent` | Per logical core CPU utilization; native Windows groups up to 64 processors | percent | numeric | Native | Native; ≤64 logical CPUs |
| `system.cpu.logical_cores` | Number of logical processors exposed to the endpoint | count | numeric | Native | Native |
| `system.cpu.idle_percent` | Idle CPU time only; Linux iowait is reported separately | percent | numeric | Native | Native; ≤64 logical CPUs |
| `system.cpu.iowait_percent` | Linux CPU iowait delta; decreases invalidate the observation | percent | numeric | Native | — |
| `system.cpu.load` | Linux runnable/uninterruptible load average over one minute | load | numeric | Native | — |
| `system.cpu.load5` | Linux five minute load average | load | numeric | Native | — |
| `system.cpu.load15` | Linux fifteen minute load average | load | numeric | Native | — |
| `system.cpu.processor_queue_length` | Windows processor queue length, optional CIM provider; not load average | count | numeric | — | Conditional built-in provider |
| `system.uptime_seconds` | Elapsed time since OS boot | seconds | numeric | Native | Native |
| `system.memory.total` | Total physical memory in bytes | bytes | numeric | Native | Native |
| `system.memory.available` | Physical memory available for allocation; old Linux estimates are labelled | bytes | numeric | Native | Native |
| `system.memory.used_bytes` | Total physical memory minus available memory | bytes | numeric | Native | Native |
| `system.memory.used_percent` | 100 * (total - available) / total physical memory | percent | numeric | Native | Native |
| `system.swap.total_bytes` | Linux configured swap or Windows allocated pagefiles (MiB provider precision) | bytes | numeric | Native | Conditional built-in provider |
| `system.swap.used_bytes` | Linux used swap or Windows CurrentUsage pagefiles | bytes | numeric | Native | Conditional built-in provider |
| `system.swap.free_bytes` | Configured swap/pagefile capacity minus current usage | bytes | numeric | Native | Conditional built-in provider |
| `system.swap.used_percent` | Used/configured swap; unavailable for zero configured capacity | percent | numeric | Native | Conditional built-in provider |
| `system.disk.filesystem.total_bytes` | Filesystem total capacity; one resource per mount/volume | bytes | numeric | Native | Native |
| `system.disk.filesystem.used_bytes` | Total capacity minus free blocks, including privileged free space | bytes | numeric | Native | Native |
| `system.disk.filesystem.available_bytes` | Capacity available to the collecting account; excludes reserved blocks/quotas | bytes | numeric | Native | Native |
| `system.disk.filesystem.used_percent` | Used/total filesystem capacity; unavailable at zero capacity | percent | numeric | Native | Native |
| `system.disk.io.read_bytes` | Cumulative completed read bytes; Linux diskstats sectors are 512 bytes | bytes | counter | Native | Conditional built-in provider |
| `system.disk.io.write_bytes` | Cumulative completed write bytes, no partition/whole-disk double count | bytes | counter | Native | Conditional built-in provider |
| `system.disk.io.read_ops_total` | Cumulative completed read operations | count | counter | Native | Conditional built-in provider |
| `system.disk.io.write_ops_total` | Cumulative completed write operations | count | counter | Native | Conditional built-in provider |
| `system.disk.io.read_time_ms_total` | Cumulative Linux read time in milliseconds | ms | counter | Native | — |
| `system.disk.io.write_time_ms_total` | Cumulative Linux write time in milliseconds | ms | counter | Native | — |
| `system.disk.io.busy_time_ms_total` | Linux diskstats busy milliseconds; derived utilization is approximate | ms | counter | Native | — |
| `network.interface.rx_bytes` | Cumulative per-interface received bytes | bytes | counter | Native | Conditional built-in provider |
| `network.interface.tx_bytes` | Cumulative per-interface transmitted bytes | bytes | counter | Native | Conditional built-in provider |
| `network.interface.rx_packets` | Cumulative per-interface received packets | packets | counter | Native | Conditional built-in provider |
| `network.interface.tx_packets` | Cumulative per-interface transmitted packets | packets | counter | Native | Conditional built-in provider |
| `network.interface.rx_errors_total` | Cumulative received packet errors, if exposed | count | counter | Native | Conditional built-in provider |
| `network.interface.tx_errors_total` | Cumulative transmitted packet errors, if exposed | count | counter | Native | Conditional built-in provider |
| `network.interface.rx_dropped_total` | Cumulative receive discards/drops, if exposed | count | counter | Native | Conditional built-in provider |
| `network.interface.tx_dropped_total` | Cumulative transmit discards/drops, if exposed | count | counter | Native | Conditional built-in provider |
| `network.interface.errors` | RX plus TX errors, only when both are known | count | counter | Native | Conditional built-in provider |
| `network.interface.drops` | RX plus TX drops, only when both are known | count | counter | Native | Conditional built-in provider |
| `network.interface.link_speed` | Legacy nominal link speed in Mbps; unknown speeds are unavailable | mbps | numeric | Native | Conditional built-in provider |
| `network.interface.link_speed_bps` | Reliable nominal link capacity; no default speed is assumed | bps | numeric | Native | Conditional built-in provider |
| `network.interface.oper_state` | OS operational state; unknown never means down | state | state | Native | Conditional built-in provider |
| `network.interface.admin_state` | Read-only OS administrative state | state | state | Native | Conditional built-in provider |
| `system.service.status` | Allowlisted service state only; no control or process enumeration | state | state | Configured allowlist | Configured allowlist |
| `system.service.enabled` | Configured service startup state; static/manual/unknown stay distinct | state | state | Configured allowlist | Configured allowlist |
| `system.sensor.temperature_celsius` | Optional readable thermal/hwmon sensor; no privileged tools | celsius | numeric | Readable native sensor | — |
| `system.collector.status` | Capability and collection result for each configured native category | state | state | Native | Native |

Native Windows property references checked during implementation: [MSFT_NetAdapterStatisticsSettingData](https://learn.microsoft.com/en-us/windows/win32/fwp/wmi/netadaptercimprov/msft-netadapterstatisticssettingdata) and [MSFT_NetAdapter](https://learn.microsoft.com/en-us/windows/win32/fwp/wmi/netadaptercimprov/msft-netadapter).
