# Endpoint Agent reliability and verification

## Original request lifecycle

| Operation | Request and storage observed in the original implementation |
|---|---|
| Automatic registration | The Agent announced an ID and identity hash at `POST /api/agent/v1/register`. SQLite tracked pending requests. After administrator approval, the Agent posted its identity key to `/register/{id}/claim` to acquire a credential. The Agent saved the new identity after announcement. An initial HTTP failure exited the process. A lost credential response could strand an approved request. |
| Heartbeat and inventory | The Agent posted to `/heartbeat`, then sent an inventory when due. The core stored the latest inventory and bounded history, and updated endpoint network observations. A signing-key fetch could interrupt the old heartbeat path. |
| Performance metrics and traffic | A native worker collected metric batches into a SQLite outbox. A single delivery worker sent both metrics and task results. Traffic snapshots posted directly from the heartbeat loop. The core stored normalized metric series and derived interface rates from successive counter records. |
| Task dispatch and results | `GET /tasks/next` expired all overdue tasks and claimed one eligible task. Administrative work used signed envelopes. An Agent-side SQLite journal guarded execution and retained results for delivery to `POST /tasks/{id}/result`. Results and receipts were committed together. |
| Screenshot | The admin created a signed `screen_capture` task and the Agent captured the current desktop. Windows returned Base64 through a 256 KiB command-output cap. The Agent outbox and server task row held Base64. Both task history and status polling loaded the image JSON before the browser separately requested a PNG. |
| Python Console | The admin created a session and then command tasks in the same signed queue. The Agent kept one interpreter per session. Startup and command receipts advanced the session and command rows. The dashboard repeatedly fetched the session and up to 200 complete command records. |

The initial retry cadence and generic `TimeoutError` log came from the shared Agent loop. That establishes the behavior after a connection failure. The original logs do not establish whether TCP setup, response reads, routing, or the service listener caused a specific Windows VM timeout.

## Request and storage bounds

- Registration persists the identity before announcement. Prepared credential claims send a hash of a random token created and saved locally. A repeat claim confirms the same credential from the same identity. Existing claim clients continue to receive their credential once.
- On supported cores the Agent reuses the same poll ID when a task-claim response is lost, then journals the execution before putting it on the worker queue. A restart reports interrupted journaled work and preserves unacknowledged results. A crash before the claim response reaches the journal can still leave a dispatched task for expiration.
- Default heartbeat is 30 seconds with ±5% steady-state jitter. The default stale threshold is 180 seconds. The default 5-second task polling setting backs off to at most 10 seconds between successful idle polls. A poll with work schedules a follow-up within a second, and control-only polling during occupied execution slots runs within two seconds. These intervals exclude request latency and connectivity backoff. A regular poll periodically reserves an opportunity for diagnostics.
- Registration and workers pace retryable failures with jitter and a configurable delay ceiling. Server `Retry-After` can extend the delay. The HTTP timeout defaults to 15 seconds per socket operation and `--retry-max-delay` defaults to 300 seconds. Each request has a 2 MiB response cap. TLS keeps system trust or the supplied `NETAGENT_CA_BUNDLE`. The stdlib transport opens a connection per request.
- Metrics, inventory, traffic, ordinary results and screenshot results use independently scheduled delivery. Modern inventory and traffic uploads carry immutable delivery IDs and timestamps. Receipt checks prevent replay from adding duplicate rows. The local journal limits payload and reservation usage to 64 MiB and 128 admitted or queued operations by default, with dedicated space for Console control results. It also caps SQLite growth with a page budget that preserves older databases. Metric batches contain at most 500 samples. Inventory and traffic stop collecting when their bounded queues are full. A permanently rejected delivery stays on disk as `blocked`.
- The Agent PNG cap is 6 MiB by default and `--screenshot-max-bytes` can lower it. The core advertises `SCREENSHOT_MAX_BYTES` and signs it into capture tasks. The result request limit allows the Base64 expansion of the configured server limit plus 64 KiB for JSON metadata. PNGs have a 64-million-pixel limit. Supported captures that exceed a limit fail explicitly.
- The core validates PNG structure and stores the binary separately in SQLite with size, dimensions, content type and SHA-256 in task metadata. Task list responses are compact. Existing ordinary task detail remains available. Use `?compact=true` for status polling and the authenticated screenshot endpoint for PNG bytes, including valid legacy captures. A shared default budget of 1 GiB and 4,096 artifacts bounds new storage. At capacity the core returns `503` with `Retry-After`, and the Agent retains its result. The existing admin retention API accepts optional `keep_screenshot_artifacts_days` for a preview and confirmed, bounded cleanup of new artifacts.
- Endpoint housekeeping checks for due tasks every five seconds, settles up to 64 per pass, and expires Console sessions. An expired task is ineligible for claiming while it awaits housekeeping. Core uploads are subject to bounded per-process admission with separate limits for metric batches and large results.

Set `NETAGENT_LOG_LEVEL=DEBUG` for Agent method, path, outcome, bytes, timing and request-ID logs. Retry logs report the category, attempt and scheduled delay. Server debug logs include Agent request, claim, artifact processing and housekeeping timings. Authentication material is excluded from these logs.

## Repeat the isolated benchmark

From the checkout with the new benchmark script, point `--repo` at the implementation to measure. Each run uses its own temporary SQLite database. The default conditions use 1, 16 and 100 simulated Agents, 250 historical tasks per Agent, 30 future pending tasks per Agent, and 20 measurements per endpoint. Screenshot requests use a deterministic 512 × 512 PNG of 787,252 bytes and the same Base64 upload format for both versions.

```bash
uv run python scripts/benchmark_endpoint.py --repo /path/to/baseline
uv run python scripts/benchmark_endpoint.py --repo .
```

The console process measurements start the local Linux Python interpreter and execute a single cell. The Windows capture measurement substitutes the PowerShell boundary with the same fixture image. It measures whether the Agent returns the entire file. Native Windows desktop capture, LAN round trips, TLS handshakes and end-to-end remote console startup need live measurement.

At 100 simulated Agents, median idle poll latency was 1.435 ms before and 1.148 ms after. In the same fixture the 50-row task history went from 34,665,706 bytes to 30,508 bytes, and screenshot status went from 1,050,400 to 835 bytes. Binary retrieval took 4.414 ms before and 1.752 ms after. Upload took 13.811 ms before and 18.156 ms after. The after run validates the complete PNG and commits a separate artifact. The wire upload still uses Base64.

SQLite selected the new ordered indexes for per-Agent task history, pending task priority, due task expiration and per-Agent Console sessions. The earlier query plans used temporary sorts for those reads. At 100 Agents, the longest call to settle 512 expired tasks fell from 1.800 to 0.674 ms, and the sum of all calls rose from 2.142 to 4.192 ms because the after implementation uses eight bounded transactions. Recurring idle polls no longer perform this work.

Headless Chromium 159 was run against temporary Uvicorn servers on localhost with built dashboards, 100 Agents, 25,000 historical tasks, 12 legacy screenshots, and 12 inventory reports on the selected Agent. The browser cache was disabled. After a warm-up, nine navigations measured the first rendered endpoint heading and the first task row after opening Activity. Each navigation recorded decoded API response bytes.

| Browser operation | Before median | After median | Before API bytes | After API bytes |
|---|---:|---:|---:|---:|
| Endpoint heading | 41.3 ms | 38.3 ms | 47,576 | 4,750 |
| Activity task row | 118.1 ms | 16.6 ms | 12,616,321 | 20,543 |

Each browser operation made two requests in both builds. The endpoint heading measurement included the dashboard health request. The baseline included the previously uncommitted dashboard work.

## Ubuntu and Windows VMware verification

### 1. Verify the Ubuntu listener

Run from the Ubuntu checkout after synchronizing this local commit through your normal deployment workflow. The address below is the reported lab address. Verify that it is still present on the Ubuntu interface connected to the bridged guest network.

```bash
ip -4 -brief address
ss -ltn '( sport = :8000 )'
npm --prefix dashboard run build
```

For a lab listener, start Uvicorn on the verified LAN address. Keep the existing database, server signing root and administrator credential. For the remote management checks, set the two explicit server opt-ins in the launch environment and configure `TASK_SIGNING_KEY` through the existing deployment configuration.

```bash
export ALLOW_AUTO_REGISTRATION=true
export ALLOW_ADMIN_SCREENSHOT=true
export ALLOW_ADMIN_PYTHON_CONSOLE=true
uv run uvicorn netagent.main:app --host 192.168.1.2 --port 8000 --log-level debug
```

From the Windows guest, check the adapter, TCP reachability and the HTTP route.

```powershell
Get-NetIPConfiguration
Test-NetConnection 192.168.1.2 -Port 8000
curl.exe -i --max-time 10 http://192.168.1.2:8000/api/dashboard/v1/healthz
curl.exe -i --max-time 10 http://192.168.1.2:8000/healthz
```

Expect `TcpTestSucceeded : True`, HTTP 401 on the dashboard health route without an administrator token, and HTTP 200 with `{"status":"ok"}` on liveness. If TCP fails, compare the guest's IP, netmask and gateway with the Ubuntu interface, confirm the VMware adapter is bridged to that interface, and check the binding and Ubuntu inbound firewall for TCP 8000. The default app bind address is loopback.

### 2. Enroll and check telemetry

Start in the signed-in Windows user's desktop. Use a dedicated verification state filename to keep the operational identity and its outbox intact.

```powershell
$StatePath = Join-Path $env:LOCALAPPDATA 'NetworkTools-AI\verification.json'
$env:NETAGENT_LOG_LEVEL = 'DEBUG'
py -3 .\endpoint_agent.py run --server-url http://192.168.1.2:8000 --state-file $StatePath --allow-insecure-http --enable-traffic --allow-screenshot --allow-admin-console
```

In the dashboard, sign in with the administrator credential and approve the new Agent on **Pending Agents**. Expect one pending record, one approval and one enrolled Agent. In the Agent detail page, verify a fresh heartbeat, system inventory, performance samples and interface traffic. Traffic rates require at least two counter samples. The interactive Console flag is separate from `--allow-admin-exec`.

To exercise recovery, disconnect only this test guest's virtual adapter for 60 seconds after initial heartbeat and telemetry. Reconnect it and compare collection timestamps in the dashboard. Expect the Agent to stay running, log classified retryable failures, flush its queued observations and return to a fresh heartbeat. Repeat by closing and reopening the verification Agent while disconnected to confirm local state reuse.

### 3. Capture and retrieve a screenshot

Keep the Windows desktop unlocked. In the Agent detail **Manage** tab, request a screenshot and inspect the browser Network panel. Expect one creation request, compact status polls, and one authenticated `image/png` response after success. Verify the image matches the desktop and the reported size. A Session 0 service or unavailable desktop should produce a capture error. Repeat on a desktop with a PNG larger than 256 KiB to exercise the original truncation case.

### 4. Open and close an interactive Console

Open the Agent's **Python Console** tab and create a session. The Agent should retrieve its signing credential after heartbeat, and the session should move from creating to active after the signed start task completes. Run these as two separate cells.

```python
import sys
value = 40
print("آزمون", end="")
sys.stderr.write("stderr check")
```

```python
value + 2
```

Expect ordered output with the Unicode text on stdout, the separate stderr message, and `42` from the second cell. Close the session and confirm the terminal status in the dashboard. Reopen a new session and confirm the variable belongs to the old interpreter. Use the same Agent flags and different verification state path to test a signed-in Linux desktop.
