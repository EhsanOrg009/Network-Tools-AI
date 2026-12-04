# Network-Tools-AI

NetworkTools-ai is an independent network monitoring and controlled AI diagnosis platform. Its native foundation uses SQLite/WAL, Suricata evidence, authenticated endpoint agents, and the existing shared job workers. Zabbix is a conceptual reference with no runtime dependency.

The monitoring foundation provides Metric Items, resource-specific Metric Series, typed UTC samples, reliable telemetry delivery, a bounded scheduler, persistent event/AI observability, and administrator-confirmed housekeeping that protects security evidence. Advanced endpoint monitoring adds native CPU, memory/swap, filesystem, disk I/O, interface and allowlisted service telemetry through the same engine. Open an agent in the dashboard and select **عملکرد** for current measurements, resource history and collection health.

See the [Endpoint Intelligence guide](docs/endpoint-intelligence.md) for rollups, anomaly recovery, per-Agent AI reports and recommendation approval.

See the [English monitoring architecture and operating contract](docs/monitoring-foundation.md), its [Persian version](docs/monitoring-foundation.fa.md), and the [Persian project guide](README.fa.md).

The [advanced endpoint operating contract and metric catalog](docs/endpoint-monitoring.md) and [Persian counterpart](docs/endpoint-monitoring.fa.md) describe implemented collectors, conditional Windows support, API access and dashboard operation. The [pre-implementation audit](docs/endpoint-monitoring-audit.fa.md) records the preserved local baseline.

Event Intelligence groups newly observed Alerts, correlates versioned evidence into incidents and gates requests to the existing AI worker. Open **گروه‌ها و رخدادها** in the dashboard. Processing defaults to disabled. [Operating guide](docs/event-intelligence.md) · [راهنمای فارسی](docs/event-intelligence.fa.md)

Run `npm test` and `npm run build` in `dashboard/`, then run Python checks from the repository root with `.venv/bin/python -m pytest -q`. The full Python suite includes dashboard page routes and requires the built SPA in a fresh checkout. Default tests use temporary databases and mocked network/model calls.
