# Network-Tools-AI

NetworkTools-ai is an independent network monitoring and controlled AI diagnosis platform. Its native foundation uses SQLite/WAL, Suricata evidence, authenticated endpoint agents, and the existing shared job workers. Zabbix is a conceptual reference with no runtime dependency.

The monitoring foundation provides Metric Items, resource-specific Metric Series, typed UTC samples, reliable telemetry delivery, a bounded scheduler, persistent event/AI observability, and administrator-confirmed housekeeping that protects security evidence. Advanced hardware collectors, incident correlation, and semantic AI gating remain future phases.

See the [English monitoring architecture and operating contract](docs/monitoring-foundation.md), its [Persian version](docs/monitoring-foundation.fa.md), and the [Persian project guide](README.fa.md).

Run `npm test` and `npm run build` in `dashboard/`, then run Python checks from the repository root with `.venv/bin/python -m pytest -q`. The full Python suite includes dashboard page routes and requires the built SPA in a fresh checkout. Default tests use temporary databases and mocked network/model calls.
