# AI-NIDS dashboard UI reference

The executable browser preview is in `src/` (React + Vite). This document records the component contract for the native Blood UI port; it is documentation, not a second build entry.

## Views

1. **Overview** — threat gauge, packets/second, total flows, active alerts, live packet-rate chart, security posture, recent alerts, attack distribution, top sources, and module health.
2. **Traffic analysis** — packet-rate chart, protocol distribution, search/filter controls, and flow explorer.
3. **Alerts center** — severity summaries, text search, selection, bulk acknowledgement, alert details, and CSV export.
4. **Attack map** — source telemetry, attack categories, attacked ports, and hourly heatmap.
5. **Reports** — date range, CSV generation, executive summary, and export history.
6. **System health** — five-module architecture, capture interfaces, cross-platform targets, and REST endpoint reference.

## Shared data contract

The UI consumes relative `/api` URLs and understands these response shapes:

- `GET /api/stats/live`: statistics plus a 60-point `chart_data` array.
- `GET /api/alerts/recent`: alert records with source, destination, severity, attack type, confidence, and acknowledgement state.
- `GET /api/flows/recent`: flow records with protocol, classification, packet/byte counts, and duration.
- `POST /api/alerts/{id}/ack`: returns the updated alert.
- `POST /api/start` and `POST /api/stop`: change capture state.
- `GET /api/report?format=csv`: downloads an alert report.

## Visual system

The preview uses a dark navy operations shell, cyan live-traffic accents, violet analysis accents, and severity-specific red/amber/green statuses. It is responsive down to mobile widths and includes offline demo-data fallback.

## Native module

`src/main.blood` contains the typed scoring/severity logic and plain-value WASM exports. It does not attempt to hide host HTTP or UI capabilities inside a freestanding module. A native UI port should connect those exports to the component contract above and provide the platform UI/HTTP services explicitly.
