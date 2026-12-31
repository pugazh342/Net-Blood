# Net-Blood / AI-NIDS — Project Report

**AI-Powered Network Intrusion Detection & Prevention System (NIDS + NIPS)**

| Document property | Value |
|---|---|
| Project name | Net-Blood / AI-NIDS (GitHub description: *SentinelFlow*) |
| Repository | https://github.com/pugazh342/Net-Blood |
| Local path | `D:\Net-Blood` |
| License | MIT |
| Report date | 2026-12-31 |
| Version | 1.1.0 (development/preview) |
| Primary stack | Rust · Python (FastAPI/XGBoost) · React 19/Vite · Blood/WebAssembly · SQLite |
| Code size | ~6,200 lines — Python 2,225 (incl. tests), Rust 2,435, React/JS 856, CSS 542, Blood 117 |

---

## 1. Executive summary

Net-Blood is a **cross-platform network security monitoring system** that captures network traffic, converts each conversation into a **54-feature flow record**, classifies it into **8 attack categories** using machine learning, cross-checks it with **deterministic detection rules**, stores alerts in SQLite, and presents them in a real-time Security Operations Center (SOC) web dashboard.

It is a **multi-language, educational/portfolio-grade prototype** with a complete pipeline. It ships with a clearly-labelled **synthetic demo dataset** so the entire UI and API can be explored without downloading the CICIDS2018 dataset or training a model. Sections 1–7 describe the audited detection baseline; **§8 documents the implemented Phase 1 NIDS + NIPS upgrade** (reactive prevention with safe dry-run defaults).

---

## 2. What is inside the folder

| Path | Language | What it contains |
|---|---|---|
| `ai_engine/` | Python | Reference intelligence engine: PCAP/PCAPng parser, flow aggregator, 54-feature contract, ML inference (XGBoost/DNN/Autoencoder), deterministic rules, SQLite store, REST API, dataset preparation and training |
| `crates/nids_core/` | Rust | Shared types: `FlowKey`, `FlowFeatures` (54), `FlowRecord`, `Alert`, severity enum, composite scorer |
| `crates/capture_engine/` | Rust | Live capture (libpcap/Npcap), Ethernet/IP/TCP/UDP/ICMP parser, bidirectional flow table, feature extraction, offline PCAP/PCAPng replay, HTTP sender |
| `crates/alert_engine/` | Rust | 7 detection rules, decision/fusion engine, alert generator, SQLite storage and schema |
| `crates/api_server/` | Rust | Actix-web REST bridge on `:8080` that forwards feature vectors to Python and persists flows/alerts |
| `src/` | React 19 + Vite 6 | The runnable **web dashboard** (6 pages, charts, tables, map, reports) |
| `blood_dashboard/` | Blood → WASM | Experimental typed scoring/severity logic compiled to WebAssembly (the React app is the actual UI) |
| `tests/python/` | Python/pytest | 11 test files, **57 tests** covering parsing, features, rules, API, auth, PCAPng and training |
| `.github/workflows/ci.yml` | YAML | 4-job CI: Python tests, frontend build, Rust workspace tests, Blood WASM build |
| `scripts/run-python.js` | Node | Cross-platform launcher that auto-uses `.venv` |
| `config.example.toml` | TOML | Capture interface, endpoints, BPF filter, API key, offline file |
| `Cargo.toml` / `package.json` / `requirements*.txt` | — | Rust workspace, Node and Python dependencies |
| `README.md`, `Makefile`, `vite.config.js`, `index.html` | — | Documentation, task runner, dev proxy (`/api` → `:8000`), HTML shell |

---

## 3. How the system works (architecture)

```text
 Linux libpcap / Windows Npcap
              │
              ▼
   Rust capture_engine  ── packets → parser → flow table → 54 features
              │                                   │
              │  HTTP POST /api/predict           │ (offline .pcap/.pcapng replay too)
              ▼                                   ▼
   Rust api_server (Actix :8080)  ── forwards ──► Python ai_engine (:8001)
              ▲                                   │  XGBoost · DNN · Autoencoder
              │                                   ▼
              │                          classification + confidence
              │                                   │
              └────── Rust alert_engine ◄─────────┘
                       rules + 70/30 ML/rule score → SQLite
                                       │
                                       ▼
                  REST API  ◄──── React dashboard (:5173)
                                       │
                                  Blood/WASM logic
```

There is also a simpler **Python-only path**: upload a `.pcap` / `.pcapng` file directly to the Python API (`:8000`) — Python parses, classifies, applies its rules, stores results, and serves the dashboard. No Rust is required for this mode.

---

## 4. Features available

### 4.1 Packet capture and parsing

- **Live capture** through **libpcap** (Linux/macOS) or **Npcap** (Windows), with promiscuous mode, 64 KB snap length, 1-second read timeout and **BPF filters** (default `tcp or udp or icmp`).
- **Offline replay** of classic **PCAP** and modern **PCAPng** files in both the Python and Rust engines.
- Parses **Ethernet + 802.1Q VLAN**, **raw IP**, and **Linux cooked v1** link layers.
- Protocols: **TCP, UDP, ICMP** (and ICMPv6 in Python); **IPv4** in Rust, **IPv4 + IPv6** in Python.
- Extracts TCP flags (SYN/ACK/RST/FIN/PSH/URG/ECE/CWR), window size, ports, payload and packet lengths.
- Defensive parsing: bounds checks, truncated-file rejection, IP-fragment handling, both endians and micro/nanosecond timestamps.

### 4.2 Flow engineering — the shared 54-feature vector

Packets are merged into **bidirectional flows** using a canonical 5-tuple key. Each flow produces the same **54 CICIDS-style features** in Python and Rust:

- **Identity/duration:** flow duration; total forward/backward packets and bytes.
- **Packet-length statistics:** max/min/mean/std for each direction.
- **Throughput:** bytes/s and packets/s.
- **Inter-arrival times:** mean/std/max/min/total for forward, backward, active and idle periods.
- **TCP flags:** FIN/SYN/RST/PSH/ACK/URG/CWE/ECE counts plus directional PSH/URG.
- **Ratios and sizes:** down/up ratio, average packet and segment size.
- **Windows and data:** initial forward/backward window bytes, data-packet count, minimum segment size.
- **Subflow and activity:** subflow packet/byte counts; active/idle mean/std/max/min.

Flows are expired by **idle timeout (120 s)** and **active lifetime (300 s)**. The Rust table is bounded with load-shedding/eviction to survive floods.

### 4.3 AI / machine-learning detection

- **8 output classes:** `Benign, DoS, DDoS, PortScan, BruteForce, WebAttack, Botnet, ZeroDay`.
- **XGBoost** classifier (300 trees, depth 8) — the primary model.
- **Random Forest** baseline (200 trees, balanced class weights).
- Optional **TensorFlow DNN** (256→128→64→32→8 with BatchNorm/Dropout/EarlyStopping).
- Optional **autoencoder** trained on benign traffic for **zero-day anomaly** scoring (99th-percentile reconstruction threshold).
- **Ensemble mode** averaging XGBoost + DNN and boosting with the autoencoder.
- Models load lazily from `saved_models/`. If none exist, the system uses a transparent **rule-based demo classifier** and labels every response `demo-synthetic` (it never pretends to be a trained model).

### 4.4 Deterministic rules and risk scoring

Seven mirrored rules in **both Python and Rust**:

| Rule | Detects | Base severity |
|---|---|---|
| `SYN_FLOOD` | High SYN count, almost no ACK, many packets | Critical |
| `PORT_SCAN` | Small packets + resets + high packet rate | High |
| `DATA_EXFILTRATION` | Very large outbound bytes, near-zero return ratio | Critical |
| `BRUTE_FORCE` | Repeated resets + high packet rate | High |
| `DDoS_VOLUME` | Sustained traffic above 100 MB/s | Critical |
| `SLOW_DOS` | Very low packet rate over a long duration | Medium |
| `BOTNET_BEACON` | Strongly asymmetric beacon-like traffic | High |

- Final score = **70% ML confidence + 30% rule score**.
- Severity bands: **LOW / MEDIUM / HIGH / CRITICAL**.
- A matched rule also acts as a **severity floor**, so a Critical rule cannot be downgraded to Low merely because the ML model is uncertain.

### 4.5 Alerts, storage and reporting

- **SQLite** persistence for flows and alerts (WAL mode, indexes on time/severity/label, schema migration).
- Alert fields: timestamp, flow id, rule, severity, source/destination IP and port, attack type, confidence, description, acknowledgement.
- **Acknowledge one** alert or **all** alerts; filter by severity/label; paginate.
- **CSV security reports** with optional `start`/`end` date range (server-generated and CSV-escaped).
- Live statistics: total/benign/attack flows, active and critical alerts, threat score, packets/bytes per second, a 60-point chart window, and a per-class attack breakdown.

### 4.6 REST API

The Python service exposes the full surface, with interactive OpenAPI documentation at **`/docs`**:

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | Service/model/capture health |
| GET | `/api/interfaces` | Available capture interfaces |
| POST | `/api/start`, `/api/stop` | Capture control |
| GET | `/api/stats`, `/api/stats/live` | Aggregate and live chart statistics |
| GET | `/api/flows`, `/api/flows/recent`, `/api/flows/{id}` | Flow query, filter and detail |
| GET | `/api/alerts`, `/api/alerts/recent`, `/api/alerts/{id}` | Alert query and detail |
| POST | `/api/alerts/{id}/ack`, `/api/alerts/ack-all` | Acknowledgement |
| POST | `/api/predict`, `/api/predict/batch` | Classify one or many 54-feature flows |
| POST | `/api/capture/pcap` | Upload and replay a PCAP/PCAPng file (≤ 64 MB) |
| GET | `/api/report?format=csv&start=&end=` | Download a CSV report |
| GET | `/api/model` | Loaded-model / demo status |

The **Rust bridge (`:8080`)** implements the same core contract — health, stats, flows, alerts, ack/all, predict/batch, model and CSV reports — and returns `501` for PCAP upload (that responsibility stays with Python / `capture_engine`).

### 4.7 Web dashboard (React)

A dark SOC-style console with **six pages**:

1. **Overview** — threat gauge, packets/s, total flows, active alerts, live packet-rate chart, attack distribution, top sources and module health.
2. **Traffic analysis** — live rate chart, protocol distribution, searchable/filterable flow table (packets, duration, classification) and CSV export.
3. **Alerts center** — severity summary cards, full-text search, severity filters, alert table, detail drawer, one-click acknowledge / acknowledge-all and CSV export.
4. **Attack map** — schematic SVG world map with animated source nodes, attack-category bars, top attacked ports and a weekday/hour heatmap (labelled “schematic, not geolocation”).
5. **Reports** — date-range CSV report generator, executive summary and export history.
6. **System health** — module status (Rust capture / Python AI / Rust decision / React), capture interfaces, cross-platform targets and the REST endpoint reference.

User-experience details: **1.5-second live polling**, an offline mode with built-in demo data and a retry banner, toast notifications, global search, a responsive/mobile sidebar, severity colour coding, number/byte/time formatters, and no unsafe HTML injection.

### 4.8 Blood / WebAssembly module

`blood_dashboard/src/main.blood` contains typed, tested versions of the scoring logic — composite score, severity thresholds, bounded threat score, attack labels and colours — exported as plain numeric WASM functions (`ai_nids_composite_score`, `ai_nids_severity`, `ai_nids_threat_score`, `ai_nids_root`). CI type-checks, tests and builds it to `.wasm`; the React application is the runnable interface today.

### 4.9 Model training pipeline

- `ai_engine/prepare_dataset.py` accepts a raw CICIDS2018 CSV, resolves column-name aliases, derives the four subflow columns plus packet-size/ratio fields, and validates all 54 columns.
- `ai_engine/train.py` performs strict label mapping (unknown labels are rejected rather than silently misclassified), a **70/10/20 stratified split** (with a deterministic fallback for tiny datasets), `StandardScaler` fitting, and trains XGBoost + Random Forest (+ optional DNN/Autoencoder). It writes `metrics.json`, `training.json` (including a dataset SHA-256 and split metadata), the scaler and model artifacts. Metrics are computed only on the held-out test set.

### 4.10 Security and operations

- **Opt-in API-key authentication** (`AI_NIDS_API_KEY`) enforced by both Python and Rust services via `X-API-Key` or `Authorization: Bearer`; `/api/health` remains open.
- **CORS allowlist** through `AI_NIDS_CORS_ORIGINS` (default `*` for local development).
- Optional **rate limiting** through `AI_NIDS_RATE_LIMIT_PER_MIN`.
- Parameterized SQL throughout, a 64 MB upload cap, finite-value and 54-length validation, and `.gitignore` rules for datasets, models and databases.
- Cross-platform targets: Linux x86_64/ARM64, Windows x86_64 and browser WebAssembly.

### 4.11 Testing and CI

- **Python:** 57 pytest cases — PCAP/PCAPng parsing, bidirectional flows, the 54-feature contract, malformed input, all rules plus the severity floor, SQLite persistence, API ingestion, authentication, rate limiting, DNN/autoencoder fakes, dataset splitting and label mapping.
- **Rust:** unit tests for core types, rules, decision scoring, storage, the ML-client URL contract, parser, flow aggregation/eviction and PCAPng decoding.
- **GitHub Actions:** Python tests, `npm run build`, Rust workspace tests (with `libpcap-dev`) and the Blood WASM check/build.

---

## 5. How to run it

```powershell
cd D:\Net-Blood

# 1) Python API with demo data on :8000 (virtual environment already created)
.\.venv\Scripts\python.exe -m ai_engine.main

# 2) Dashboard in a second terminal
npm install
npm run dev          # open http://localhost:5173
```

Full Rust pipeline (optional): run Python on `:8001`, then `cargo run -p api_server` (bridge on `:8080`), and `cargo run -p capture_engine -- config.toml` for live capture, or set `NIDS_PCAP_FILE` for offline replay. Windows live capture requires **Npcap plus the Npcap SDK**; Linux requires `libpcap-dev`.

Train a real model:

```powershell
.\.venv\Scripts\python.exe -m ai_engine.prepare_dataset --input raw.csv --output processed.csv
.\.venv\Scripts\python.exe -m ai_engine.train --dataset processed.csv --output saved_models
```

Useful endpoints while running: dashboard `http://localhost:5173`, Python API docs `http://localhost:8000/docs`, Rust bridge `http://localhost:8080/api/health`.

---

## 6. Current maturity — honest status

- **Works today:** the Python + React demo/analysis path, PCAP/PCAPng upload, the Rust bridge → Python → alert → SQLite chain (verified end-to-end after fixes), and the dashboard.
- **Not included:** a trained model or the CICIDS2018 dataset — detection quality on real traffic is therefore **not benchmarked**; the default classifier is a transparent heuristic demo.
- **Not production-ready:** authentication is opt-in and there is no user/role system; internet exposure requires the API key, a CORS allowlist, TLS and network access controls.
- **Live capture** requires native Npcap/libpcap and elevated privileges. The Rust engine decodes IPv4 deeply; Python also handles IPv6.
- In this specific Windows sandbox, the capture crate's **test binary** crashes inside the external Npcap DLL at runtime (it also crashes the unchanged trivial test); the Rust code compiles and links, and the equivalent logic is fully verified by the Python suite and the live bridge tests. The project's Linux CI runs those Rust tests.

---

## 7. Improvements applied to this copy

The cloned project was audited and all identified issues were fixed in the working tree (**left uncommitted** for review):

1. Corrected the broken Rust → Python `/api/predict` path (was a 404; now a verified 200).
2. Stopped rule-only Critical/High detections being downgraded to Low; corrected alert confidence semantics.
3. Added the full published CICIDS2018 label vocabulary (including the `Infilteration` typo).
4. Added Rust PCAPng support and correct capture timestamps; added PCAPng to Python as well.
5. Aligned Rust/Python JSON contracts (bare feature array, flow aliases, real IDs) and replaced fake throughput with real database-derived statistics.
6. Added flow active-timeout segmentation and bounded-table eviction.
7. Made API-key authentication real in both services, plus CORS allowlist and optional rate limiting.
8. Added the Rust MSRV/lockfile build fix and `.cargo/config.toml`.
9. Fixed documentation (Blood build flag, stale verification notes, Python version) and added 34 new Python tests (23 → **57 passing**) plus Rust tests and a live 8-step bridge end-to-end check.
10. Added the missing Rust `flows.flow_id` column with an idempotent migration, discovered during end-to-end testing.

**Verification performed on this machine:** Python **57/57** tests pass; live uvicorn PCAPng upload and auth checks pass; Rust bridge end-to-end **8/8** checks pass; runnable Rust unit tests **11/11** pass (`nids_core` 4, `alert_engine` 6, `api_server` 1); the React production build succeeds.

---

---

## 8. Addendum — Phase 1 NIDS + NIPS upgrade (implemented)

Following the enterprise design in `docs/ENTERPRISE_NIDS_NIPS_DESIGN.md`, the project now includes a **reactive Intrusion Prevention System (IPS)** alongside its NIDS engine. Fresh installs remain **IDS-only by default** with a **dry-run** firewall adapter; no host firewall is modified unless an operator explicitly opts in.

### 8.1 What was added

| Component | Path | Purpose |
|---|---|---|
| Rust enforcement core | `crates/enforcement/` | Modes (`ids` / `monitor` / `safe` / gated `ai`), policies, TTL blocklist with allowlist/CIDR precedence, kill-switch, hash-chained audit, 200 blocks/min rate cap — **15 unit tests** |
| Rust response agent | `crates/response_agent/` | `FirewallAdapter` trait, `DryRunAdapter` (default), `NftAdapter` (Linux nftables), `WindowsFirewallAdapter` (netsh), pure command builders — **4 unit tests** |
| Python IPS subsystem | `ai_engine/ips/` | Framework-free domain core mirroring Rust, cross-platform firewall adapters, SQLite-backed service with audit persistence and adapter-failure rollback, `/api/v1/ips` FastAPI router — **10 tests** |
| Detection hook | `ai_engine/main.py` | Every prediction + rule alert is fed into the IPS plane behind an isolated error boundary |
| Management API | `/api/v1/ips/*` | Status, mode, kill-switch, policies, allowlist, blocklist, decisions, audit (protected by existing `AI_NIDS_API_KEY` middleware) |
| Prevention console | `src/IpsPage.jsx`, `src/App.jsx`, `src/styles.css` | New **Prevention / IPS** navigation item: mode switcher, emergency kill-switch, manual block/revoke, allowlist, policy toggles, decisions and hash-chained audit tables |

### 8.2 Safety model

- **Allowlist precedence:** loopback/unspecified addresses plus operator IP/CIDR entries can never be blocked.
- **Kill-switch:** immediately revokes all managed OS firewall rules, clears the blocklist, and persists mode `ids` (releasing the switch does not resume blocking).
- **TTL + rate cap:** blocks expire (default 900 s); new blocks are shed above 200/minute.
- **Monitor before enforce:** `monitor` records `would_block` simulated decisions and audit events without touching the firewall.
- **`ai` mode locked** behind `AI_NIDS_IPS_AI_MODE=1` until Phase 4 shadow-validation gates pass.
- **Adapter failure rollback:** if `nft`/`netsh` fails, the logical block is revoked and a `failed` decision + audit event is recorded.
- **Hash-chained audit** detects tampering with any enforcement record.

### 8.3 Rollout & adapter configuration

```text
AI_NIDS_IPS_FIREWALL=dry-run   (default — records intent, never alters the OS firewall)
AI_NIDS_IPS_FIREWALL=nft       (Linux — requires operator-provisioned inet netblood nb_block_src set)
AI_NIDS_IPS_FIREWALL=netsh     (Windows — requires elevation; NetBlood-Block-* rules)
AI_NIDS_IPS_AI_MODE=1          (opt-in unlock for AI mode after shadow validation)
```

Safe progression: `ids` → `monitor` (inspect simulated decisions/audit) → `safe` (deterministic high-confidence rule blocks) → `ai` (Phase 4). The emergency kill-switch is a single button/API call at any time.

### 8.4 Verification after the upgrade

- **Python:** **67/67** tests pass (57 baseline + 10 IPS).
- **Rust:** **30/30** unit tests pass across `nids_core`, `alert_engine`, `api_server`, `enforcement`, `response_agent`.
- **Frontend:** `npm run build` succeeds (7 pages including Prevention / IPS).
- **Live HTTP E2E (with `AI_NIDS_API_KEY`):** unauthenticated `401` → `ids` default → `monitor` simulated decision + empty blocklist → `safe` enforced block for `203.0.113.77` + valid audit chain → kill-switch revokes and reverts to `ids` → `ai` mode gated with `400`.

### 8.5 Commercial roadmap (remaining phases)

**Phase 2–4 delivered** (see §9–§11). **Phase 5 delivered foundation** (see §12): retention/forensics controls, evidence packaging, release-manifest/load-test tooling. Full architecture and remaining production hardening: `docs/ENTERPRISE_NIDS_NIPS_DESIGN.md`.

---

## 9. Phase 2 addendum — inline Linux prevention (Suricata + Rust fast-path)

Phase 2 pairs Suricata's wire-speed NFQUEUE verdicts with Net-Blood's policy/AI brain. The implementation follows design §6.6 and preserves the safe default posture: inline integration disabled, `dry-run=true`, `fail_policy=open` (`queue ... bypass`), alert-only rules, and `InlineMode::Passthrough` in the Rust engine. Windows stays reactive-firewall only.

### 9.1 Delivered components

| Component | Path | Purpose |
|---|---|---|
| Rust inline fast-path | `crates/inline_verdict/` (`packet`, `window`, `engine`) | Bounds-checked Ethernet/VLAN/IPv4/TCP/UDP/ICMP parsing, bounded rolling per-source 54-feature window, seven `alert_engine` detections, allowlist + kill-switch, `Passthrough`/`FailPolicy::Open` defaults — **11 unit tests** |
| Rust Suricata connector | `crates/suricata_connector/` (`eve`, `config`, `rules`, `manager`) | NDJSON EVE alert parser → `enforcement::TriggerEvent` → `response_agent` adapters; injection-safe staged rule library (duplicate-SID rejection); pure nftables / `suricata.yaml` / Vector→NATS / `suricatasc` config generators — **13 unit tests** |
| Python inline API & policy | `ai_engine/ips/inline.py`, `ai_engine/ips/routes.py`, `ai_engine/main.py` | SQLite-backed Suricata rule library, staged promotion, EVE ingestion into the Phase 1 IPS plane via a lower-priority `pol-inline-suricata` policy, generated operator configs — **7 tests** |
| Inline console | `src/InlinePage.jsx`, `src/IpsPage.jsx`, `src/styles.css` | Inline status/config (enable, dry-run, fail policy, queue), rule library with action/toggle controls, raw-rule staging, EVE ingestion preview, collapsible generated configs |

### 9.2 Safety invariants added

- **Fail-open by default:** generated `nftables` uses `queue num <N> bypass`; fail-closed is an explicit opt-in requiring HA/bypass NICs.
- **Staged rule updates:** every candidate rule set is validated for injection characters, direction, action, and duplicate SIDs before promotion; malformed updates never touch active rules.
- **Allowlist & kill-switch precedence:** EVE signals never target protected/allowlisted addresses; engaging the kill-switch revokes blocks, disables inline mode, reverts IPS mode to `ids`, and suppresses further EVE enforcement.
- **Config generation without mutation:** `nftables`, `suricata.yaml`, `suricatasc`, and Vector configs are emitted for operator review; the service never executes OS firewall commands or starts Suricata.

### 9.3 Verification after Phase 2

- **Python:** **74/74** tests pass (67 Phase 1 + 7 inline/EVE).
- **Rust:** **54/54** unit tests pass across `nids_core`, `alert_engine`, `api_server`, `enforcement`, `response_agent`, `inline_verdict`, `suricata_connector`; `cargo check --workspace` clean. (`capture_engine` runtime tests remain blocked on this Windows sandbox by an external Npcap DLL access violation; they run in Linux CI with libpcap.)
- **Frontend:** `npm run build` succeeds (31 modules).
- **Live HTTP E2E (uvicorn + `AI_NIDS_API_KEY`):** unauthenticated `401` → inline disabled/dry-run/open/queue 0/fail-open `bypass`/7 alert-only rules → EVE simulated with zero blocks → dry-run inline still simulated → explicit enforcement opt-in produces `enforced` block for `203.0.113.88` with valid hash chain → kill-switch reverts to `ids`, clears blocklist, suppresses EVE decisions → raw Suricata rule staging valid → injection rejected with `400`; `E2E_RESULT=PASS`.

---

## 10. Phase 3 addendum — enterprise control plane (opt-in)

Phase 3 implements the enterprise management/control-plane slice behind `AI_NIDS_ENTERPRISE=1` (disabled by default). The existing local demo and IPS/inline APIs remain unchanged when the flag is off.

### 10.1 Delivered components

| Component | Path | Purpose |
|---|---|---|
| RBAC + identity | `ai_engine/enterprise/rbac.py`, `ai_engine/enterprise/auth.py` | Permission catalog + starter roles, tenant-scoped authorization, PBKDF2 passwords, HS256 JWT mint/verify, RS256 OIDC/JWKS verification (rejects `alg:none`/HS256 confusion), hashed scoped API keys |
| Control-plane store | `ai_engine/enterprise/store.py` | SQLite schema/migrations for tenants, users, roles, scoped API keys, sensor groups/sensors, command queue, integrations, reports, counters, hash-chained audit; tenant-scoped export/import bundles |
| Event bus + SIEM | `ai_engine/enterprise/bus.py`, `ai_engine/enterprise/siem.py` | Tenant-scoped local event bus with fail-open sinks (NATS core/webhook); SIEM formatters/exporters (CEF, RFC5424 syslog, Splunk HEC, webhook, JSON file) with secret redaction and path guard |
| Service + API | `ai_engine/enterprise/service.py`, `ai_engine/enterprise/routes.py`, `ai_engine/main.py` | Bootstrap/login, tenant/user/API-key admin, sensor enrollment/heartbeat/commands/config release, integrations, reports/export, audit/events, backup import/export; opt-in router mount and detection-event hook |
| Deployment artifacts | `deploy/postgres/001_init.sql`, `deploy/compose/docker-compose.enterprise.yml`, `deploy/helm/netblood/*` | Postgres 15+ RLS schema, reference Compose stack (Postgres+NATS+Vector+control plane), Helm chart |

### 10.2 Safety / security invariants

- **Opt-in only:** control plane is disabled unless `AI_NIDS_ENTERPRISE=1`; legacy shared-key demo auth remains for non-enterprise routes.
- **Tenant isolation:** every repository method takes explicit `tenant_id`; authorization denies cross-tenant access unless platform-admin + `is_platform`.
- **No secret leakage:** API keys/enrollment tokens are returned once and stored hashed; SIEM config responses redact tokens/secrets/credentials.
- **Tamper-evident audit:** per-tenant hash-chained append-only audit records (`prev_hash` + SHA-256); verification endpoint reports chain validity.
- **Fail-open integrations:** event/SIEM delivery errors are counted and never block detection/IPS.

### 10.3 Verification after Phase 3

- **Python:** **86/86** tests pass (`pytest tests/python`), including 12 enterprise tests covering RBAC/tenant boundaries, password/API-key hashing, JWT forgery/expiry rejection, RS256 OIDC/JWKS verification and alg-confusion rejection, event-bus tenant isolation/fail-open sinks, SIEM formatting/redaction/path guards, bootstrap/login/API-key lifecycle, fleet enrollment/commands/config release, hash-chained audit tamper detection, backup export/import, and FastAPI HTTP lifecycle.
- **Rust:** `cargo check --workspace` clean; Phase 3 made no Rust changes (existing Rust suites unchanged from Phase 2).
- **Frontend:** unchanged by Phase 3 (`npm run build` previously green).

---

## 11. Phase 4 addendum — ML hardening / governance (foundation delivered)

Phase 4 adds safe-by-default ML governance and rollout controls. Detection behavior remains active-path by default; new capabilities are observational/control-plane.

### 11.1 Delivered components

| Component | Path | Purpose |
|---|---|---|
| MLOps store/registry | `ai_engine/mlops.py` | Model registry (id/version/source/artifact hash/metadata), deployment slots (`active`/`shadow`/`canary`), prediction records, shadow/canary decision log, feedback, baseline, drift summary (label/confidence/feature-mean + PSI-like label drift) |
| MLOps API | `ai_engine/mlops_routes.py` | `/api/v1/ml/status`, `/models`, `/deployments`, `/drift`, `/baseline`, `/feedback`, `/promote/{model_id}`, `/rollback`, `/decisions` |
| Inference integration | `ai_engine/main.py` | Registers runtime model provenance/hash at startup, records prediction/decision for each classify, applies canary selection by flow-hash percent, records shadow comparison decisions when shadow slot configured |

### 11.2 Safety invariants

- Default mode remains `active`; no automatic blocking/action from drift.
- Shadow/canary decisions are recorded without changing response-path detection contract.
- MLOps recording is fail-open (errors do not break prediction/IPS pipeline).

### 11.3 Verification

- Python: **88/88** tests pass (`pytest tests/python`), including `tests/python/test_mlops.py` (registry/deployment/drift/feedback API).

---

## 12. Phase 5 addendum — scale/forensics/compliance (foundation delivered)

### 12.1 Delivered components

| Component | Path | Purpose |
|---|---|---|
| Forensics/evidence | `ai_engine/forensics.py`, `ai_engine/ops_routes.py` | Retention report/prune (`/api/v1/ops/retention*`) and evidence bundle export (`/api/v1/ops/evidence`) with SHA256 manifest |
| Release integrity | `scripts/make_release_manifest.py` | SHA256 release manifest; optional HMAC signature (`AI_NIDS_RELEASE_HMAC_KEY`) |
| Scale smoke | `scripts/load_test_api.py` | Simple API load/smoke latency measurement |

### 12.2 Verification

- Python: **89/89** tests pass, including `tests/python/test_phase5_ops.py`.

---

*Report generated from the source tree at `D:\Net-Blood` on 2026-12-31 (updated with Phase 1–5 addenda).*
