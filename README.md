# Net-Blood AI-NIDS / NIPS

Net-Blood is an AI-powered Network Intrusion Detection and Prevention platform built as a hybrid Rust + Python + React system.

It combines:
- **Rust** for packet capture, flow aggregation, rule/alert processing, and enforcement primitives
- **Python (FastAPI)** for ML inference, reference PCAP parsing, IPS/inline orchestration, enterprise control plane, MLOps, and ops/forensics APIs
- **React (Vite)** for the operator dashboard

> **Project status:** Phases 1–5 delivered as working foundations in this repository (see roadmap/status below). Windows now has a validated onedir executable, native Windows Service host, and WiX/MSI installer path. Safe defaults are preserved: detection-first, loopback-only service binding, dry-run enforcement, and opt-in enterprise features.

---

## Key capabilities

### Detection (NIDS)
- CICIDS2017-aligned 54-feature flow schema
- Deterministic rule-based detection + ML inference path
- PCAP/PCAPng reference parsing in Python (stdlib `struct`) and PCAP/PCAPng parsing in Rust capture engine
- SQLite-backed flow/alert storage
- CSV alert export (`/api/report`)

### Prevention (Phase 1, reactive IPS)
- Policy-driven response plane with safe defaults (`mode=ids`, `adapter=dry-run`)
- Allowlist/protected-target precedence
- TTL blocklist, rate caps, and global kill-switch
- Hash-chained append-only audit log
- Cross-platform firewall adapters: dry-run, Linux `nftables`, Windows `netsh advfirewall` (only when explicitly configured)

### Inline integration (Phase 2, Linux/NFQUEUE design)
- Suricata EVE JSON ingestion into IPS policy engine
- Staged/validated Suricata rule library (injection-safe rendering, duplicate-SID checks)
- Config generators for `nftables` (fail-open `bypass`), `suricata.yaml` (NFQUEUE), Vector→NATS, and `suricatasc`
- Rust `inline_verdict` fast-path crate (bounded parser/window/rule checks; defaults to passthrough/fail-open)
- **Safety defaults:** inline disabled, dry-run enabled, fail-open, alert-only rules

### Enterprise control plane (Phase 3, opt-in)
- Disabled by default (`AI_NIDS_ENTERPRISE=1` required)
- Tenant-scoped RBAC + local JWT (PBKDF2 password hashing) and RS256 OIDC/JWKS verification
- Hashed scoped API keys (plaintext shown once)
- Sensor fleet enrollment/heartbeat/commands/config release APIs
- Tenant-scoped event bus (local + optional NATS/webhook sinks, fail-open)
- SIEM export formatters/sinks (CEF, RFC5424 syslog, Splunk HEC, webhook, JSON file) with secret redaction/path guard
- Hash-chained audit, backup/export/import
- Postgres RLS schema + Docker Compose/Helm deployment artifacts

### ML governance (Phase 4)
- Model registry/provenance (version/source/artifact hash/metadata)
- Deployment slots (`active` / `shadow` / `canary`) and canary flow-hash selection
- Shadow comparison decision logging
- Feedback capture, baseline snapshot, drift summary (label/confidence/feature-mean + PSI-like label drift)
- Promote/rollback APIs

### Ops / forensics (Phase 5)
- Retention report/prune endpoints
- Evidence bundle export with SHA256 manifest
- Release manifest generator (SHA256 + optional HMAC signature)
- Simple API load/smoke script

---

## Architecture

```text
                        +---------------------------+
                        |     React Dashboard       |
                        |  Overview/Traffic/Alerts  |
                        |  Prevention/Enterprise    |
                        +-------------+-------------+
                                      |
                                      | HTTP (Vite proxy / CORS)
                                      v
+-------------------+       +---------------------------+       +----------------------+
| Rust capture      | flows | FastAPI (ai_engine.main)  |       | SQLite / ML artifacts|
| engine (libpcap/  +------>+ predict/rules/store/IPS   +<----->+ flows alerts ips ... |
| Npcap, pcap/ng)   |       | inline/enterprise/ml/ops  |       +----------------------+
+-------------------+       +-------------+-------------+
                                          |
                                          | optional / local adapters
                                          v
                           +-------------------------------+
                           | nftables / netsh (opt-in)     |
                           | Suricata EVE + NFQUEUE (opt)  |
                           | NATS/webhook/SIEM sinks (opt) |
                           +-------------------------------+
```

### Design principles
- **Safe by default:** no host firewall mutation and no inline drops unless explicitly enabled.
- **Fail-open for enforcement integrations:** detection path should not fail because an enforcement/export integration fails.
- **Auditability:** IPS and enterprise actions are recorded with hash-chained audit logs.
- **Separation of concerns:** detection, policy decision, enforcement adapter, and control plane are distinct layers.

---

## Repository layout

```text
.
├── ai_engine/                 # FastAPI app, ML inference, rules, store, PCAP parser, IPS/enterprise/MLOps/ops
│   ├── ips/                   # IPS policy engine, adapters, inline Suricata/EVE integration, routes
│   ├── enterprise/            # Auth/RBAC/store/bus/SIEM/control-plane service/routes (opt-in)
│   ├── mlops.py               # Model registry/gating/drift/feedback
│   ├── forensics.py           # Retention/evidence helpers
│   └── main.py                # API entrypoint
├── crates/
│   ├── nids_core/             # Shared types
│   ├── capture_engine/        # Rust packet capture + flow aggregation (pcap/pcapng)
│   ├── alert_engine/          # Rule evaluation + alert storage
│   ├── api_server/            # Rust Actix bridge
│   ├── enforcement/           # IPS policy/blocklist/kill-switch/audit core
│   ├── response_agent/        # Firewall adapters (dry-run/nftables/netsh)
│   ├── inline_verdict/        # Inline verdict fast-path primitives
│   └── suricata_connector/    # EVE parsing/rule/config/manager primitives
├── src/                       # React dashboard
├── deploy/                    # Postgres RLS schema, compose, Helm, control-plane Dockerfile
├── scripts/                   # Dev/ops scripts (manifest, load test, dev launcher)
├── tests/python/              # Python test suite
├── docs/                      # Design/report/audit documents
├── config.example.toml        # Capture engine config example
└── README.md
```

---

## Quick start

### Prerequisites
- **Python** 3.11 or 3.12 (recommended for pinned scientific dependencies)
- **Node.js** 20+
- **Rust** stable (for Rust components)
- **Npcap/libpcap** only needed for live packet capture

### 1) Python API (local demo)

```bash
python -m venv .venv
# Windows PowerShell
.\.venv\Scripts\Activate.ps1
# Linux/macOS
# source .venv/bin/activate

pip install -r requirements.txt
python -m uvicorn ai_engine.main:app --host 127.0.0.1 --port 8000
```

API docs: `http://127.0.0.1:8000/docs`  
Health: `http://127.0.0.1:8000/api/health`

### 2) Frontend dashboard

```bash
npm install
npm run dev
```

Vite dev server: `http://127.0.0.1:5173` (proxies `/api` to `http://127.0.0.1:8000`).

### 3) Run both (development)

Run the API and Vite dashboard in separate terminals:

```bash
# Terminal 1: API on http://127.0.0.1:8000
python -m uvicorn ai_engine.main:app --host 127.0.0.1 --port 8000

# Terminal 2: Vite dev server on http://127.0.0.1:5173
npm run dev
```

### Application mode (single port, Windows/Linux)

Build the frontend and run the API server; it serves the dashboard from `dist/` automatically.

```bash
npm run build
python run_app.py
```

- Windows launcher: `powershell -ExecutionPolicy Bypass -File scripts/run_windows.ps1`
- Linux launcher: `bash scripts/run_linux.sh`
- Linux service template: `deploy/linux/netblood.service`

#### Package as executable (PyInstaller)

```powershell
# Windows: builds dashboard, runs tests, and creates release\windows\app\NetBlood\NetBlood.exe
powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1
```

```bash
# Linux
bash scripts/build_linux.sh
```

The Windows build is an **onedir** PyInstaller application:

```text
release\windows\app\NetBlood\
    NetBlood.exe
    _internal\...
```

`dist\` remains the frontend-only Vite output; Windows release artifacts are written under `release\windows\` so a later frontend build cannot delete them.

`NetBlood.exe` supports:

```text
NetBlood.exe                 # desktop/server mode + browser
NetBlood.exe --service       # Windows SCM entry point
NetBlood.exe --service-debug # service environment in the console
NetBlood.exe --dashboard     # open http://127.0.0.1:8000 in the browser
```

#### Build the Windows MSI and service installer

After `scripts\build_windows.ps1` succeeds:

```powershell
powershell -ExecutionPolicy Bypass -File packaging\build_msi.ps1
```

Output:

```text
release\windows\NetBlood-<version>-x64.msi
```

The MSI:

- Installs to `C:\Program Files\NetBlood`
- Registers and starts `NetBloodService` (`NetBlood AI-NIDS Service`)
- Runs as `LocalSystem` with `NetBlood.exe --service`
- Binds the API/dashboard to `http://127.0.0.1:8000`
- Creates writable state under `C:\ProgramData\NetBlood`
- Adds a Start Menu shortcut named **NetBlood Dashboard**
- Stops and removes the service on uninstall while preserving ProgramData by default

Install or uninstall silently from an elevated shell:

```powershell
msiexec /i "release\windows\NetBlood-1.2.0-x64.msi" /qn /l*v "$env:TEMP\netblood-install.log"
msiexec /x "release\windows\NetBlood-1.2.0-x64.msi" /qn /l*v "$env:TEMP\netblood-uninstall.log"
```

The MSI is unsigned until a code-signing certificate is configured. See
[`docs/WINDOWS_PACKAGING.md`](docs/WINDOWS_PACKAGING.md) for build details,
verification commands, Npcap handling, logging, upgrade/uninstall behavior, and
current limitations.

#### Npcap on Windows

Npcap is optional for the bundled demo and PCAP/PCAPng replay paths; it is only
required for live capture. The helper below detects the running Npcap driver or
registry installation, verifies the official download signature/hash, and
launches the vendor installer:

```powershell
powershell -ExecutionPolicy Bypass -File packaging\install_deps.ps1
```

Free Npcap silent installation is restricted to Npcap OEM. The script therefore
uses the normal vendor setup UI for the free installer; supply `-OemInstaller`
with a licensed OEM installer for silent deployment.

#### Docker (Linux container)
```bash
docker build -t netblood:latest .
docker run --rm -p 8000:8000 netblood:latest
```

---

## Configuration

### Core API environment variables

| Variable | Default | Purpose |
|---|---:|---|
| `AI_NIDS_API_KEY` | empty | Optional shared API key for `/api/*` (except `/api/health`) |
| `AI_NIDS_CORS_ORIGINS` | `*` | Comma-separated CORS origins |
| `AI_NIDS_RATE_LIMIT_PER_MIN` | `0` | Optional in-process rate limit (`0` disables) |
| `AI_NIDS_DB_PATH` | `<data-dir>/ai_nids.db` | Canonical SQLite path shared by the main store and optional ML/enterprise stores |
| `AI_NIDS_DB` | legacy DB path | Backwards-compatible primary-store path; used only when `AI_NIDS_DB_PATH` is unset |
| `NETBLOOD_DATA_DIR` | platform-specific data directory | Overrides the writable data directory for databases |
| `NETBLOOD_HOME` | repo / `%LOCALAPPDATA%\NetBlood` / `%PROGRAMDATA%\NetBlood` in service mode | Overrides the NetBlood state root; logs go under `<home>/logs` |
| `NETBLOOD_LOG_DIR` | `<home>/logs` | Overrides the service log directory |
| `AI_NIDS_MODEL_DIR` | `saved_models` | Model artifact directory |
| `AI_NIDS_MODEL_TYPE` | `xgboost` | `xgboost` / `dnn` / `autoencoder` / `ensemble` |

### IPS (Phase 1)

| Variable | Default | Purpose |
|---|---:|---|
| `AI_NIDS_IPS_MODE` | `ids` | `ids` / `monitor` / `safe` (`ai` gated) |
| `AI_NIDS_IPS_FIREWALL` | `dry-run` | `dry-run` / `nftables` / `netsh` |
| `AI_NIDS_IPS_AUDIT_LOG` | unset | Optional IPS audit log path |
| `AI_NIDS_IPS_PROTECTED` | local defaults | Comma-separated protected CIDRs/IPs |
| `AI_NIDS_IPS_ALLOWLIST` | empty | Comma-separated allowlisted CIDRs/IPs |
| `AI_NIDS_IPS_AI_MODE` | `0` | Must be `1` to allow `ai` mode |

### Inline (Phase 2)

| Variable | Default | Purpose |
|---|---:|---|
| `AI_NIDS_IPS_INLINE` | `0` | Enable inline integration logic |
| `AI_NIDS_IPS_INLINE_DRY_RUN` | `1` | Keep inline decisions simulated |
| `AI_NIDS_IPS_INLINE_FAIL_POLICY` | `open` | `open` (bypass) / `closed` |
| `AI_NIDS_IPS_INLINE_QUEUE` | `0` | NFQUEUE number |
| `AI_NIDS_EVE_PATH` | `/var/log/suricata/eve.json` | EVE file path (for generated configs) |

### Enterprise control plane (Phase 3, opt-in)

| Variable | Default | Purpose |
|---|---:|---|
| `AI_NIDS_ENTERPRISE` | `0` | Enables `/api/v1/enterprise/*` |
| `AI_NIDS_JWT_SECRET` | empty | Local HS256 JWT signing secret (required for local login/JWT) |
| `AI_NIDS_BOOTSTRAP_TOKEN` | empty | One-time platform bootstrap token |
| `AI_NIDS_OIDC_ISSUER` | empty | OIDC issuer URL (RS256 JWKS discovery) |
| `AI_NIDS_OIDC_AUDIENCE` | `netblood-api` | OIDC audience |
| `AI_NIDS_ENTERPRISE_STORE` | `sqlite` | `sqlite` or `postgres` |
| `AI_NIDS_PG_DSN` | empty | Postgres DSN (when store=postgres) |
| `AI_NIDS_ENTERPRISE_DB` | `AI_NIDS_DB_PATH` | Enterprise SQLite path |
| `AI_NIDS_NATS_URL` | empty | Optional NATS sink |
| `AI_NIDS_EVENT_WEBHOOK_URL` | empty | Optional event webhook sink |
| `AI_NIDS_SIEM_EXPORT_DIR` | empty | Constrain JSON-file SIEM export path |

### MLOps / Ops

| Variable | Default | Purpose |
|---|---:|---|
| `AI_NIDS_MLOPS_DB` | `AI_NIDS_DB_PATH` / memory | MLOps registry/feedback/decision DB |
| `AI_NIDS_RELEASE_HMAC_KEY` | empty | Optional HMAC signature for release manifest script |

---

## API overview

### Core
- `GET /api/health`
- `GET /api/stats`
- `GET /api/alerts`
- `GET /api/flows`
- `POST /api/predict`
- `POST /api/predict/batch`
- `POST /api/capture/pcap`
- `GET /api/report`

### IPS (Phase 1)
- `GET /api/v1/ips/status`
- `POST /api/v1/ips/mode`
- `POST /api/v1/ips/kill-switch`
- `GET/POST /api/v1/ips/policies`
- `GET/POST/DELETE /api/v1/ips/allowlist`
- `GET/POST/DELETE /api/v1/ips/blocklist`
- `GET /api/v1/ips/decisions`
- `GET /api/v1/ips/audit`

### Inline (Phase 2)
- `GET/POST /api/v1/ips/inline/status|config`
- `GET/POST /api/v1/ips/inline/rules*` (list/upsert/stage/promote/toggle/action)
- `POST /api/v1/ips/inline/eve` (NDJSON/JSON body ingestion)
- `GET /api/v1/ips/inline/configs` (generated config previews)

### ML governance (Phase 4)
- `GET /api/v1/ml/status`
- `GET/POST /api/v1/ml/models`
- `POST /api/v1/ml/deployments`
- `GET/POST /api/v1/ml/feedback`
- `GET/POST /api/v1/ml/drift` and `/api/v1/ml/baseline`
- `POST /api/v1/ml/promote/{model_id}` / `POST /api/v1/ml/rollback`
- `GET /api/v1/ml/decisions`

### Ops / forensics (Phase 5)
- `GET /api/v1/ops/retention`
- `POST /api/v1/ops/retention/prune`
- `GET /api/v1/ops/evidence`

### Enterprise control plane (Phase 3, opt-in)
Mounted only when `AI_NIDS_ENTERPRISE=1`:
- `/api/v1/enterprise/bootstrap*`, `/auth/login`, `/status`
- tenants/users/api-keys
- sensor-groups/sensors/heartbeat/commands/acks/config releases
- integrations/reports/audit/events/backup

---

## Testing and verification

### Python tests
```bash
# Windows
.\.venv\Scripts\python.exe -m pytest tests/python -q

# Linux/macOS
.venv/bin/python -m pytest tests/python -q
```

### Frontend build
```bash
npm run build
```

### Rust checks (workspace)
```bash
cargo check --workspace
cargo test -p nids_core -p alert_engine -p api_server -p enforcement -p response_agent -p inline_verdict -p suricata_connector
```

> Note: `capture_engine` runtime tests may be environment-sensitive on Windows/Npcap setups. Workspace compile/check and the other crate tests can still validate the Rust core.

### Windows installer/service verification

Build and installation commands, service paths, and the latest MSI validation record are in [`docs/WINDOWS_PACKAGING.md`](docs/WINDOWS_PACKAGING.md). The packaged Windows service is loopback-only; use an authenticated reverse proxy or VPN before exposing the dashboard remotely.

---

## Security and safety notes

- **Do not expose the API publicly without hardening.** Set `AI_NIDS_API_KEY`, restrict `AI_NIDS_CORS_ORIGINS`, and place behind a trusted reverse proxy.
- **Enterprise mode is opt-in** and should be configured with strong `AI_NIDS_JWT_SECRET` / bootstrap token and/or OIDC.
- **Inline blocking is opt-in.** Keep `dry-run` and fail-open defaults until validated in a lab/staging environment.
- **Windows inline NFQUEUE is not supported.** Windows enforcement is reactive (`netsh` adapter) when explicitly enabled.
- **Release signing:** the provided manifest script supports SHA256 + optional HMAC; use Authenticode for Windows EXE/MSI signing and Sigstore/cosign or ed25519 for release-manifest signing in CI.
- **Windows service privilege:** `NetBloodService` runs as `LocalSystem` because capture/firewall operations may require elevated rights. In a high-security deployment, split the privileged capture/response helper from the web/API service and restrict the service via firewall and least-privilege policies.

---

## Deployment references

- Enterprise Postgres RLS schema: `deploy/postgres/001_init.sql`
- Compose reference: `deploy/compose/docker-compose.enterprise.yml`
- Helm chart: `deploy/helm/netblood/`
- Control-plane Dockerfile: `deploy/control-plane/Dockerfile`

---

## Documentation

- `PROJECT_REPORT.md` / `PROJECT_REPORT.pdf` — project report (Phases 1–5)
- `docs/ENTERPRISE_NIDS_NIPS_DESIGN.md` / `.pdf` — architecture and roadmap/design
- `docs/AUDIT_TEST_REPORT.md` / `.pdf` — audit/test report
- `docs/WINDOWS_PACKAGING.md` — Windows EXE/service/MSI build, install, verification, and troubleshooting runbook
- `config.example.toml` — capture engine config example

---

## Known limitations

- No live NFQUEUE/Suricata production drop-path was executed in this development sandbox.
- No real Postgres/NATS cluster runtime validation was executed in this development sandbox.
- `capture_engine` runtime tests can fail on some Windows/Npcap environments due to external DLL/runtime issues.
- Postgres enterprise backend includes factory/RLS schema/entrypoint; full CRUD parity and real DB integration tests remain production-hardening work.
- The Windows EXE/MSI is unsigned and does not yet chain Npcap as an automated Burn prerequisite; live Rust/Npcap capture is not included in the validated packaged-service path.
- Windows MSI recovery actions and a clean-VM reboot/upgrade/uninstall matrix remain final release-hardening work.

---

## License

Net-Blood is released under the MIT License. See [`LICENSE`](LICENSE).
