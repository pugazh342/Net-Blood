# AI-NIDS · NetBlood

**AI-Powered Network Intrusion Detection System** — a cross-platform, real-time network security pipeline built around Rust, Python machine learning, SQLite, a REST API, and a Blood/WebAssembly dashboard source.

AI-NIDS captures network flows, extracts a stable 54-feature vector, classifies traffic into eight categories, combines ML predictions with deterministic detection rules, persists alerts, and presents a live security-operations dashboard.

> **Development preview:** the checked-in demo API uses a small synthetic dataset so every screen can be explored without downloading CICIDS2018. It is not a claim of production accuracy. Train and evaluate a model on your own authorized dataset before operational use.

## Features

- Live packet capture through **libpcap on Linux** and **Npcap on Windows**
- Offline `.pcap` replay and optional BPF filtering
- Safe Ethernet, IPv4, TCP, UDP, and ICMP parsing
- Bidirectional flow aggregation with a 54-value feature contract
- Python inference with **XGBoost**, optional **TensorFlow DNN**, and an autoencoder for zero-day anomaly detection
- Independent Rust rules for SYN floods, port scans, data exfiltration, brute force, DDoS volume, slow DoS, and botnet behavior
- Composite ML/rule scoring with `LOW`, `MEDIUM`, `HIGH`, and `CRITICAL` severity
- SQLite flow and alert storage, acknowledgement, filtering, and statistics
- Actix-web REST API bridge
- Responsive real-time dashboard: overview, traffic, alerts, attack map, reports, and system health
- Blood dashboard source targeting WebAssembly

## Architecture

```text
Linux libpcap / Windows Npcap
                    │
                    ▼
          Rust Capture Engine
   packets → parser → flow aggregator → 54 features
                    │ HTTP POST /api/predict
                    ▼
          Actix REST API Bridge
                    │ forwarded feature vector
                    ▼
          Python AI Inference Engine
       XGBoost · DNN · Autoencoder
                    │ classification + confidence
                    ▼
          Rust Decision & Alert Engine
       rules + composite score → SQLite
                    │
                    ▼
       Actix REST API ↔ Blood WASM / web dashboard
```

## Repository map

```text
crates/nids_core/       Shared flow, alert, scoring, and feature types
crates/capture_engine/  Rust packet capture, parser, aggregator, and API output
crates/alert_engine/    Detection rules, decision engine, and SQLite storage
crates/api_server/      Actix-web REST bridge and ML client
ai_engine/              Python inference service and training pipeline
blood_dashboard/        Blood/WebAssembly dashboard source
src/                    Runnable React development dashboard
tests/python/           API and inference tests
config.example.toml     Capture engine configuration example
```

## Quick start · browser preview + demo API

Requirements: Node.js 20+, Python 3.11+, and a Python virtual environment.

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
npm install
```

Run the API in one terminal:

```bash
npm run api
```

Run the dashboard in another terminal:

```bash
npm run dev
```

Open the Vite URL printed in the terminal (normally `http://localhost:5173`). The browser uses relative `/api` URLs; Vite proxies them to the API on port `8000`.

The demo starts with capture active. Use **Stop capture / Start capture**, acknowledge alerts, filter flows, open alert details, and export CSV reports. If the API is not running, the dashboard displays its built-in demo dataset and an offline notice.

### Production build of the browser preview

```bash
npm run build
npm run preview
```

For a production deployment, serve `dist/` behind the same reverse proxy that forwards `/api` to the API service. Do not expose packet-capture administration without authentication and network access controls.

## Rust services

Install the Rust toolchain and the platform packet-capture dependency:

```bash
# Ubuntu/Debian
sudo apt install libpcap-dev pkg-config build-essential

# macOS
brew install libpcap
```

On Windows, install **Npcap** and the Npcap SDK, then use the Visual Studio Build Tools for Rust linking. Select an interface GUID such as `\\Device\\NPF_{...}` rather than `eth0`.

```bash
cargo build --release --workspace
cargo test --workspace
```

### Run the API bridge

```bash
# Terminal 1: Python inference API (demo or trained model)
uvicorn ai_engine.main:app --host 0.0.0.0 --port 8001

# Terminal 2: Rust API bridge
AI_ENGINE_URL=http://127.0.0.1:8001 \
AI_NIDS_DB=data/ai_nids.db \
cargo run -p api_server
```

The bridge listens on `0.0.0.0:8080`. Set `AI_NIDS_MODEL_SOURCE` to describe the loaded model in health responses.

### Run packet capture

```bash
cp config.example.toml config.toml
# Edit the interface and optional BPF expression. The default flow_endpoint is
# http://127.0.0.1:8080/api/predict, which runs the full Rust pipeline.
cargo run -p capture_engine -- config.toml
```

Capture normally requires administrator/root privileges. For offline analysis through the same bridge:

```bash
NIDS_PCAP_FILE=captures/sample.pcap \
cargo run -p capture_engine -- config.toml
```

To send flows directly to the Python inference API without the Rust alert bridge, set `NIDS_FLOW_ENDPOINT=http://127.0.0.1:8001/predict`.

The capture engine sends each completed flow with metadata and exactly 54 finite feature values:

```json
{
  "flow_id": "10.0.0.1:1234-10.0.0.2:80",
  "features": [0.0, 120.0],
  "src_ip": "10.0.0.1",
  "dst_ip": "10.0.0.2",
  "src_port": 1234,
  "dst_port": 80,
  "protocol": "TCP",
  "timestamp": 1735560000000
}
```

The abbreviated `features` array above only illustrates the JSON shape; production requests contain all 54 values. The bridge forwards the feature vector to Python, then persists the flow and any resulting alert through the Rust alert engine and SQLite.

## Python AI engine

### Inference API

```bash
python3 -m ai_engine.main
# or
uvicorn ai_engine.main:app --host 0.0.0.0 --port 8000
```

The service exposes health, capture state, live statistics, flows, alerts, single/batch prediction, acknowledgement, and CSV reporting. Interactive OpenAPI documentation is available at `/docs` when running the Python service directly.

If `saved_models/scaler.pkl` and `saved_models/xgb_model.pkl` exist, the inference engine loads them automatically. Otherwise it uses the explicitly labelled deterministic demo classifier.

### Train on CICIDS2018

Prepare a CSV containing the 54 columns listed in `ai_engine/train.py` and a `Label` column. Raw CICIDS2018 releases can use different optional column names. The preparation command derives the four subflow columns and common packet-size/ratio fields, validates the shared feature contract, and writes a separate CSV without modifying the source.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m ai_engine.prepare_dataset \
  --input datasets/CICIDS2018_raw.csv \
  --output datasets/CICIDS2018_processed.csv
.venv/bin/python -m ai_engine.train \
  --dataset datasets/CICIDS2018_processed.csv \
  --output saved_models
```

Do not commit the dataset or trained model artifacts. The optional 70/10/20 train/validation/test split is performed by the trainer; report metrics only from a held-out test set.

To include the optional TensorFlow DNN and autoencoder:

```bash
pip install -r requirements-ml.txt
python3 -m ai_engine.train --dataset datasets/CICIDS2018_processed.csv
```

Training writes the scaler, XGBoost model, Random Forest baseline, optional DNN/autoencoder, and `metrics.json`. Evaluate on a held-out test set; do not report demo predictions as CICIDS2018 accuracy.

## Blood/WebAssembly dashboard

The Blood package entry is in `blood_dashboard/src/main.blood`, with package metadata in `blood_dashboard/package.blood`. It contains typed dashboard scoring/severity logic, tests, and plain-value WASM exports; `blood_dashboard/UI_REFERENCE.md` records the full visual component contract. With the Blood 0.0.25 toolchain and `wasm-ld` installed, build it with:

```bash
cd blood_dashboard
blood check .
blood build ai_nids.dashboard.root \
  -o dist/ai-nids-dashboard.wasm \
  --cdylib --target wasm32-unknown-unknown
```

Blood is experimental in the project specification. The compiler and its release-asset host were unavailable in the development sandbox, so the Blood module has not been compiler-verified here. The React dashboard is included as a runnable browser preview and uses the same REST contract; it does not require the Blood compiler. Generated WASM artifacts should be produced by your release pipeline rather than committed blindly.

## REST API

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | Service and model health |
| GET | `/api/interfaces` | Available capture interfaces |
| POST | `/api/start` | Start capture |
| POST | `/api/stop` | Stop capture |
| GET | `/api/stats` | Aggregate statistics |
| GET | `/api/stats/live` | Live stats and 60-point chart window |
| GET | `/api/flows` | Paginated/filterable flows |
| GET | `/api/flows/recent` | Recent flows |
| GET | `/api/flows/{id}` | Flow detail |
| GET | `/api/alerts` | Paginated/filterable alerts |
| GET | `/api/alerts/recent` | Recent alerts |
| GET | `/api/alerts/{id}` | Alert detail |
| POST | `/api/alerts/{id}/ack` | Acknowledge an alert |
| POST | `/api/predict` | Classify one 54-feature flow |
| POST | `/api/predict/batch` | Classify a batch of flows |
| GET | `/api/report?format=csv&start=YYYY-MM-DD&end=YYYY-MM-DD` | Download a date-filtered alert CSV report |

Prediction request:

```json
{
  "flow_id": "flow_001",
  "features": [0.0, 120.0, 80.0, 12000.0, 8000.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
}
```

A valid request contains all 54 values. Invalid lengths and non-finite values receive a `400` response.

## Testing

```bash
# Python unit and API integration tests
pip install -r requirements-dev.txt
pytest tests/python -q

# Rust unit tests (requires Rust and libpcap/Npcap development files)
cargo test --workspace

# Browser production build
npm run build
```

Tests cover flow-key normalization, feature-vector size, parser rejection of malformed input, deterministic detection rules, composite scoring, SQLite initialization, health, prediction, validation errors, and alert acknowledgement.

## Cross-platform and security notes

- The core design targets Linux x86_64/ARM64, Windows x86_64, and browser WebAssembly.
- Live capture requires the native packet-capture library and elevated privileges.
- This project is an **intrusion detection** system, not an active intrusion-prevention system.
- IPv6 deep inspection, mobile support, production authentication, and IPS mode are future work.
- The demo CORS policy is intentionally permissive for local development. Replace it with an allowlist and add authentication before internet deployment.
- Only capture traffic on systems and networks you are authorized to test.

## License

MIT — see `LICENSE`.
