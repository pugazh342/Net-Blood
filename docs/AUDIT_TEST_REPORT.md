# Net-Blood Audit & Test Report (Phases 1–5)

**Date:** 2026-12-31  
**Scope:** `D:\Net-Blood` (local workspace, all changes uncommitted)  
**Auditor mode:** automated code/test audit + smoke verification (no git commit/push)

## 1. Executive summary

The Phase 1–5 implementation was audited and tested. Core Python tests, frontend build, Rust workspace check, and Rust unit tests for the non-Npcap-runtime crates all passed. A live FastAPI smoke check (TestClient) confirmed key endpoints return healthy responses and that the enterprise control plane remains disabled by default.

**Overall result:** PASS (with documented environment/production-hardening limitations).

## 2. Scope audited

- Phase 1 reactive IPS: `ai_engine/ips/*`, `crates/enforcement`, `crates/response_agent`, UI `src/IpsPage.jsx`
- Phase 2 inline Linux integration: `crates/inline_verdict`, `crates/suricata_connector`, `ai_engine/ips/inline.py`, `src/InlinePage.jsx`
- Phase 3 enterprise control plane (opt-in): `ai_engine/enterprise/*`, `deploy/postgres/*`, `deploy/compose/*`, `deploy/helm/*`, `src/EnterprisePage.jsx`
- Phase 4 ML governance: `ai_engine/mlops.py`, `ai_engine/mlops_routes.py`, main integration
- Phase 5 ops/forensics: `ai_engine/forensics.py`, `ai_engine/ops_routes.py`, `scripts/make_release_manifest.py`, `scripts/load_test_api.py`
- Existing detection/API/store/rules/capture parser paths modified by baseline bug fixes.

## 3. Tests executed

| Check | Command / method | Result |
|---|---|---:|
| Python unit/integration suite | `.\.venv\Scripts\python.exe -m pytest tests/python -q` | **89 passed, 1 warning** |
| Frontend production build | `npm run build` | **PASS** (32 modules) |
| Rust workspace compile | `cargo check --workspace` | **PASS** (2 unused-dep warnings in `nids_core` manifest) |
| Rust unit tests (safe crates) | `cargo test -p nids_core -p alert_engine -p api_server -p enforcement -p response_agent -p inline_verdict -p suricata_connector` | **54 passed, 0 failed** |
| API smoke (TestClient) | health/stats/predict/ips/inline/ml/ops/evidence + enterprise-disabled probe | **PASS** (`enterprise_disabled=404`) |

### 3.1 Python suite coverage highlights

- Auth/API contract, PCAP/PCAPng parsing, rules, schema/store behavior.
- IPS: defaults, mode switching, monitor/safe simulation/enforcement, allowlist/protected targets, kill-switch, rate cap, audit chain, adapter failure rollback.
- Inline: safe defaults, config validation, EVE parsing/signals/allowlist, dry-run vs enforcement gating, kill-switch suppression, rule staging/validation/promotion/persistence, config generators.
- Enterprise: RBAC/tenant boundaries, password/API-key hashing, JWT forgery/expiry rejection, RS256 OIDC/JWKS verification + alg-confusion rejection, real local JWKS HTTP integration, mTLS sensor fingerprint binding, event bus tenant isolation/fail-open, SIEM formatting/redaction/path guards, bootstrap/login/key lifecycle, fleet enrollment/commands/config release, audit tamper detection, backup export/import/rate-limit, FastAPI HTTP lifecycle.
- MLOps: registry/deployment/drift/feedback API.
- Ops: retention report/prune and evidence bundle export.

## 4. Safety/default posture audit

| Control | Expected default | Observed |
|---|---|---|
| IPS mode | `ids` | `ids` |
| IPS firewall adapter | dry-run / no host mutation | dry-run |
| Inline integration | disabled | disabled |
| Inline dry-run | enabled | enabled |
| Inline fail policy | open (`queue ... bypass`) | open |
| Enterprise control plane | disabled unless `AI_NIDS_ENTERPRISE=1` | disabled (`/api/v1/enterprise/*` returns 404 when off) |
| ML gating | active/observational | active |
| Secrets in API key storage | hashed only | hashed (plaintext returned once) |
| Audit log | append-only hash-chained | verified by tamper-detection tests |

## 5. Findings and limitations

### 5.1 Environment limitations (not code regressions)

1. **`capture_engine` runtime tests blocked on this Windows sandbox**: `cargo test -p capture_engine` previously crashed with `STATUS_ACCESS_VIOLATION (0xc0000005)` in Npcap DLL path; workspace compile/link is OK. Run capture-engine runtime tests on Linux CI/libpcap or a healthy Npcap host.
2. **No live Suricata/NFQUEUE/NATS/Postgres in this environment**: inline and enterprise integrations were validated by unit/API/smoke tests and config generation, not by live NFQ packet-drop or real Postgres/NATS cluster runs.
3. **PDF visual rendering not inspected** (no image rendering model): PDFs regenerated; page counts/text presence checked previously during Phase 2/5 doc generation.

### 5.2 Production-hardening items (expected next work)

1. **Postgres backend**: factory/entrypoint exists (`AI_NIDS_ENTERPRISE_STORE=postgres` + DSN) and RLS schema is provided; full CRUD parity implementation and integration tests against real Postgres remain.
2. **mTLS in production**: sensor cert-fingerprint binding is implemented at API layer; production should enforce mTLS at ingress/proxy and pass trusted identity headers/cert fingerprints.
3. **Release signing**: manifest script supports SHA256 + optional HMAC; production should use Sigstore/cosign or ed25519 signing in CI with immutable artifact storage.
4. **Rust warnings**: `nids_core` manifest has 2 unused dependency warnings (`serde_json`, `thiserror`) from prior codebase state; non-blocking.
5. **ML governance**: shadow/canary are control-plane/gating records using the current runtime engine; multi-model loaded shadow execution and automated rollback policies are next-step hardening.

### 5.3 Security notes

- No `alg:none` JWT acceptance; RS256 OIDC verification requires RSA/RS256 and validates issuer/audience/exp.
- API keys/sensor enrollment tokens are stored hashed; plaintext returned only at creation/enrollment.
- SIEM URL validation rejects credentialed URLs and cleartext HTTP unless explicitly enabled; JSON-file export path constrained by `AI_NIDS_SIEM_EXPORT_DIR`.
- Audit chain tamper detection tested.
- CORS is configurable; default remains `*` for local demo compatibility—production should set `AI_NIDS_CORS_ORIGINS` to trusted origins.

## 6. Artifacts delivered

- Code: Phase 1–5 implementation in working tree (uncommitted).
- Reports/docs: `PROJECT_REPORT.md` / `PROJECT_REPORT.pdf`, `docs/ENTERPRISE_NIDS_NIPS_DESIGN.md` / `.pdf`, this `docs/AUDIT_TEST_REPORT.md`.
- Tests: `tests/python/` (89 passing tests total).

## 7. Recommendation

**Accept for controlled demo/staging** with documented defaults. Before production/commercial rollout, complete the production-hardening items in §5.2 and run live-environment validation (Linux NFQUEUE+Suricata drop path, Postgres+NATS HA, mTLS ingress, signed CI releases, and capture-engine runtime tests on supported host).
