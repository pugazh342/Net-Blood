# Net-Blood Enterprise NIDS + NIPS
## Target Architecture, Detailed Design & Roadmap

| Document property | Value |
|---|---|
| Document type | Engineering design + delivery roadmap (pre-implementation) |
| Product | Net-Blood / AI-NIDS — combined **NIDS + NIPS** |
| Date | 2026-12-31 |
| Status | Draft for review — no Phase work started |
| Baseline code | `D:\Net-Blood` (post-audit fixes; Python 57 tests, Rust core/alert/api tests green, bridge E2E verified) |
| Locked decisions | **(1)** Commercial / product-grade ambition · **(2)** Hybrid enforcement: reactive cross-platform first, true inline next · **(3)** Windows + Linux (inline advanced features Linux-first) · **(4)** Produce design + roadmap before coding |

---

## 0. Purpose, scope and non-goals

This document defines how the current Net-Blood prototype evolves into a **commercial-grade, combined Network Intrusion Detection and Prevention System (NIDS + NIPS)**. It covers:

- the target product architecture and deployment topology;
- the new **prevention/enforcement (IPS)** plane and its safety model;
- concrete new services/crates, data models, APIs and UI modules mapped to the existing code;
- high-availability, security, compliance, observability and testing requirements;
- a phased, resourced roadmap with acceptance criteria.

**In scope:** network detection, reactive and inline prevention, a central management/analytics plane, sensor agents, policy/audit, enterprise hardening.

**Non-goals (for this program):** endpoint EDR, email/web/SWG, full SIEM replacement, TLS interception by default, and a from-scratch high-performance signature engine where mature open source already exists.

> **Guiding build-vs-integrate principle:** Net-Blood's differentiated value is the **AI/ML analytics, the unified Rust/Python feature contract, the SOC console and orchestration**. For wire-speed inline prevention, **integrate Suricata** rather than re-implementing a decade of protocol/evasion work. The custom Rust engine remains the lightweight sensor, flow-feature producer and cross-platform reactive enforcer.

---

## 1. Product vision and editions

A **central manager** governs many **sensors**. Sensors observe traffic (passive TAP/SPAN or inline bridge), run detection, and enforce policy. The manager provides the AI/SOC console, ML analytics, rule/policy lifecycle, multi-tenancy, audit, reporting and integrations.

| Edition | Shape | Target |
|---|---|---|
| **Net-Blood One** | Single node: sensor + manager + UI + SQLite/Postgres + reactive IPS | SMB / lab / prosumer / demo appliance |
| **Net-Blood Enterprise** | Redundant manager cluster + many sensors + Postgres + message bus + optional inline bridges | Mid-market / enterprise / MSSP |
| **Net-Blood MSSP** | Multi-tenant manager, per-customer isolation, central threat-intel and reporting | Managed security service providers |

The same codebase ships all editions; clustering, tenancy and HA are feature-gated.

**Commercial-grade definition of done:** HA where required, RBAC + audit + compliance mapping, signed and packaged agents, documented performance/scale numbers, false-positive tuning workflow, SIEM integration, backup/restore, upgrade/migration path, runbooks, and a validated test/benchmark suite.

---

## 2. Design principles and safety

1. **Separate the planes.** Packet/verdict path (fast, native) · enforcement actions (privileged agent) · analytics (Python/ML) · control/management (API) · presentation (React). A failure in ML or the UI must never block traffic unsafely.
2. **Safe by default.** Fresh installs run **IDS-only**. Prevention is enabled explicitly, starts in **monitor/shadow mode**, and only graduates to enforcement after tuning.
3. **Fail-open for availability, configurable to fail-closed.** Inline devices default to `queue-bypass`/hardware bypass so a dead IPS does not cut the network; high-security sites may choose fail-closed with hardware bypass NICs.
4. **Least privilege.** The management API and UI never run as root/SYSTEM. A small **signed response agent** holds OS firewall/raw-socket privileges and accepts only authenticated, authorized, audited commands.
5. **Every block is scoped, time-bound, reversible and audited.** TTLs, allowlists, maintenance windows, rate limits on actions, and one-click rollback.
6. **Protect the protectors.** Management IPs, the sensor's own addresses, and configured critical CIDRs are permanently allowlisted from auto-blocking.
7. **Explainability.** Every enforcement action records the triggering alert/rule/ML score, policy, actor (human or automation), target, TTL and result.
8. **Measure before enforcing.** ML-driven blocking is gated behind shadow-mode precision/recall thresholds; deterministic rules block first.
9. **Backward compatible.** The existing `/api/*` appliance contract and the React dashboard keep working; new enterprise APIs are versioned under `/api/v1`.

---

## 3. Current-state assessment (baseline)

### 3.1 What exists and is reusable

- **`crates/nids_core`** — `FlowKey`, `FlowFeatures` (54), `FlowRecord`, `Alert`, `AlertSeverity`, `CompositeScorer`. Stable shared contract.
- **`crates/capture_engine`** — libpcap/Npcap capture, Ethernet/IPv4/TCP/UDP/ICMP parser, bidirectional flow table, 54-feature extraction, classic PCAP + PCAPng replay, async HTTP sender.
- **`crates/alert_engine`** — 7 deterministic rules (`SYN_FLOOD`, `PORT_SCAN`, `DATA_EXFILTRATION`, `BRUTE_FORCE`, `DDoS_VOLUME`, `SLOW_DOS`, `BOTNET_BEACON`), 70/30 fusion with severity floor, alert generator, SQLite store.
- **`crates/api_server`** — Actix-web bridge on `:8080`, ML client, flows/alerts/stats/report routes, opt-in API-key middleware, CORS env.
- **`ai_engine`** — FastAPI reference service: PCAP/PCAPng parsing, feature contract, XGBoost/RF/(optional DNN/Autoencoder), Python rules, SQLite, training pipeline, CSV reports, opt-in key + rate limiting.
- **`src/`** — React 19 + Vite SOC console: Overview, Traffic, Alerts, Attack Map, Reports, System Health; polling, offline demo fallback, CSV export.
- **`blood_dashboard/`** — Blood/WASM scoring exports (experimental).
- **Quality baseline** — Python 57 tests; Rust core/alert/api tests (11) green; bridge↔Python live E2E 8/8; CI with Python/Frontend/Rust/Blood jobs.

### 3.2 Critical gaps for IPS / enterprise

| Gap | Consequence | Addressed by |
|---|---|---|
| Detection is **post-flow** (120 s idle / 300 s active flush) and uses an HTTP+Python hop | Cannot block the attack in progress | §5 fast data plane + §6 enforcement |
| No verdict/drop path, no firewall/RST/route actions | IDS only | §6 Enforcement Manager + Response Agent |
| No monitor mode, allowlist, TTL, kill-switch, enforcement audit | Unsafe to auto-block | §6.4 policy & safety |
| Single shared API key; no users/RBAC/MFA/TLS | Not enterprise | §9 security + §8 API |
| SQLite, single node, in-process state | No HA/multi-tenant/scale | §7 data layer + §10 HA |
| No rule/signature lifecycle or standard rule import | Weak detection coverage vs Suricata | §5.3 + Phase 2 |
| No SIEM/metrics/forensics/PCAP retention | Weak operations/compliance | §11 observability + Phase 5 |
| ML is demo heuristic; no drift/feedback/model ops | Cannot trust ML auto-blocking | §12 ML hardening |
| Windows true-inline needs a kernel driver | Platform limitation | Reactive on Windows; inline Linux-first (§6.6) |

---

## 4. Target logical architecture

```text
                              ┌──────────────────────────────┐
                              │   React Enterprise Console   │  (existing src/ evolved)
                              │  SOC · IPS · Policy · RBAC · │
                              │  Sensors · Intel · Reports   │
                              └───────────────┬──────────────┘
                                              │ HTTPS / OIDC · SSE live feed
                              ┌───────────────▼──────────────┐
                              │      Management Server       │  NEW crates/management_server
                              │  tenants · RBAC · config ·   │  (evolved from api_server)
                              │  policy · audit · reports    │
                              └───┬───────────────┬──────────┘
                 mTLS Agent API   │               │  SQL / cache / bus
              ┌───────────────────▼──┐      ┌─────▼──────────────────────┐
              │   Message Bus (NATS/ │      │ Postgres (+Timescale) ·    │
              │   Kafka) + Redis     │      │ S3/MinIO PCAP · Vault/KMS  │
              └───────┬──────────────┘      └────────────────────────────┘
                      │ events / commands
        ┌─────────────┴──────────────┬──────────────────────────┐
        ▼                            ▼                          ▼
┌──────────────────┐      ┌────────────────────┐      ┌────────────────────┐
│ Linux Sensor     │      │ Windows Sensor     │      │ Inline IPS Sensor  │
│ capture_engine   │      │ capture_engine     │      │ Suricata NFQ /     │
│ + alert_engine   │      │ + alert_engine     │      │ Rust NFQ fast-path │
│ + response_agent │      │ + response_agent   │      │ + response_agent   │
│ (nft/iptables/   │      │ (Windows Firewall/ │      │ nft sets · RST ·   │
│  RST/blackhole)  │      │  NetSecurity/RST)  │      │ bypass · audit     │
└────────┬─────────┘      └─────────┬──────────┘      └─────────┬──────────┘
         │ passive TAP/SPAN         │ passive                    │ inline bridge / NFQ
   ──────┴──────────          ──────┴─────────            ──────┴──────────
        mirrored traffic          mirrored traffic             live traffic ⇄
```

### 4.1 Plane responsibilities

1. **Data plane (fast)** — packet acquisition, parsing, stateful tables, signatures, rate/threshold rules, blocklist lookup, verdict. **No Python, no HTTP, no disk writes on the verdict path.**
2. **Enforcement plane (privileged agent)** — applies firewall/route/RST actions requested by the policy engine; runs as root/SYSTEM; local authenticated IPC only.
3. **Analytics plane (slow)** — Python ML, correlation, threat-intel enrichment, anomaly detection, recommended actions; consumes the event bus.
4. **Control plane** — management API, tenancy/RBAC, configuration/policy/rule distribution, audit, reporting, sensor lifecycle.
5. **Presentation plane** — React console + optional WASM; live feeds over SSE/WebSocket.

### 4.2 Deployment topologies

- **All-in-one (Net-Blood One):** all planes on one Linux/Windows host; SQLite or local Postgres; reactive IPS. This is the direct evolution of the current repo and the Phase 1 deliverable.
- **Passive sensor + central manager:** sensors capture and send events; manager + Postgres + bus run centrally; enforcement is reactive on each sensor.
- **Inline IPS bridge (Linux):** sensor sits between router and protected segment (or NFQUEUE); Suricata/Rust verdict engine drops live attacks; reactive agent manages persistent block sets.
- **HA pair:** two inline nodes with heartbeat + VRRP/ECMP and hardware/software bypass; manager cluster behind a load balancer.

---

## 5. Detection architecture for prevention

### 5.1 Two-tier detection

**Tier 1 — Fast path (Rust, in/near packet path)**
- Static blocklist/allowlist lookup (LPM hash set).
- Existing 7 threshold rules evaluated on **rolling packet/flow state** (not only at flow close): SYN rate, new-connection rate, RST rate, bytes/sec, unique-dst-port rate, asymmetric traffic, long-low-rate connections.
- Simple stateful signatures and (Phase 2) Suricata-compatible rules.
- Early-flow features (first N packets / first ~1–5 s) for immediate decisions.
- Outputs a `FastVerdict { Pass | Drop | Reject | RateLimit | Flag }` plus a `DetectionEvent`.

**Tier 2 — Slow path (existing pipeline, async)**
- Full 54-feature flow → Python XGBoost/DNN/Autoencoder → fusion with Rust rules → correlation across flows/hosts → threat-intel enrichment.
- Produces a **risk score and recommended action**; high-confidence recommendations are sent to the Policy Engine. ML never touches packets directly.

### 5.2 Unified event and decision model

```text
DetectionEvent {
  event_id, tenant_id, sensor_id, ts,
  kind: signature|threshold|ml|anomaly|intel,
  rule_id / signature_id / model_version,
  severity, confidence,
  src_ip, dst_ip, src_port, dst_port, protocol,
  flow_id?, packet_ref?, pcap_offset?,
  evidence: { features?, matched?, tags? }
}

IpsDecision {
  decision_id, event_id, ts,
  mode: ids|monitor|safe|ai,
  action: allow|alert|block_src|block_dst|block_5tuple|rate_limit|rst|blackhole|quarantine,
  target, ttl_seconds, reason, policy_id,
  source: human:<user> | automation:<policy>,
  state: simulated|approved|enforced|failed|expired|revoked|rolled_back
}
```

### 5.3 Signature strategy

- **Phase 1:** keep the 7 custom rules; externalize thresholds to policy configuration.
- **Phase 2:** integrate **Suricata** and consume **Emerging Threats Open** / custom rules; provide a Net-Blood rule library UI with enable/disable, tuning (threshold/suppress), and staged updates. Translate the 7 Net-Blood rules into equivalent Suricata rules where practical so the inline engine covers them.
- **Phase 3:** threat-intel feeds (IP/domain/hash) with STIX/TAXII and custom lists; feeds populate block sets with TTL and confidence.

---

## 6. Enforcement (IPS) design — the new core

### 6.1 Components

```text
┌──────────────────────── Management Server ────────────────────────┐
│  Policy Engine · Blocklist Service · Enforcement Orchestrator ·   │
│  Audit Log · Kill-switch · Approval Workflow                      │
└───────────────┬───────────────────────────────┬───────────────────┘
        signed mTLS commands (Agent API)        │ blocklist sync (bus/Redis)
                ▼                                ▼
┌──────────────────────── Sensor Host ──────────────────────────────┐
│  netblood-response-agent (privileged, root/SYSTEM, signed)        │
│   ├─ FirewallAdapter (nftables/iptables · Windows NetSecurity)    │
│   ├─ RouteAdapter (blackhole/null-route)                          │
│   ├─ RstInjector (raw socket; best-effort on Windows)             │
│   ├─ NfqController / SuricataCtl (Phase 2, Linux)                 │
│   └─ Local audit + health + self-protection                        │
│  ─────────────────────────────────────────────────────────────    │
│  capture_engine / inline engine (unprivileged data plane)         │
└───────────────────────────────────────────────────────────────────┘
```

The **Response Agent** is the only privileged component. The sensor and manager request actions over a local authenticated channel (Windows Named Pipe/gRPC over localhost with a per-install token; Linux Unix socket + mTLS or root-owned socket). This avoids running the Actix/Python stack as administrator.

### 6.2 Action adapters (cross-platform)

| Action | Linux implementation | Windows implementation |
|---|---|---|
| Block source IP | `nft` set `nb_block_src` (preferred) or `ipset`+`iptables` | `New-NetFirewallRule` (In+Out) / `netsh advfirewall` |
| Block destination / 5-tuple | `nft`/`iptables` rich rules with protocol/ports | NetSecurity rules with `-RemoteAddress/-RemotePort/-Protocol` |
| Null-route | `ip route add blackhole <ip>/32` | `route add <ip> mask 255.255.255.255 0.0.0.0` (or firewall block) |
| TCP RST | Raw socket crafted RST (or `tcpkill`-style) | Best-effort via helper; primary action is firewall block (Windows restricts raw TCP) |
| Rate limit | `nft ... limit rate` / `tc`/`htb` | Firewall + QoS policy (limited); agent-managed token bucket in sensor |
| Inline drop (Phase 2) | NFQUEUE verdict or Suricata NFQ; AF_XDP later | Not available without signed WFP/NDIS driver — use reactive mode |
| Persistent block set | nft set with timeout / ipset | Firewall rules with expiry tracked by agent (reconciler) |

All adapters are behind a Rust trait so they are mockable in tests:

```rust
#[async_trait]
pub trait FirewallAdapter: Send + Sync {
    async fn apply(&self, action: &EnforcementAction) -> Result<AppliedRuleRef>;
    async fn revoke(&self, reference: &AppliedRuleRef) -> Result<()>;
    async fn list(&self) -> Result<Vec<AppliedRule>>;
    async fn reconcile(&self, desired: &Blocklist) -> Result<ReconcileReport>;
}
```

### 6.3 Blocklist lifecycle

- **Hot set:** in-memory `DashMap`/LRU in the sensor for O(1) packet lookup and fast adapter sync.
- **Persistent:** `blocklist_entries` table (manager) + local agent cache (survives restart).
- **Distributed:** manager publishes blocklist deltas over the bus/Redis; sensors acknowledge.
- **TTL & expiry:** every entry has `expires_at`; the agent reconciler removes expired OS rules. Permanent blocks require explicit policy/operator action.
- **Dedup & hierarchy:** exact IP → CIDR → 5-tuple; allowlist overrides blocklist (allow wins).

### 6.4 Policy engine and safety model

**Modes (per sensor group and globally):**

| Mode | Behavior |
|---|---|
| `ids` | Detect + alert only (current behavior). **Default after install.** |
| `monitor` | Evaluate policy and record `would_block` decisions; apply nothing. Used for tuning and FP measurement. |
| `safe` | Auto-enforce **only** deterministic high-confidence rules mapped in policy (default: SYN flood, port scan, volume DDoS, data exfiltration, brute force) with short TTLs. |
| `ai` | Additionally enforce ML/intel-driven decisions above configured confidence and after shadow-mode gates pass. |

**Policy object (example):**

```json
{
  "id": "pol-edge-safe",
  "tenant_id": "t-default",
  "name": "Edge safe-response policy",
  "mode": "safe",
  "enabled": true,
  "scope": { "sensor_groups": ["edge-linux", "edge-windows"], "networks": ["0.0.0.0/0"] },
  "match": {
    "rule_ids": ["SYN_FLOOD", "PORT_SCAN", "DDoS_VOLUME", "DATA_EXFILTRATION", "BRUTE_FORCE"],
    "min_rule_severity": "HIGH",
    "min_ml_confidence": 0.0
  },
  "actions": [
    { "type": "block_src", "ttl_seconds": 900 },
    { "type": "tcp_rst", "enabled": true },
    { "type": "rate_limit", "pps": 100, "ttl_seconds": 300 }
  ],
  "allowlist_refs": ["mgmt-workstations", "critical-servers"],
  "rate_limits": { "max_blocks_per_minute": 200, "circuit_break_on_fp_spike": true },
  "maintenance_windows": [],
  "approval": { "require_for": ["permanent_block", "block_cidr_gt_24"], "approver_roles": ["soc_manager"] }
}
```

**Safety mechanisms (must ship in Phase 1):**

- **Protected allowlist bootstrap:** sensor IPs, default gateway, configured management CIDRs, and loopback are inserted as immutable allow entries before any enforcement.
- **Global kill-switch:** one authenticated call/UI toggle immediately revokes all managed rules, flushes the hot blocklist, and sets mode `ids`; physical/console break-glass procedure documented.
- **Fail-open default:** if the agent/manager is unreachable, the sensor keeps detecting but does not invent blocks; existing OS rules have TTLs and self-expire.
- **Circuit breaker:** if enforcement volume or analyst "false positive" markings spike beyond thresholds, auto-drop to `monitor` and page an admin.
- **Action rate limiting + deduplication** to avoid firewall table explosion during spoofed floods (block /24 aggregates when appropriate).
- **Reconciliation loop:** agent periodically compares OS rules vs desired blocklist and repairs drift; manager can request full re-sync.
- **Audit immutability:** enforcement actions and policy changes are append-only records (with optional hash chaining).
- **Dry-run / simulation:** policy changes show a diff and estimated impact from recent alerts before activation.

### 6.5 Enforcement sequence (reactive IPS)

```text
1. capture_engine detects SYN_FLOOD (fast rule on rolling state)
2. alert_engine persists alert + emits DetectionEvent to bus/API
3. Policy Engine evaluates: mode=safe, rule mapped, target not allowlisted,
   under rate cap → creates IpsDecision(state=approved→enforced)
4. Enforcement Orchestrator sends signed BlockCommand to that sensor's agent
5. Response Agent: nft set add / Windows Firewall rule + optional RST
6. Agent returns AppliedRuleRef; Enforcement Manager writes enforcement_audit
7. Blocklist delta published; other sensors in the group optionally sync
8. React console receives SSE event; Blocked IPs + Audit pages update
9. TTL expires → agent removes rule → audit records expired/revoked
```

Target **mean-time-to-block (MTTB)** for reactive mode: **< 2 s** on a healthy node (detection threshold window + local action). This is near-real-time, not wire-inline; the first few attack packets may pass.

### 6.6 True inline prevention (Phase 2)

- **Recommended for product-grade: Suricata inline (NFQUEUE on Linux).**
  - `nft`/`iptables` sends traffic to NFQ with `queue-bypass` (fail-open) or without (fail-closed); Suricata verdict DROP/PASS.
  - Suricata EVE JSON (alerts/flows/anomalies) → Vector/Filebeat → NATS/Kafka → Net-Blood analytics.
  - Net-Blood Enforcement Manager consumes high-severity Suricata alerts and updates `nft` block sets (persistent reputation blocks) and manages Suricata rules/reload via `suricatasc`/SIGHUP.
- **Optional custom Rust fast path:** add `crates/inline_verdict` using `nfqueue`/`rust-xtask`/AF_XDP, reusing `alert_engine::rules` on rolling state for the 7 Net-Blood detections; target p99 verdict latency **< 1 ms**. This is a differentiator but not required for the first enterprise release.
- **Windows:** reactive firewall enforcement remains the supported prevention method. True inline on Windows requires a signed **WFP callout/NDIS filter driver** — track as a strategic partnership/SDK item, not an application feature.

---

## 7. Data layer design

### 7.1 Storage strategy

- **Net-Blood One / edge:** SQLite (current schema, extended) — zero ops.
- **Enterprise:** **PostgreSQL 15+** as system of record; optional **TimescaleDB** for high-volume flow/event time series; **Redis** for blocklist cache, rate counters and pub/sub; **S3/MinIO** for PCAP and file artifacts.
- Keep the repository pattern (`FlowStore`-style traits) so SQLite and Postgres share domain logic. Introduce SQL dialect abstraction or separate migrations.

### 7.2 New / extended tables (logical DDL)

Existing: `flows`, `alerts` (extended with `tenant_id`, `sensor_id`, `event_id`, `correlation_id`, `mitre_*`, `tags`).

```text
tenants(id, name, plan, status, created_at)
users(id, tenant_id, email, password_hash_argon2, mfa_secret, status, ...)
roles(id, tenant_id, name, permissions[])
user_roles(user_id, role_id)
api_keys(id, tenant_id, name, key_hash, scopes[], expires_at, last_used_at)

sensors(id, tenant_id, group_id, name, os, version, mode, status, last_seen_at, mTLS_cert_serial)
sensor_groups(id, tenant_id, name, topology, inline bool, fail_policy)

policies(id, tenant_id, name, mode, enabled, scope_json, match_json, actions_json,
         rate_json, approval_json, version, created_by, created_at)
policy_versions(policy_id, version, document_json, created_by, created_at, change_note)

allowlist_entries(id, tenant_id, sensor_group_id?, kind(ip|cidr|port|5tuple),
                  value, reason, expires_at, created_by, created_at)
blocklist_entries(id, tenant_id, sensor_group_id?, target_type, target,
                  ttl_seconds, expires_at, source(event_id|intel|manual), reason, state)

enforcement_actions(id, tenant_id, sensor_id, decision_id, adapter, action_json,
                    applied_ref, status, error, created_at, completed_at)
enforcement_audit(id, tenant_id, ts, actor_type, actor_id, action, target,
                  policy_id, decision_id, result, details_json, hash_prev, hash)

ips_decisions(id, tenant_id, event_id, sensor_id, mode, action, target,
               ttl, reason, policy_id, state, created_at, decided_by)

rule_library(id, tenant_id?, source(custom|suricata|et|intel), external_id,
             title, content, category, severity, enabled, version, updated_at)
threat_intel_feeds(id, tenant_id, type(stix|taxii|csv|json), url, auth_ref,
                   refresh_minutes, confidence, ttl, last_sync_at)
intel_indicators(id, feed_id, type(ip|domain|hash), value, confidence, expires_at)

integrations(id, tenant_id, kind(syslog|cef|webhook|siem|prometheus), config_json, status)
audit_log(id, tenant_id, ts, actor_id, action, resource, ip, user_agent, metadata_json)

model_versions(id, tenant_id, name, version, artifact_uri, metrics_json,
               status(shadow|canary|active|retired), created_at)
model_feedback(id, tenant_id, event_id, analyst_label, notes, created_by, created_at)

scheduled_reports(id, tenant_id, schedule, format, recipients, filters_json)
```

- All tenant-owned tables include `tenant_id`; enable **Postgres Row-Level Security** with a session tenant context.
- Append-only `enforcement_audit` and `audit_log`; optional hash chain for tamper evidence.
- Retention tiers: alerts/decisions 90 days hot + 1 year archive; flows 30–90 days; PCAP 7–30 days depending on storage; compliance reports longer.

### 7.3 Migration from the current SQLite DB

1. Add new columns/tables via versioned migrations (the existing `_migrate_schema` pattern becomes a proper migration runner, e.g. `refinery`/`sqlx`).
2. Provide an export/import path SQLite → Postgres for the appliance→enterprise upgrade.
3. Keep IDs stable where possible; backfill `tenant_id = default`.

---

## 8. API design

### 8.1 Versioning and auth

- **Sensor/agent API:** mTLS + per-sensor token; command/ack/event endpoints.
- **Management API (`/api/v1`):** OAuth2/OIDC + **JWT** for users; scoped API keys for integrations; RBAC permission strings such as `ips:block`, `policy:write`, `audit:read`, `sensor:admin`, `report:export`.
- **Appliance API:** retain current `/api/*` (single shared key) for Net-Blood One and backward compatibility; the React app migrates to `/api/v1` with a compatibility adapter.

### 8.2 New IPS/enterprise endpoints (representative)

```text
GET  /api/v1/ips/status                 # global + per-sensor mode, kill-switch state
PUT  /api/v1/ips/mode                   # ids|monitor|safe|ai (with confirmation/audit)
POST /api/v1/ips/kill-switch            # immediate disable + revoke managed rules

GET  /api/v1/policies · POST /api/v1/policies · PUT /api/v1/policies/{id}
POST /api/v1/policies/{id}/simulate     # dry-run impact over recent alerts
POST /api/v1/policies/{id}/activate

GET  /api/v1/allowlist · POST /api/v1/allowlist · DELETE /api/v1/allowlist/{id}
GET  /api/v1/blocklist · POST /api/v1/blocklist · DELETE /api/v1/blocklist/{id}
POST /api/v1/blocklist/{id}/revoke

GET  /api/v1/ips/decisions              # decision history
GET  /api/v1/ips/actions                # enforcement actions + status
GET  /api/v1/ips/audit                  # immutable audit trail

GET  /api/v1/sensors · POST /api/v1/sensors/{id}/enroll · GET .../health
GET  /api/v1/rules · PUT /api/v1/rules/{id} · POST /api/v1/rules/import
GET  /api/v1/intel/feeds · POST .../sync
GET  /api/v1/integrations · POST .../test
GET  /api/v1/audit · GET /api/v1/users · POST .../roles
GET  /api/v1/reports · POST /api/v1/reports/schedule
WS   /api/v1/stream                     # live alerts + decisions + sensor health (SSE fallback)
```

Existing detection endpoints (`/api/predict`, `/api/flows`, `/api/alerts`, `/api/capture/pcap`, `/api/report`) are preserved under both `/api` and `/api/v1` for the appliance.

---

## 9. Security, identity and compliance

- **Authentication:** Argon2id password hashing, MFA (TOTP/WebAuthn), OIDC SSO for Enterprise, short-lived JWT + refresh rotation, scoped API keys with hashed storage.
- **RBAC roles (starter matrix):** `viewer` (read dashboards/reports), `analyst` (ack alerts, investigate, request blocks), `soc_engineer` (block/unblock, tune rules, manage allowlist), `soc_manager` (policies, approvals, reports), `tenant_admin` (users/integrations), `platform_admin` (sensors/HA/global config).
- **Authorization enforcement on both API and agent:** the agent validates signed commands and never accepts arbitrary shell; actions are typed.
- **Transport:** TLS 1.2+ everywhere external; mTLS between manager, bus and agents; internal services on a private network.
- **Secrets:** Vault/KMS or encrypted config; no secrets in git (extend current `.gitignore` + secret scanning with gitleaks/trufflehog in CI).
- **Supply chain:** signed releases and agent packages (Authenticode/MSI for Windows, GPG/apt/yum for Linux), SBOM (CycloneDX), dependency scanning (`cargo audit`, `pip-audit`, `npm audit`), SAST (CodeQL/clippy), container scanning, reproducible builds where feasible.
- **Hardening:** run sensors as a dedicated service account; agent is the only privileged component; SELinux/AppArmor profiles; least-privilege firewall capabilities; read-only filesystem for containers.
- **Audit & compliance:** immutable audit log, login/action history, retention and export; map controls to **NIST CSF**, **ISO 27001**, **SOC 2**, **GDPR** (data minimization, retention, deletion), and optionally **PCI DSS** for cardholder environments.
- **Privacy:** IP anonymization option in reports, PII redaction in PCAP exports, role-gated packet/PCAP access.
- **Responsible disclosure:** `SECURITY.md`, security contact, SLA for patches, CVE process.

---

## 10. High availability, scale and performance

- **Manager:** stateless API pods behind a load balancer; horizontal scale; rolling upgrades; health/readiness probes.
- **Postgres:** primary + replica(s), automated backups/PITR, connection pooling (pgbouncer), partitioning by time; optional TimescaleDB compression.
- **Bus:** NATS JetStream (recommended) or Kafka for event ingestion and command distribution; Redis for blocklist/rate state and pub/sub.
- **Sensors:** independently scalable; sensor groups; config/blocklist sync with local persistence so detection continues if the manager is down.
- **Inline HA:** active/standby with heartbeat + VRRP/ECMP; hardware bypass NICs or NFQ `queue-bypass`; config and blocklist sync between the pair.
- **Reference performance targets (to be validated in Phase 2/5):**

| Metric | Target |
|---|---|
| Reactive block MTTB (alert → firewall rule active) | p95 < 2 s on LAN |
| Reactive action throughput | ≥ 500 actions/min per sensor group, dedup-aware |
| Inline verdict latency (Rust NFQ fast path) | p99 < 1 ms |
| Inline sensor throughput | 1 Gbps minimum, 10 Gbps target (Suricata-class with tuning) |
| Event ingestion (manager) | 10k events/s per node, horizontally scalable |
| Dashboard live update | < 1 s via SSE/WebSocket |
| Manager availability | 99.9% (Enterprise HA) |

- **Backpressure:** bounded channels (already present in capture sender), sampling for high-volume flows, bulk inserts, and load-shedding with explicit metrics.

---

## 11. Observability and operations

- **Metrics:** Prometheus endpoints for sensor pps/bps, flows, alerts, decisions, action latency/success, channel drops, DB latency, queue depth, Suricata stats; Grafana dashboards.
- **Tracing:** OpenTelemetry across agent → API → analytics where feasible; correlation IDs on every decision/action.
- **Logs:** structured JSON logs; central collection (Loki/ELK); redact secrets/PII.
- **Self-monitoring:** heartbeat, version, config hash, blocklist count, firewall drift, PCAP disk usage, ML model status; manager alerts when a sensor is stale or enforcement fails.
- **Runbooks:** sensor enrollment, Npcap/NFQ setup, lockout recovery via kill-switch/console, firewall drift repair, DB restore, failover, certificate rotation, false-positive incident.
- **Backup/restore:** Postgres + config + object-store manifests; tested restore drills.

---

## 12. ML/AI hardening for adaptive prevention

1. **Data:** train on CICIDS2018 **and** modern corpora (CIC-IDS2017, UNSW-NB15, CSE-CIC-IDS2018, plus benign traffic from the target environment); preserve the 54-feature contract and label map.
2. **Validation:** held-out test + temporal split + cross-validation; report precision/recall/F1 per class and **false-positive rate on benign traffic** (the critical IPS metric).
3. **Shadow mode:** run ML recommendations against live traffic for ≥ 2–4 weeks; compare with analyst verdicts; only then allow `ai` mode with high thresholds and short TTLs.
4. **Model registry:** version artifacts in object storage; `shadow → canary → active → retired`; one-click rollback; record model version on every alert/decision.
5. **Drift:** PSI/KS on features and prediction distribution; alert and trigger retraining.
6. **Feedback loop:** analysts label alerts (true/false positive, correct category); feed retraining and rule tuning.
7. **Explainability:** top contributing features / SHAP-lite per alert in the UI.
8. **Adversarial robustness:** test evasion (fragmentation, timing, payload padding, encryption); combine with signatures and rate rules so ML evasion does not remove deterministic coverage.

---

## 13. Testing, validation and benchmark plan

### 13.1 Test pyramid

- **Unit:** keep all current tests; add policy evaluation, blocklist TTL/dedup, allowlist precedence, action serialization, RBAC, tenancy, migration tests.
- **Adapter tests:** mock `FirewallAdapter`; plus real adapters in disposable environments:
  - Linux: network namespaces + `nft`/`iptables` in a privileged container/VM; assert packets dropped and rules removed on TTL.
  - Windows: a test VM with Windows Firewall (NetSecurity) asserting rule creation/expiry.
- **Integration:** manager + Postgres + NATS + agent + sensor in Docker Compose; end-to-end attack replay → alert → decision → block → expiry → audit.
- **E2E attack corpus:** PCAPs/replays for all 7 rules plus port scans, brute force, exfiltration, slow DoS, botnet beacons; use `tcpreplay`/`tcpreplay-edit` between namespaces/VMs.
- **False-positive corpus:** large benign PCAP set (normal browsing, backups, monitoring, software updates) to measure auto-block FP before enabling enforcement.
- **IPS safety tests:** management IP never blocked; kill-switch revokes all; agent crash fails safe; TTL expiry; firewall drift reconciliation; action rate cap; circuit breaker.
- **Inline tests (Phase 2):** NFQ/Suricata verdict correctness, fail-open vs fail-closed, bypass on process kill, latency under load.
- **Performance:** `pktgen`/`tcpreplay`/`iperf3` for throughput and connection rate; measure verdict p50/p95/p99, MTTB, CPU/memory; benchmark SQLite vs Postgres and channel capacities.
- **Security tests:** authz bypass, tenant isolation, command injection in adapters, secret leakage, dependency/container scanning, fuzz the parsers (cargo-fuzz), and PCAP malformed-input corpus.
- **CI matrix:** Ubuntu + Windows runners; add integration job with services; add a performance regression job (baseline thresholds).

### 13.2 Phase 1 acceptance criteria (first shippable NIDS+NIPS)

1. On **both Linux and Windows**, replaying an attack PCAP (or generating the pattern) produces an alert and an enforcement action within **2 s** on a local network.
2. The blocked source can no longer reach the protected service; **TTL expiry restores** access automatically.
3. Allowlisted management IPs/CIDRs are **never** blocked, including under spoofed floods.
4. The **kill-switch** immediately disables enforcement and removes all Net-Blood-managed firewall rules.
5. Every action and policy change appears in the immutable audit trail with trigger, actor, target, TTL and result.
6. Monitor mode records `would_block` decisions without changing firewall state.
7. The React UI provides Block/Unblock (with TTL), Allowlist, Blocked-IPs, Policies and Audit pages with live updates.
8. All new code has unit/integration tests; existing 57 Python + Rust tests remain green; adapter E2E passes on Linux and Windows VMs.

---

## 14. Packaging, DevOps and repository evolution

### 14.1 Proposed monorepo layout (incremental)

```text
Net-Blood/
  crates/
    nids_core/            # existing
    capture_engine/       # existing sensor
    alert_engine/         # existing rules + store
    api_server/           # existing local appliance bridge (maintained)
    enforcement/          # NEW: policy, blocklist, actions, audit, traits
    response_agent/       # NEW: privileged OS helper service
    agent_proto/          # NEW: protobuf/gRPC contracts
    management_server/    # NEW Phase 3: tenants/RBAC/config/audit API
    inline_verdict/       # NEW Phase 2 (optional): NFQ/AF_XDP fast path
    suricata_connector/   # NEW Phase 2: EVE ingestion + Suricata control
  ai_engine/              # existing ML; evolves to analytics_service/
  src/                    # existing React console (later web/)
  blood_dashboard/
  deploy/
    compose/              # all-in-one docker-compose (manager+pg+nats+ui)
    helm/                 # Kubernetes chart
    linux/  systemd/  nft/
    windows/ msi/  scripts/
  docs/
  tests/{python,integration,e2e,attack-replay,performance}/
```

### 14.2 Release engineering

- Semantic versioning; signed tags; changelog; DB migration versions.
- **Net-Blood One:** Windows `.msi` (signed) + Linux `.deb/.rpm` + install script; bundles sensor, agent, UI and optional local Postgres.
- **Enterprise:** containers + Helm chart; agent packages for Windows/Linux; code signing and SBOM attached to releases.
- Environments: dev → staging (with attack-replay suite) → production; blue/green or rolling manager updates; sensor auto-update with rollback.

---

## 15. Phased roadmap, milestones and rough effort

> Effort ranges assume a small dedicated team and are planning estimates, not commitments. Product-grade breadth is a **~6–9 month program** with a team; Phase 1 alone yields a demonstrable cross-platform NIDS+NIPS.

| Phase | Duration (rough) | Key deliverables | Acceptance / exit criteria |
|---|---|---|---|
| **P0 — Foundation & safety** | 2–3 wks | Repo layout & CI hardening; policy/action/audit design finalized; protected-IP bootstrap; feature flags; dev/staging environments; threat model | Design approved; safety invariants encoded; CI green; threat-model review done |
| **P1 — Reactive NIPS MVP (cross-platform)** | 4–6 wks | `enforcement` crate + `response_agent` (Linux nft/iptables + Windows NetSecurity), blocklist/TTL/allowlist, policy engine + modes + kill-switch + audit; `/api/v1/ips/*`; React Prevention/Policies/Allowlist/Audit pages; adapter + E2E tests | §13.2 all criteria pass on Linux **and** Windows; attack→block→expire→audit demonstrated |
| **P2 — Inline prevention (Linux)** | 6–10 wks | Suricata NFQ integration **or** Rust NFQ fast-path; EVE→bus ingestion; Suricata rule library + ET Open; nft set integration; bypass/fail-open; inline benchmarks | Live attack dropped in-line; p99 verdict target met; fail-open verified; throughput report published |
| **P3 — Enterprise control plane** | 8–12 wks | Management server, OIDC/JWT + RBAC, multi-tenancy + RLS, Postgres migrations, NATS/Kafka bus, HA docs, SIEM exports, Prometheus/Grafana, scheduled reports, sensor management | RBAC/tenant isolation tests pass; HA failover drill; SIEM connector validated; upgrade/backup runbooks |
| **P4 — ML hardening & adaptive policy** | 6–8 wks | Real datasets + retraining, model registry, shadow→canary→active, drift + feedback, explainability, ML policy gates | ML blocks only after shadow precision/FP gates; rollback verified; drift alerts work |
| **P5 — Scale, forensics & compliance** | Ongoing | Clustering, eBPF/XDP exploration, IPv6 depth, full-PCAP/S3 retention, file extraction, compliance evidence, signed releases, MSI/packages, performance lab | Documented scale/performance; compliance control mapping; signed release + SBOM; restore drill |

### 15.1 Suggested team (product-grade)

2 Rust systems engineers · 2 backend/control-plane engineers · 1–2 frontend engineers · 1 ML engineer · 1 DevOps/SRE · 1 QA/security engineer · 0.5 product/design. A leaner 3–4 person team can deliver **P0–P1 (the working NIDS+NIPS)** in roughly 8–10 weeks; the full enterprise program needs the broader team over multiple quarters.

### 15.2 Immediate next step (recommended)

Approve **Phase 1** and create its work breakdown:

1. Scaffold `crates/enforcement` with traits, `Policy`, `Blocklist`, `EnforcementAction`, `AuditEvent` + unit tests.
2. Scaffold `crates/response_agent` with local IPC + Linux `nft` adapter and Windows NetSecurity adapter.
3. Add DB tables + `/api/v1/ips/*` endpoints (mode, kill-switch, allowlist, blocklist, audit).
4. Wire alert → policy evaluation → command → agent → audit.
5. Build the React **Prevention** and **Policies** pages.
6. Build the attack-replay E2E harness (Linux namespace + Windows VM checklist).

---

## 16. Top risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| False-positive auto-block causes outage/lockout | High | Monitor-first, allowlist bootstrap, short TTLs, rate caps, circuit breaker, kill-switch, approval for broad/permanent blocks |
| Inline IPS adds latency or becomes a SPOF | High | Fail-open/bypass, NFQ `queue-bypass`, HA pair + bypass NICs, p99 benchmarks, overload bypass |
| Windows true-inline infeasible without driver | Medium | Reactive firewall/RST on Windows; inline Linux-first; evaluate signed WFP partner later |
| ML evasion / drift | Medium | Deterministic + signature coverage independent of ML; shadow mode; drift monitoring; feedback retraining |
| Firewall-table explosion during spoofed floods | Medium | Aggregate to CIDR sets, dedup, TTL, action rate limits, kernel set-based rules |
| Scope creep / "rewrite Suricata" | Medium | Integrate Suricata for Phase 2 inline; keep custom Rust for lightweight/edge and analytics |
| Security of the privileged agent | High | Signed binary, typed commands, mTLS/local auth, no shell, audit, least privilege, fuzz/SAST |
| Multi-tenant data leakage | High | Tenant IDs + Postgres RLS + integration tests + security review |
| Underestimated performance work | Medium | Benchmark early (Phase 2 spike), publish numbers, scale horizontally |

---

## 17. Open questions for the next design review

1. Is the first commercial customer **single-enterprise** or an **MSSP multi-tenant** deployment? (Affects tenancy priority in Phase 3.)
2. Will inline sensors be **physical appliances/VMs** or **containers/Kubernetes**? (Affects NFQ/XDP vs sidecar design.)
3. Is TLS decryption/inspection in scope later, or metadata-only?
4. Do we standardize on **Suricata** for Phase 2 inline, or require the custom Rust engine for licensing/footprint reasons?
5. What are the target customer compliance requirements (SOC 2 / ISO 27001 / PCI / regional)?
6. Do we need endpoint agents in the roadmap, or network-only for v1?
7. What throughput must the first appliance SKU support (1 Gbps / 10 Gbps)?

---

## Appendix A — Mapping to current code

| Current artifact | Evolution |
|---|---|
| `crates/nids_core` | Reused as the shared domain/feature/severity kernel; add `IpsDecision`/`Action` types |
| `crates/alert_engine/src/rules.rs` | Rule source for both flow analytics and the Phase-1 fast policy; thresholds externalized |
| `crates/alert_engine/src/decision.rs` | Keep fusion; add policy-severity mapping upstream of enforcement |
| `crates/alert_engine/src/storage.rs` | Add enforcement/audit/allowlist tables; later behind a Postgres repository |
| `crates/api_server` | Remains the local appliance API; new `/api/v1` management surface added in `management_server` or evolved in place |
| `crates/capture_engine` | Sensor: add rolling-state fast rules and event emission; Phase 2 adds NFQ or runs alongside Suricata |
| `ai_engine` | Becomes the analytics/ML service consuming the event bus; retain FastAPI for appliance mode |
| `src/` | Add IPS/Prevention/Policies/Audit/Sensors/RBAC pages; introduce auth context and live SSE |
| `blood_dashboard` | Continue as optional WASM scoring; not on the enforcement path |

## Appendix B — Example Linux nftables set contract

```nft
table inet netblood {
    set nb_block_src {
        type ipv4_addr
        flags timeout
        timeout 15m
    }
    chain nb_input {
        type filter hook input priority filter - 10; policy accept;
        ip saddr @nb_block_src counter drop
    }
    chain nb_forward {
        type filter hook forward priority filter - 10; policy accept;
        ip saddr @nb_block_src counter drop
    }
}
```

The Response Agent adds entries with timeouts (`nft add element inet netblood nb_block_src { 203.0.113.7 timeout 15m }`) and reconciles the set from the blocklist. Management CIDRs are never inserted.

---

*Design baseline. Phase 1 has since been implemented — see §18.*

---

## 18. Phase 1 implementation status (delivered)

Phase 1 (reactive cross-platform NIDS+NIPS MVP) is implemented in the working tree and verified. Default IDS behaviour is unchanged: fresh installs start in `ids` mode with the `dry-run` firewall adapter.

### 18.1 Delivered components

| Area | Artifacts | Notes |
|---|---|---|
| Rust policy/safety core | `crates/enforcement/` (`model`, `policy`, `blocklist`, `audit`, `safety`, `error`) | `IpsMode`, `Policy`, `Blocklist` (TTL + allowlist/CIDR), hash-chained `AuditLog`, `KillSwitch`, rate cap (200 blocks/min); 15 unit tests |
| Rust firewall adapters | `crates/response_agent/` | `FirewallAdapter` trait, `DryRunAdapter` (default), `NftAdapter`, `WindowsFirewallAdapter`, pure command builders; 4 unit tests |
| Python IPS reference subsystem | `ai_engine/ips/` (`core.py`, `firewall.py`, `service.py`, `routes.py`) | Parity with Rust core, SQLite persistence, adapter failure rollback, FastAPI `/api/v1/ips/*`; 10 API/core tests |
| Detection hook | `ai_engine/main.py` (`_classify`) | Feeds predictions/rule alerts into the IPS plane inside an isolated try/except so an IPS error can never break detection |
| Management API | `/api/v1/ips/{status,mode,kill-switch,policies,allowlist,blocklist,decisions,audit}` | Protected by the existing opt-in `AI_NIDS_API_KEY` / rate-limit middleware |
| React console | `src/IpsPage.jsx`, `src/App.jsx` (`Prevention / IPS`), `src/styles.css` | Mode switcher, kill-switch, manual block/revoke, allowlist, policy toggles, decisions and hash-chained audit tables, 3 s polling |

### 18.2 Implementation decisions relative to the design

- **Firewall adapter is `dry-run` by default** (`AI_NIDS_IPS_FIREWALL=dry-run`); `nft` and `netsh` are explicit operator opt-ins. No nftables set is auto-created; Appendix B's `inet netblood nb_block_src` set must be provisioned before using `nft`.
- **Kill-switch reverts mode to `ids`** and persists it, so releasing the switch cannot accidentally resume blocking; an operator must re-select Monitor or Safe IPS.
- **`ai` mode is gated behind `AI_NIDS_IPS_AI_MODE=1`** until Phase 4 shadow-mode precision/false-positive thresholds are implemented and validated.
- **Single-node SQLite persistence** in Phase 1; the multi-tenant Postgres schema, OIDC/RBAC, event bus, and multi-sensor fleet manager remain Phase 3.
- **Rust `api_server` does not yet expose `/api/v1/ips/*`** — the Python service is the Phase 1 management API, consistent with its role as the reference API. Rust's `enforcement` + `response_agent` crates provide the production domain core for the privileged agent in Phase 2/3.

### 18.3 Verification performed

- Python: `67 passed` (`pytest tests/python`), including 10 IPS tests (mode gating, monitor simulation, safe enforcement, allowlist CIDR, kill-switch, manual block, policy toggle/upsert, audit-chain tamper detection, adapter failure rollback).
- Rust: `30 passed` across `nids_core`, `alert_engine`, `api_server`, `enforcement`, `response_agent`.
- Frontend: `npm run build` succeeds (`vite 6.4.6`).
- Live HTTP E2E (Python uvicorn with `AI_NIDS_API_KEY`): unauthenticated 401 → `ids` default → `monitor` produces `simulated=True` decision with empty blocklist → `safe` produces enforced block for `203.0.113.77` with valid audit chain → kill-switch revokes blocks, reverts to `ids`, and `ai` mode returns 400.

### 18.4 Remaining Phase 1 hardening before production rollout

1. Provision the nftables set (Appendix B) and validate real `nft` / elevated `netsh` adapters on target Linux and Windows hosts.
2. Add the adversarial attack-replay E2E harness (Linux network namespace + Windows VM checklist) from §13.2.
3. Expose `/api/v1/ips/*` through the Rust `api_server` or run the privileged `response_agent` as a separate local service with authenticated IPC.
4. Add TTL expiry sweeper for the on-disk `ips_blocklist` (currently expired entries are filtered on read and purged on load).

### 18.5 Next phases

**Phase 2** (delivered — see §19) → **Phase 3** (delivered — see §20) → **Phase 4** (ML hardening, shadow→canary→active gating, drift/feedback) → **Phase 5** (scale, forensics, compliance, signed releases).

---

## 19. Phase 2 implementation status (delivered)

Phase 2 implements the §6.6 inline architecture on Linux while keeping all defaults passive: `AI_NIDS_IPS_INLINE=0`, `AI_NIDS_IPS_INLINE_DRY_RUN=1`, `AI_NIDS_IPS_INLINE_FAIL_POLICY=open` (`queue ... bypass`), `InlineMode::Passthrough`, and alert-only Suricata rules. No service starts Suricata or alters nftables; all inline configs are generated for operator provisioning. Windows remains reactive-firewall only.

### 19.1 Delivered components

| Area | Artifacts | Notes |
|---|---|---|
| Rust inline verdict engine | `crates/inline_verdict/` (`packet.rs`, `window.rs`, `engine.rs`, `lib.rs`) | Bounds-checked Ethernet/VLAN/IPv4/TCP/UDP/ICMP packet parsing; bounded rolling per-source 54-feature window; seven `alert_engine` rule translations; allowlist precedence, kill-switch, `Passthrough` default, `FailPolicy::Open` default; 11 unit tests |
| Rust Suricata connector | `crates/suricata_connector/` (`eve.rs`, `config.rs`, `rules.rs`, `manager.rs`, `lib.rs`) | NDJSON EVE parser → `enforcement::TriggerEvent` → `response_agent`; RFC3339 timestamp normalization; severity/category mapping; rule-library staging with injection-safe rendering and duplicate-SID checks; pure nftables/`suricata.yaml`/Vector→NATS/`suricatasc` builders; 13 unit tests |
| Python inline API | `ai_engine/ips/inline.py`, `ai_engine/ips/routes.py` (`/api/v1/ips/inline/*`), `ai_engine/main.py` | SQLite-backed rule library, staged promotion, EVE ingestion into the Phase 1 IPS plane via a lower-priority `pol-inline-suricata` policy, generated configs; 7 tests |
| Inline console | `src/InlinePage.jsx`, `src/IpsPage.jsx`, `src/styles.css` | Enable/dry-run/fail-policy/queue controls, rule action/toggle and raw-rule staging, EVE ingestion preview, collapsible generated configs |

### 19.2 Deviations and deployment notes

- **Suricata is provisioned by the operator**, not spawned by Net-Blood. The generated `suricata.yaml` snippet uses `nfq.mode: accept` with EVE alert/flow/anomaly logging; `suricatasc -c reload-rules` (or SIGHUP) applies promoted rules.
- **Inline fast-path is a library/crate**, not yet a running NFQUEUE daemon. Phase 2's wire-speed verdicts come from Suricata NFQUEUE; `inline_verdict` provides the bounded Rust fast-path foundation for the dedicated NFQ verdict service if ET Open coverage is insufficient.
- **Rule translations default to `alert`**; changing them to `drop`/`reject` or `fail_policy=closed` is an explicit operator action that must be staged and validated first.
- **EVE transport** in the reference API is HTTP POST to `/api/v1/ips/inline/eve`; the generated Vector→NATS pipeline documents the production path to the phase-3 event bus.

### 19.3 Verification performed

- Python: `74 passed` (`pytest tests/python`), including 7 inline/EVE tests (safe defaults, config validation, EVE parsing/signals/allowlist, dry-run vs enforcement gating, kill-switch suppression, staged rule validation/promotion/persistence, config generators).
- Rust: `54 passed` across `nids_core`, `alert_engine`, `api_server`, `enforcement`, `response_agent`, `inline_verdict`, `suricata_connector`; `cargo check --workspace` clean.
- Frontend: `npm run build` succeeds (`vite 6.4.6`, 31 modules).
- Live HTTP E2E (uvicorn with `AI_NIDS_API_KEY`): unauthenticated 401 → inline disabled/dry-run/open/fail-open bypass/7 alert-only rules → EVE simulated without blocks → dry-run inline simulated → explicit opt-in enforces block for `203.0.113.88` with valid audit chain → kill-switch clears blocks, reverts to `ids`, suppresses EVE decisions → raw rule staging valid → rule injection rejected with 400.

### 19.4 Remaining Phase 2 hardening before production rollout

1. Provision NFQUEUE + `inet netblood_inline` on a Linux test sensor and validate end-to-end Suricata `drop` decisions under real traffic and queue saturation.
2. Stand up the Vector→NATS/Kafka EVE pipeline and connect the Rust `suricata_connector` manager to the privileged Phase 3 agent.
3. Add the dedicated NFQ verdict daemon embedding `inline_verdict` and benchmark single-packet verdict latency against Suricata.

### 19.5 Next phase

**Phase 3** — delivered (see §20).

---

## 20. Phase 3 implementation status (delivered)

Phase 3 delivers the opt-in enterprise control plane while preserving the default local/demo behavior. The control plane is mounted only when `AI_NIDS_ENTERPRISE=1`; existing `/api/*` and `/api/v1/ips/*` behavior remains unchanged.

### 20.1 Delivered components

| Area | Artifacts | Notes |
|---|---|---|
| Identity + RBAC | `ai_engine/enterprise/rbac.py`, `ai_engine/enterprise/auth.py` | Permission catalog, starter roles; tenant-scoped `authorize()`; PBKDF2-SHA256 passwords; HS256 JWT mint/verify; RS256 OIDC JWKS verification (rejects `alg:none` and HS256 confusion); hashed scoped API keys (plaintext returned once) |
| Tenant-scoped store | `ai_engine/enterprise/store.py` | SQLite schema+migrations for tenants/users/roles/api keys/sensor groups/sensors/commands/integrations/reports/counters/audit; hash-chained per-tenant audit log; export/import bundles |
| Event bus + SIEM | `ai_engine/enterprise/bus.py`, `ai_engine/enterprise/siem.py` | Tenant-scoped in-process bus, fail-open external sinks (NATS core PUB/webhook); CEF/RFC5424/Splunk HEC/webhook/JSON-file export with secret redaction and export-path guard |
| Control-plane service/API | `ai_engine/enterprise/service.py`, `ai_engine/enterprise/routes.py`, `ai_engine/main.py` | Bootstrap (single-use token), login, tenant/user/API-key admin, sensor enrollment/heartbeat/commands/acks/config releases, integrations, reports/export, audit/events, backup import/export; fail-open detection events |
| Deployment artifacts | `deploy/postgres/001_init.sql`, `deploy/compose/docker-compose.enterprise.yml`, `deploy/compose/vector.yaml`, `deploy/control-plane/Dockerfile`, `deploy/helm/netblood/*` | Postgres 15+ RLS schema (`app.tenant_id`), reference Compose stack, Vector EVE→NATS pipeline, Helm chart |

### 20.2 Security invariants

- No `alg:none` / unsigned JWT acceptance; OIDC verifier requires RS256 and validates issuer/audience/exp.
- API keys and sensor enrollment tokens are random, returned once, stored only as hashes.
- Cross-tenant access denied unless principal is platform-admin with `is_platform`; audit records denied access attempts.
- SIEM destination validation blocks credentialed URLs; cleartext HTTP requires explicit `AI_NIDS_SIEM_ALLOW_HTTP=1`; export file paths are constrained by `AI_NIDS_SIEM_EXPORT_DIR`.
- Audit log is append-only and hash-chained per tenant; tampering is detectable via verification API.

### 20.3 Verification performed

- Python: `86 passed` (`pytest tests/python`), including 12 new enterprise tests (RBAC boundaries, password/key hashing, JWT forgery/expiry rejection, RS256 OIDC/JWKS + alg-confusion rejection, bus tenant isolation/fail-open, SIEM formatting/redaction/path guards, bootstrap/login/user/key lifecycle, fleet enrollment/commands/config release/audit tamper detection, backup export/import/rate-limit, FastAPI HTTP lifecycle).
- Rust: `cargo check --workspace` clean (no Phase 3 Rust code changes).
- Existing Phase 1/2 behavior preserved (`test_ips.py`, inline tests, full suite green).

### 20.4 Remaining Phase 3 hardening (production rollout)

1. Wire Postgres repository implementation behind the same store interface (SQLite remains reference/appliance backend; RLS schema is provided).
2. Add real OIDC provider integration tests against a JWKS endpoint and mTLS agent identity for sensor command channel.
3. Add UI for tenant/user/sensor/integration management and move enterprise config to signed release artifacts.

### 20.5 Next phase

**Phase 4** — delivered foundation (see §21).

---

## 21. Phase 4 implementation status (foundation delivered)

Phase 4 adds safe-by-default ML governance and rollout controls; detection response path remains unchanged.

### 21.1 Delivered components

| Area | Artifacts | Notes |
|---|---|---|
| Model registry/provenance | `ai_engine/mlops.py`, `ai_engine/main.py` | Runtime model registered at startup with source/version/metadata and artifact hash when present |
| Gating / rollout control | `ai_engine/mlops.py`, `ai_engine/mlops_routes.py` | `active`/`shadow`/`canary` deployment slots; canary selection by stable flow-hash percent; promote/rollback endpoints |
| Shadow/canary decisions | `ai_engine/main.py`, `ml_decisions` table | Per-flow decision record with chosen slot, active/shadow/canary model IDs, label/confidence comparison |
| Feedback + drift | `ai_engine/mlops.py`, `/api/v1/ml/*` | Analyst feedback capture, baseline snapshot, windowed drift summary (label/confidence/feature-mean + PSI-like label drift) |
| API surface | `ai_engine/mlops_routes.py` | `/api/v1/ml/status`, `/models`, `/deployments`, `/drift`, `/baseline`, `/feedback`, `/promote/{model_id}`, `/rollback`, `/decisions` |

### 21.2 Safety invariants

- Default mode `active`; no automatic enforcement from drift.
- MLOps recording fail-open.
- Shadow/canary do not alter prediction response contract.

### 21.3 Verification

- Python: `88 passed` including `tests/python/test_mlops.py`.

### 21.4 Next phase

**Phase 5** — delivered foundation (see §22).

---

## 22. Phase 5 implementation status (foundation delivered)

### 22.1 Delivered components

| Area | Artifacts | Notes |
|---|---|---|
| Retention / forensics | `ai_engine/forensics.py`, `ai_engine/ops_routes.py` | Retention policy/report/prune (`/api/v1/ops/retention*`); evidence bundle export with SHA256 manifest (`/api/v1/ops/evidence`) |
| Release integrity | `scripts/make_release_manifest.py` | SHA256 file manifest; optional HMAC signature via `AI_NIDS_RELEASE_HMAC_KEY` |
| Scale smoke tooling | `scripts/load_test_api.py` | Simple HTTP load/smoke latency script (no external deps) |

### 22.2 Verification

- Python: `89 passed`, including `tests/python/test_phase5_ops.py`.

### 22.3 Remaining production hardening

- Real cryptographic signing (Sigstore/cosign or ed25519) in CI, immutable artifact storage.
- Postgres/Timescale-backed retention jobs and forensic PCAP/object-store lifecycle.
- Full HA/fleet load tests, SLOs, and compliance control evidence automation.