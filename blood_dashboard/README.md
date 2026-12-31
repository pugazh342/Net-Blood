# Blood/WebAssembly dashboard module

`src/main.blood` is the Blood 0.0.25 package entry for AI-NIDS dashboard logic. It defines severity thresholds, composite ML/rule scoring, bounded threat scores, attack labels, colors, tests, and plain-value WebAssembly exports. `package.blood` declares a freestanding package with no host capabilities or external C sources, and admits the four WebAssembly export symbols.

The full visual dashboard is available in the runnable React preview in `src/`. `UI_REFERENCE.md` records the native UI component contract and API shapes.

## Check and build

With the Blood 0.0.25 compiler and `wasm-ld` installed:

```bash
cd blood_dashboard
blood check .
blood build ai_nids.dashboard.root \
  -o dist/ai-nids-dashboard.wasm \
  --emit cdylib --target wasm32-unknown-unknown
```

Blood is early pre-alpha and has no backward-compatibility guarantee before 1.0. The package is type-checked, tested, and built to WASM by the repository's CI workflow using Blood 0.0.25; locally you need that toolchain plus `wasm-ld`. The React dashboard does not require Blood and uses the same REST contract.

## Dashboard modules

- Overview: threat gauge, packet rate, flows, active alerts, and system health.
- Traffic analysis: live packet chart, protocol distribution, and flow explorer.
- Alerts center: severity filters, search, detail view, and acknowledgement.
- Attack map: source telemetry, attack categories, ports, and hourly heatmap.
- Reports: SQLite-backed CSV security reports.
