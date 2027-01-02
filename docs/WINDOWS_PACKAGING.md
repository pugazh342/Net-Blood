# Windows Packaging and Service Guide

This document describes the current Windows application packaging path for
Net-Blood: a PyInstaller onedir application, a native Windows Service host, and
a per-machine WiX/MSI installer.

## 1. Artifacts

A successful build produces:

```text
release\windows\
  app\
    NetBlood\
      NetBlood.exe
      _internal\
        ...Python runtime, ai_engine, React dist, config...
  NetBlood-1.2.0-x64.msi
```

The MSI is the supported Windows installation artifact. The raw
`release\windows\app\NetBlood\` folder is useful for portable testing and is the
input to WiX.

The frontend-only Vite output remains under `dist\`. Windows release artifacts
are intentionally written under `release\windows\` so a later
`npm run build`, which empties Vite's `dist\` directory, cannot delete the EXE
or MSI. The old one-file `dist\NetBlood.exe` prototype is removed by
`scripts\build_windows.ps1` when present.

## 2. Build prerequisites

- Windows 10/11 x64 or Windows Server 2016+
- Python 3.11 or 3.12 in `.venv`
- Node.js 20+ and npm
- .NET SDK 8/9 for the WiX CLI bootstrap
- WiX CLI 5.0.2 (installed automatically by `packaging\build_msi.ps1` under
  `%LOCALAPPDATA%\NetBlood\build-tools\`)
- Npcap is **not** required to build the package. It is only required for live
  packet capture.

The validated build host used Python 3.11.9, PyInstaller 6.22.3, WiX 5.0.2,
and Npcap 1.88.

## 3. Build commands

From `D:\Net-Blood`:

```powershell
# 1. Frontend + Python tests + PyInstaller onedir
powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1

# 2. WiX MSI
powershell -ExecutionPolicy Bypass -File packaging\build_msi.ps1
```

`build_windows.ps1` runs `npm ci`/`npm install`, `npm run build`, installs the
Python requirements and PyInstaller, runs `pytest tests/python`, removes the
stale one-file EXE, and builds `packaging\netblood.spec`.

Use `-SkipTests` only for an emergency rebuild; release builds should keep the
test gate enabled.

`build_msi.ps1` invokes WiX with `-arch x64`, passes the absolute PyInstaller
output directory as `BuildOutput`, and prints the MSI SHA256 and signature
status.

## 4. Runtime modes

`NetBlood.exe` supports:

```text
NetBlood.exe
    Desktop/server mode. Serves the API and dashboard, then opens a browser.

NetBlood.exe --service
    Windows Service Control Manager entry point used by the MSI.

NetBlood.exe --service-debug
    Uses the same ProgramData/log configuration as the service but runs in the
    foreground for troubleshooting.

NetBlood.exe --dashboard
    Opens the configured dashboard URL without starting a second server.

NetBlood.exe --no-browser --port 8771
    Runs the server without opening a browser.
```

The service is registered as:

```text
Name:         NetBloodService
Display name: NetBlood AI-NIDS Service
Account:      LocalSystem
Start:        Automatic
Binary:       "C:\Program Files\NetBlood\NetBlood.exe" --service
```

It binds to `http://127.0.0.1:8000` by default. No Windows Firewall rule is
added because the service is loopback-only.

## 5. Files and state locations

### Read-only program files

```text
C:\Program Files\NetBlood\NetBlood.exe
C:\Program Files\NetBlood\_internal\...
```

### Writable service state

```text
C:\ProgramData\NetBlood\
    data\
        ai_nids.db
        ai_nids.db-wal
        ai_nids.db-shm
    logs\
        service.log
    evidence\
    siem-export\
```

The path resolver is `ai_engine/runtime_paths.py`.

Database precedence:

1. `AI_NIDS_DB_PATH` — canonical database path used by all stores
2. `AI_NIDS_DB` — legacy primary-store variable
3. `<data-root>\ai_nids.db`

State-root overrides:

- `NETBLOOD_HOME` — root containing `data\` and `logs\`
- `NETBLOOD_DATA_DIR` — direct database/data directory override
- `NETBLOOD_LOG_DIR` — direct log directory override

For the Windows Service, `ai_engine/windows_service.py` sets safe ProgramData
defaults before importing `ai_engine.main`.

## 6. Logging and service lifecycle

The service writes rotating logs to:

```text
C:\ProgramData\NetBlood\logs\service.log
```

The logging setup is idempotent and attaches one root file handler; Uvicorn
loggers propagate to that handler. This avoids duplicate log records after
service startup/restart.

The service controller keeps a direct reference to the active
`uvicorn.Server`. On SCM stop it sets `server.should_exit = True`, signals the
stop event, and joins the Uvicorn worker for up to 30 seconds.

## 7. Npcap and live capture

Npcap is optional for:

- the React dashboard and FastAPI API
- synthetic/demo data
- PCAP/PCAPng upload and replay
- policy/IPS workflow state

It is required only for live Windows packet capture through the Rust/Npcap
capture path.

Detect/download/verify with:

```powershell
powershell -ExecutionPolicy Bypass -File packaging\install_deps.ps1
```

The script:

- detects the `npcap` kernel service, Npcap registry key, uninstall entry, and
  `wpcap.dll`
- downloads Npcap 1.88 from `https://nmap.org/npcap/dist/`
- validates the Authenticode signer (`Nmap Software LLC`)
- verifies the pinned SHA256
- launches the supported vendor installer

Free Npcap silent installation (`/S`) is restricted to Npcap OEM. The helper
therefore launches the normal vendor setup UI for the free installer. For
licensed OEM silent deployment:

```powershell
.\packaging\install_deps.ps1 -OemInstaller \\path\to\npcap-oem.exe
```

Live Windows inline IPS is not supported. Windows enforcement remains the
reactive `netsh` adapter and is disabled by default. The Linux Suricata/NFQUEUE
path remains the inline architecture.

## 8. Install, verify, upgrade, uninstall

### Install

From an elevated PowerShell:

```powershell
msiexec /i "D:\Net-Blood\release\windows\NetBlood-1.2.0-x64.msi" /qn `
  /l*v "$env:TEMP\netblood-install.log"
```

### Verify

```powershell
Get-Service NetBloodService
sc.exe qc NetBloodService

Invoke-WebRequest http://127.0.0.1:8000/api/health
Invoke-WebRequest http://127.0.0.1:8000/
```

Useful API checks:

```text
GET /api/health
GET /api/model
GET /api/v1/ips/status
GET /api/v1/ips/inline/status
GET /api/v1/ml/status
GET /api/v1/ops/evidence
POST /api/capture/pcap
```

### Upgrade

Install a newer MSI with the same UpgradeCode. The validated upgrade path
stopped and removed the old service, preserved `C:\ProgramData\NetBlood`, then
installed and started the new service.

### Uninstall

```powershell
msiexec /x "D:\Net-Blood\release\windows\NetBlood-1.2.0-x64.msi" /qn `
  /l*v "$env:TEMP\netblood-uninstall.log"
```

The MSI stops and removes `NetBloodService` and removes program files.
ProgramData databases, logs, and evidence are preserved by default.

## 9. Validation record for this packaging pass

The following checks were completed on the build host:

- Python test suite: **98 passed**
- `npm run build`: **passed**
- PyInstaller onedir build: **passed**
- Packaged EXE smoke test with temporary `NETBLOOD_DATA_DIR`:
  - `/api/health` 200
  - `/` 200 dashboard HTML
  - `/api/v1/ips/status` 200
  - `/api/v1/ml/status` 200
  - `/api/v1/ops/evidence` 200
  - database created under the redirected data directory
- `--service-debug` smoke test: health 200 and ProgramData layout created
- WiX MSI x64 build: **passed**
- MSI administrative extraction: **passed**
- MSI ServiceInstall table:
  - service `NetBloodService`
  - start `auto`
  - account `LocalSystem`
  - arguments `--service`
- Elevated MSI install: **exit 0**
- Installed service: **Running / Automatic**
- Installed binary path:
  `"C:\Program Files\NetBlood\NetBlood.exe" --service`
- Installed API/dashboard checks: all listed routes returned 200
- PCAP replay to installed service:
  `{"flows_processed":1,...}`
- ProgramData database and `service.log` created
- Start Menu shortcut target/arguments verified
- Elevated uninstall of the earlier x86 test package: **exit 0**
- Elevated install of the corrected x64 package: **exit 0**

A separate standalone service stop/start script was prepared, but its UAC
prompt was canceled during this pass. The MSI upgrade itself exercised service
stop/removal and fresh start.

After separating release outputs from Vite's `dist/` directory, the final
unsigned MSI produced by the reproducible scripts was:

```text
D:\Net-Blood\release\windows\NetBlood-1.2.0-x64.msi
Size:   71,236,803 bytes
SHA256: BF749F39E71A06B24F58CAA5A7742D58997FF01E16764E35A62F83AA1E7AAB68
```

The final release EXE was also smoke-tested from
`release\windows\app\NetBlood\NetBlood.exe` with a temporary data directory, and
the final MSI passed administrative extraction and ServiceInstall table
inspection. The elevated install/service/PCAP evidence above was obtained from
the equivalent MSI built from the same final runtime and WiX source before the
release-output directory was relocated; only output paths/build metadata
changed between those package builds.

## 10. Known release gaps

- The MSI and EXE are not code-signed; SmartScreen may warn until a trusted
  code-signing certificate is used.
- The WiX package does not yet chain the Npcap installer as a Burn bundle;
  `packaging/install_deps.ps1` is the current prerequisite mechanism.
- Service failure-restart actions are not yet encoded in the MSI. Windows SCM
  default recovery applies until the WiX Util recovery configuration is added.
- The bundled Windows application does not yet include/validate the Rust live
  capture engine. It remains a dashboard/API/PCAP-replay/reactive-IPS package.
- No live Suricata/NFQUEUE validation is applicable on Windows.
- A full machine reboot/persistence test should still be run on a clean Windows
  10/11 VM before external commercial release.
