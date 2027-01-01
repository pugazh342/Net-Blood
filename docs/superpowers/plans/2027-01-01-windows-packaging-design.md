# Windows Packaging Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Transform the Net-Blood prototype into a native Windows application that installs as a background service via a standard MSI installer.

**Architecture:** Use `pywin32` to implement a Windows Service wrapper for the Python-based backends (`ai_engine` + `api_server`) and bundle the installation using the WiX Toolset to manage system dependencies (`Npcap`, Python environment).

**Tech Stack:** Python, `pywin32`, WiX Toolset (MSI), Npcap SDK.

**Spec:** `PROJECT_REPORT.md` (specifically Phase 1–5 additions and §8 Windows/Linux packaging notes).

## Global Constraints
- Python 3.12+ (existing environment)
- Npcap 1.x (driver requirement)
- Windows 10/11 Service Control Manager compliance.
- No modifications to the host firewall unless IPS mode is toggled by the operator.

## Review Focus
1.  **Service Permissions:** Ensuring the service runs with `LocalSystem` or specific `ServiceAccount` and logs appropriately.
2.  **Dependency Isolation:** Ensuring the bundled Python environment does not conflict with existing system Python.
3.  **Installer Rollback:** Verifying the MSI installer cleans up drivers (`Npcap`) and files correctly on uninstall.
4.  **Boot Lifecycle:** Confirming the service starts successfully after a system reboot.
5.  **Forensic Integrity:** Verifying the log storage remains persistent across service restarts.

---

### Task 1: Windows Service Wrapper

**Files:**
- Create: `scripts/windows_service.py`
- Modify: `ai_engine/main.py` (ensure clean shutdown signals)

**Interfaces:**
- Consumes: `ai_engine.main` (the entry point)
- Produces: Service registration commands: `python windows_service.py install`, `start`, `stop`.

- [ ] **Step 1: Write `scripts/windows_service.py` using `win32serviceutil`**
- [ ] **Step 2: Update `ai_engine/main.py` to handle `SIGTERM` / Service Stop signals**
- [ ] **Step 3: Test installation locally**
- [ ] **Step 4: Commit**

### Task 2: MSI Installer Packaging

**Files:**
- Create: `packaging/netblood.wxs`
- Create: `packaging/install_deps.ps1`

**Interfaces:**
- Consumes: `scripts/windows_service.py` (Task 1)
- Produces: `NetBlood_Installer.msi`

- [ ] **Step 1: Define WiX structure for Service, App files, and Registry keys**
- [ ] **Step 2: Implement `install_deps.ps1` to detect/install `Npcap`**
- [ ] **Step 3: Build MSI using `candle.exe` and `light.exe`**
- [ ] **Step 4: Run installation and verify service appears in `services.msc`**
- [ ] **Step 5: Commit**
