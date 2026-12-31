$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
if (Get-Command npm -ErrorAction SilentlyContinue) { npm install; npm run build }
if (!(Test-Path ".venv\Scripts\python.exe")) { python -m venv .venv }
.\.venv\Scripts\python.exe -m pip install -r requirements.txt pyinstaller
.\.venv\Scripts\python.exe -m PyInstaller packaging\netblood.spec --noconfirm
Write-Host "Built: dist\NetBlood.exe (or build output per PyInstaller)"
