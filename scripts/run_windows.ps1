$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
if (!(Test-Path ".venv\Scripts\python.exe")) {
  python -m venv .venv
  .\.venv\Scripts\python.exe -m pip install -r requirements.txt
}
if (!(Test-Path "dist\index.html")) {
  if (Get-Command npm -ErrorAction SilentlyContinue) {
    npm install
    npm run build
  }
}
$env:NETBLOOD_HOST = $env:NETBLOOD_HOST ?? "127.0.0.1"
$env:NETBLOOD_PORT = $env:NETBLOOD_PORT ?? "8000"
.\.venv\Scripts\python.exe run_app.py
