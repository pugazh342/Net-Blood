[CmdletBinding()]
param(
    [switch]$SkipTests,
    [switch]$SkipNpmInstall
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

# Keep packaged artifacts outside Vite's dist/ directory; a later
# `npm run build` empties dist/ and would otherwise delete the MSI/EXE output.
$releaseRoot = Join-Path $root "release\windows"
$pyDistPath = Join-Path $releaseRoot "app"
$pyWorkPath = Join-Path $root "build\pyinstaller"

Write-Host "[build] Root: $root"
Write-Host "[build] Release output: $releaseRoot"

if (Get-Command npm -ErrorAction SilentlyContinue) {
    if (-not $SkipNpmInstall) {
        Write-Host "[build] Installing frontend dependencies..."
        if (Test-Path (Join-Path $root "package-lock.json")) {
            npm ci
        } else {
            npm install
        }
        if ($LASTEXITCODE -ne 0) { throw "npm dependency installation failed" }
    }

    Write-Host "[build] Building React dashboard..."
    npm run build
    if ($LASTEXITCODE -ne 0) { throw "npm run build failed" }
} else {
    if (-not (Test-Path (Join-Path $root "dist\index.html"))) {
        throw "npm was not found and dist/index.html is missing. Install Node.js or build the frontend first."
    }
    Write-Warning "[build] npm not found; reusing existing dist/ dashboard."
}

$python = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    Write-Host "[build] Creating virtual environment..."
    python -m venv (Join-Path $root ".venv")
    if ($LASTEXITCODE -ne 0) { throw "Failed to create Python virtual environment" }
}

Write-Host "[build] Installing Python dependencies..."
& $python -m pip install --upgrade pip
& $python -m pip install -r (Join-Path $root "requirements.txt") pyinstaller
if ($LASTEXITCODE -ne 0) { throw "Python dependency installation failed" }

if (-not $SkipTests) {
    Write-Host "[build] Running Python test suite..."
    & $python -m pytest (Join-Path $root "tests\python") -q
    if ($LASTEXITCODE -ne 0) { throw "Python tests failed" }
}

# Remove stale one-file output so it cannot be confused with the onedir build.
$oldExe = Join-Path $root "dist\NetBlood.exe"
if (Test-Path $oldExe) {
    Write-Host "[build] Removing stale one-file EXE: $oldExe"
    Remove-Item $oldExe -Force
}

Write-Host "[build] Running PyInstaller..."
& $python -m PyInstaller (Join-Path $root "packaging\netblood.spec") `
    --noconfirm `
    --distpath $pyDistPath `
    --workpath $pyWorkPath
if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed" }

$builtExe = Join-Path $pyDistPath "NetBlood\NetBlood.exe"
if (-not (Test-Path $builtExe)) {
    throw "PyInstaller did not produce expected output: $builtExe"
}

Write-Host ""
Write-Host "[build] SUCCESS"
Write-Host "[build] Application EXE: $builtExe"
Write-Host "[build] Build folder:    $(Join-Path $pyDistPath 'NetBlood')"
Write-Host "[build] Next: powershell -ExecutionPolicy Bypass -File packaging\build_msi.ps1"
