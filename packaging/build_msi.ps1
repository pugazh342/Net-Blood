[CmdletBinding()]
param(
    [string]$Version = "1.2.0",
    [string]$WixVersion = "5.0.2",
    [string]$BuildOutput = "",
    [switch]$SkipPyInstaller
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot

$releaseRoot = Join-Path $root "release\windows"

if (-not $BuildOutput) {
    $BuildOutput = Join-Path $releaseRoot "app\NetBlood"
}

$appExe = Join-Path $BuildOutput "NetBlood.exe"
if (-not (Test-Path $appExe)) {
    if ($SkipPyInstaller) {
        throw "NetBlood.exe not found at $appExe and -SkipPyInstaller was specified."
    }

    Write-Host "[msi] PyInstaller output not found; running Windows application build..."
    & (Join-Path $root "scripts\build_windows.ps1") -SkipTests
    if ($LASTEXITCODE -ne 0) { throw "Application build failed" }
}

if (-not (Test-Path $appExe)) {
    throw "NetBlood.exe not found after build: $appExe"
}

# WiX 7 may require an additional OSMF EULA acceptance. Pin the validated WiX 5
# CLI in a user-local tool path so release builds remain deterministic.
$toolRoot = Join-Path $env:LOCALAPPDATA "NetBlood\build-tools"
$wixDirectory = Join-Path $toolRoot "wix-$WixVersion"
$wix = Join-Path $wixDirectory "wix.exe"

if (-not (Test-Path $wix)) {
    Write-Host "[msi] Installing WiX $WixVersion to $wixDirectory ..."
    New-Item -ItemType Directory -Force -Path $toolRoot | Out-Null
    dotnet tool install wix --version $WixVersion --tool-path $wixDirectory
    if ($LASTEXITCODE -ne 0) { throw "WiX tool installation failed" }
}

New-Item -ItemType Directory -Force -Path $releaseRoot | Out-Null
$msiPath = Join-Path $releaseRoot "NetBlood-$Version-x64.msi"
if (Test-Path $msiPath) {
    Remove-Item $msiPath -Force
}

Write-Host "[msi] Building $msiPath"
& $wix build (Join-Path $root "packaging\netblood.wxs") `
    -arch x64 `
    -d "BuildOutput=$BuildOutput" `
    -o $msiPath

if ($LASTEXITCODE -ne 0) {
    throw "WiX MSI build failed"
}

if (-not (Test-Path $msiPath)) {
    throw "WiX reported success but MSI is missing: $msiPath"
}

$hash = Get-FileHash -Algorithm SHA256 -Path $msiPath
$signature = Get-AuthenticodeSignature -FilePath $msiPath

Write-Host ""
Write-Host "[msi] SUCCESS"
Write-Host "[msi] Path:      $msiPath"
Write-Host "[msi] Size:      $((Get-Item $msiPath).Length) bytes"
Write-Host "[msi] SHA256:    $($hash.Hash)"
Write-Host "[msi] Signature: $($signature.Status)"
if ($signature.Status -ne "Valid") {
    Write-Warning "MSI is unsigned. Sign it with a trusted code-signing certificate before external release."
}
Write-Host ""
Write-Host "[msi] Elevated install command:"
Write-Host "  msiexec /i `"$msiPath`" /qn /l*v `"$env:TEMP\netblood-install.log`""
Write-Host "[msi] Elevated uninstall command:"
Write-Host "  msiexec /x `"$msiPath`" /qn /l*v `"$env:TEMP\netblood-uninstall.log`""
