<#
.SYNOPSIS
    Detects, downloads, verifies, and installs Npcap for NetBlood live capture.

.DESCRIPTION
    NetBlood works without Npcap for demo mode and PCAP/PCAPng replay. Npcap is
    only required for live Windows capture.

    Free Npcap silent installation (/S) is restricted to Npcap OEM. By default
    this script therefore downloads and verifies the official installer and
    launches the normal Npcap setup UI with supported options. Supply
    -OemInstaller with a licensed Npcap OEM installer to perform a silent install.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File packaging\install_deps.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File packaging\install_deps.ps1 -DownloadOnly
#>

[CmdletBinding()]
param(
    [string]$Version = "1.88",
    [string]$Sha256 = "",
    [string]$OemInstaller = "",
    [switch]$DownloadOnly,
    [switch]$Force
)

$ErrorActionPreference = "Stop"

# Pinned hashes for public Npcap installers used by this release. The
# Authenticode check remains mandatory even when a hash is present.
$KnownSha256 = @{
    "1.88" = "a2f4ec1e5ea353ff67efd24b2ebf081ba44532410fae8d5e146af0310aa4f56b"
}

if (-not $Sha256 -and $KnownSha256.ContainsKey($Version)) {
    $Sha256 = $KnownSha256[$Version]
}

function Write-Log {
    param([string]$Message)
    Write-Host "[netblood-npcap] $Message"
}

function Test-Administrator {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-NpcapInstallation {
    $service = Get-Service -Name "npcap" -ErrorAction SilentlyContinue
    $driver = sc.exe query npcap 2>$null
    $registry = Get-ItemProperty -Path "HKLM:\SOFTWARE\WOW6432Node\Npcap" -ErrorAction SilentlyContinue
    $uninstall = Get-ItemProperty `
        -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*", `
              "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*" `
        -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -like "Npcap*" } |
        Select-Object -First 1

    $system32Dll = Join-Path $env:WINDIR "System32\Npcap\wpcap.dll"
    $systemDll = Join-Path $env:WINDIR "System32\wpcap.dll"

    [pscustomobject]@{
        Installed       = [bool]($service -or $registry -or $uninstall -or (Test-Path $system32Dll) -or (Test-Path $systemDll))
        Service         = if ($service) { $service.Status.ToString() } else { "not-found" }
        DriverQuery     = if ($driver -match "RUNNING") { "RUNNING" } elseif ($driver) { "present" } else { "not-found" }
        Version         = if ($uninstall -and $uninstall.DisplayVersion) { $uninstall.DisplayVersion } else { $null }
        InstallLocation = if ($registry -and $registry.InstallLocation) { $registry.InstallLocation } elseif ($uninstall) { $uninstall.InstallLocation } else { $null }
        WpcapDll        = (Test-Path $system32Dll) -or (Test-Path $systemDll)
        Registry        = $registry
    }
}

function Test-InstallerSignature {
    param([Parameter(Mandatory = $true)][string]$Path)

    $signature = Get-AuthenticodeSignature -FilePath $Path
    if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
        throw "Installer Authenticode signature is not valid: $($signature.Status) - $($signature.StatusMessage)"
    }

    $subject = [string]$signature.SignerCertificate.Subject
    if ($subject -notmatch "Nmap Software LLC|Nmap Project|Npcap") {
        throw "Installer signer is not the expected Nmap/Npcap publisher: $subject"
    }

    Write-Log "Authenticode signature valid: $subject"
}

function Test-InstallerHash {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [string]$ExpectedHash
    )

    $actual = (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLowerInvariant()
    Write-Log "Installer SHA256: $actual"

    if ($ExpectedHash) {
        $expected = $ExpectedHash.Trim().ToLowerInvariant()
        if ($actual -ne $expected) {
            throw "Installer hash mismatch. Expected $expected, got $actual."
        }
        Write-Log "Installer hash matches pinned value."
    } else {
        Write-Warning "No pinned SHA256 supplied. Signature validation passed, but pinning -Sha256 is recommended for release builds."
    }

    return $actual
}

$before = Get-NpcapInstallation
if ($before.Installed -and -not $Force) {
    Write-Log "Npcap is already installed."
    Write-Log "  Version: $($before.Version)"
    Write-Log "  Service: $($before.Service)"
    Write-Log "  Driver:  $($before.DriverQuery)"
    Write-Log "  wpcap:   $($before.WpcapDll)"
    Write-Log "Use -Force to run the installer again."
    exit 0
}

if ($DownloadOnly -and $OemInstaller) {
    throw "-DownloadOnly cannot be combined with -OemInstaller because the OEM installer is already local or must be retrieved by the caller."
}

$installerPath = $null
$isOem = $false

if ($OemInstaller) {
    $isOem = $true
    if (Test-Path $OemInstaller) {
        $installerPath = (Resolve-Path $OemInstaller).Path
    } elseif ($OemInstaller -match "^https?://") {
        $installerPath = Join-Path $env:TEMP "npcap-oem-setup.exe"
        Write-Log "Downloading OEM Npcap installer..."
        Invoke-WebRequest -Uri $OemInstaller -OutFile $installerPath -UseBasicParsing
    } else {
        throw "OEM installer not found: $OemInstaller"
    }
} else {
    $url = "https://nmap.org/npcap/dist/npcap-$Version.exe"
    $installerPath = Join-Path $env:TEMP "npcap-$Version-setup.exe"
    Write-Log "Downloading Npcap $Version from $url"
    Invoke-WebRequest -Uri $url -OutFile $installerPath -UseBasicParsing
}

Test-InstallerSignature -Path $installerPath
$actualHash = Test-InstallerHash -Path $installerPath -ExpectedHash $Sha256

if ($DownloadOnly) {
    Write-Log "Download-only complete."
    Write-Log "Path: $installerPath"
    Write-Log "SHA256: $actualHash"
    exit 0
}

if (-not (Test-Administrator)) {
    throw "Installing Npcap requires administrator privileges. Re-run this script from an elevated PowerShell, or use -DownloadOnly."
}

# Documented options. /S is silent and OEM-only; do not pass it for the free
# public installer. The GUI still accepts the feature-selection flags below.
$installArguments = @("/admin_only=yes", "/winpcap_mode=yes")
if ($isOem) {
    $installArguments = @("/S") + $installArguments
    Write-Log "Using licensed OEM silent installation."
} else {
    Write-Log "Launching the Npcap setup UI. Silent free installation is an Npcap OEM feature."
}

Write-Log "Starting installer: $installerPath $($installArguments -join ' ')"
$process = Start-Process -FilePath $installerPath -ArgumentList $installArguments -Wait -PassThru
$exitCode = $process.ExitCode
Write-Log "Installer exit code: $exitCode"

# Npcap documents 0 = success and 3010 = success with reboot required.
$acceptable = @(0, 3010)
$after = Get-NpcapInstallation

if ($acceptable -notcontains $exitCode -and -not $after.Installed) {
    throw "Npcap installation failed with exit code $exitCode. See C:\Program Files\Npcap\install.log."
}

if (-not $after.Installed) {
    throw "Npcap installer reported success but neither the driver, registry, nor DLL could be found."
}

Write-Log "Npcap installation verified."
Write-Log "  Version: $($after.Version)"
Write-Log "  Service: $($after.Service)"
Write-Log "  Driver:  $($after.DriverQuery)"
Write-Log "  wpcap:   $($after.WpcapDll)"

if ($exitCode -eq 3010) {
    Write-Warning "Npcap installation completed but a reboot is required before live capture can be used."
}

# Remove the downloaded public installer after successful verification. OEM
# installers may be supplied from a caller-managed path and are left untouched.
if (-not $OemInstaller -and (Test-Path $installerPath)) {
    Remove-Item $installerPath -Force -ErrorAction SilentlyContinue
}

exit 0
