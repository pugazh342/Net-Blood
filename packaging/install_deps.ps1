# install_deps.ps1
# Installs system dependencies for NetBlood: Npcap
# Run: powershell -ExecutionPolicy Bypass -File install_deps.ps1

param(
    [switch]$Silent = $true
)

$ErrorActionPreference = 'Stop'

function Log {
    param($message)
    if ($Silent) { return }
    Write-Host "[install_deps] $message"
}

function Test-Admin {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-Npcap {
    try {
        $nicStatus = Get-NetAdapter | Where-Object { $_.InterfaceDescription -match 'Npcap' }
        return $null -ne $nicStatus
    } catch {
        return $false
    }
}

function Install-Npcap {
    Log "Downloading Npcap..."

    $npcapUrl = "https://nmap.org/npcap/dist/npcap-1.77.exe"
    $tempPath = "$env:TEMP\npcap-installer.exe"

    try {
        Invoke-WebRequest -Uri $npcapUrl -OutFile $tempPath -UseBasicParsing
        Log "Installing Npcap silently..."

        $installArgs = @(
            "/VERYSILENT"
            "/SUPPRESSMSGBOXES"
            "/NORESTART"
            "/NOBACKUP"
            "/NOBROWSERPLUGIN"
            "/FULL"
            "/COMPONENTS=Core,Driver,SDK,Tools"
        )

        Start-Process -FilePath $tempPath -ArgumentList $installArgs -Wait -NoNewWindow

        Log "Npcap installation complete."
        return $true
    } catch {
        Log "Error: $_"
        return $false
    } finally {
        if (Test-Path $tempPath) {
            Remove-Item $tempPath -Force
        }
    }
}

# Main execution
if (-not (Test-Admin)) {
    Write-Error "This script requires administrator privileges. Please run as administrator."
    exit 1
}

if (Test-Npcap) {
    Log "Npcap is already installed."
    exit 0
}

Log "Installing Npcap driver..."
if (Install-Npcap) {
    Log "Dependencies installed successfully."
    exit 0
} else {
    Write-Error "Failed to install Npcap. Please check installation logs."
    exit 1
}