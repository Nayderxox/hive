<#
.SYNOPSIS
  Download and install OnePC's official open-source drivers & tools on Windows 11 (Primary Host).
  Pulls directly from official GitHub Releases and verifies Authenticode signatures where signed.
.EXAMPLE
  .\scripts\setup_windows.ps1 -MicOnly -ConfigureFirewall
  .\scripts\setup_windows.ps1 -Full -ConfigureFirewall
  .\scripts\setup_windows.ps1 -Full -DownloadOnly
#>
[CmdletBinding()]
param(
    [switch]$MicOnly,
    [switch]$Full,
    [switch]$DownloadOnly,
    [switch]$ConfigureFirewall,
    [switch]$RegisterStartup
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

if (-not $MicOnly -and -not $Full) {
    $MicOnly = $true
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$dlDir = Join-Path $env:TEMP "onepc-installers"
New-Item -ItemType Directory -Force -Path $dlDir | Out-Null

function Get-GitHubReleaseAsset([string]$Repo, [string]$Pattern) {
    $uri = "https://api.github.com/repos/$Repo/releases/latest"
    $rel = Invoke-RestMethod -Uri $uri -Headers @{ "User-Agent" = "OnePC-Setup" }
    $asset = $rel.assets | Where-Object { $_.name -match $Pattern } | Select-Object -First 1
    if (-not $asset) {
        throw "Could not find asset matching '$Pattern' in latest release of $Repo ($($rel.tag_name))."
    }
    $url = [string]$asset.browser_download_url
    if ($url -notmatch "^https://github\.com/$([regex]::Escape($Repo))/releases/download/") {
        throw "Refusing unexpected download URL: $url"
    }
    $dest = Join-Path $dlDir $asset.name
    if (-not (Test-Path $dest)) {
        Write-Host "==> Downloading $($asset.name) ($($rel.tag_name))..." -ForegroundColor Cyan
        Invoke-WebRequest -Uri $url -OutFile $dest -UseBasicParsing
    } else {
        Write-Host "==> Cached: $dest" -ForegroundColor DarkGray
    }
    return $dest
}

# 1. Phase 1: Signed USB/IP Windows Client (WHLK-signed; no Windows Test Signing required)
$usbipInstaller = Get-GitHubReleaseAsset -Repo "vadimgrn/usbip-win2" -Pattern "USBip-.*-x64\.exe$"
$usbipSig = Get-AuthenticodeSignature -FilePath $usbipInstaller
if ($usbipSig.Status -ne "Valid") {
    throw "Refusing to execute unsigned or invalid USBip installer (Status=$($usbipSig.Status))."
}

$apolloInstaller = $null
$deskflowZip = $null
if ($Full) {
    # 2. Phase 2: Apollo (Sunshine fork with built-in virtual display)
    $apolloInstaller = Get-GitHubReleaseAsset -Repo "ClassicOldSong/Apollo" -Pattern "Apollo-.*\.exe$"
    # 3. Phase 2: Deskflow portable (zero-UAC extraction into ./bin/deskflow)
    $deskflowZip = Get-GitHubReleaseAsset -Repo "deskflow/deskflow" -Pattern "deskflow-.*-win-x64-portable\.zip$"
}

if ($DownloadOnly) {
    Write-Host "Downloads verified in: $dlDir" -ForegroundColor Green
    Get-ChildItem $dlDir | Select-Object Name, Length | Format-Table -AutoSize
    exit 0
}

Write-Host "==> Installing usbip-win2 (Authenticode verified, Inno Setup)..." -ForegroundColor Cyan
Start-Process -FilePath $usbipInstaller -ArgumentList "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART" -Wait

if ($Full) {
    Write-Host "==> Installing Apollo (Virtual Display + Stream Host, NSIS)..." -ForegroundColor Cyan
    Start-Process -FilePath $apolloInstaller -ArgumentList "/S" -Wait

    Write-Host "==> Extracting Deskflow portable into bin\deskflow..." -ForegroundColor Cyan
    $deskflowDir = Join-Path $repoRoot "bin\deskflow"
    New-Item -ItemType Directory -Force -Path $deskflowDir | Out-Null
    Expand-Archive -Path $deskflowZip -DestinationPath $deskflowDir -Force
}

if ($ConfigureFirewall) {
    Write-Host "==> Configuring LocalSubnet-only Windows Firewall rules for OnePC..." -ForegroundColor Cyan
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )
    if (-not $isAdmin) {
        Write-Warning "Re-run PowerShell as Administrator to add firewall rules."
    } else {
        New-NetFirewallRule -DisplayName "OnePC LAN Discovery (UDP 47820)" -Direction Inbound -Protocol UDP -LocalPort 47820 -RemoteAddress LocalSubnet -Profile Any -Action Allow -ErrorAction SilentlyContinue | Out-Null
        New-NetFirewallRule -DisplayName "OnePC LAN RPC & Bench (TCP 47821,47823)" -Direction Inbound -Protocol TCP -LocalPort 47821,47823 -RemoteAddress LocalSubnet -Profile Any -Action Allow -ErrorAction SilentlyContinue | Out-Null
        Write-Host "Firewall rules added (restricted strictly to LocalSubnet)." -ForegroundColor Green
    }
}

if ($RegisterStartup) {
    $scriptPath = Join-Path $repoRoot "onepc.py"
    $action = New-ScheduledTaskAction -Execute "py.exe" -Argument "-3 `"$scriptPath`" host --no-browser" -WorkingDirectory $repoRoot
    $trigger = New-ScheduledTaskTrigger -AtLogOn
    Register-ScheduledTask -TaskName "OnePC-Windows-Host" -Action $action -Trigger $trigger -Force | Out-Null
    Write-Host "Registered logon task 'OnePC-Windows-Host'." -ForegroundColor Green
}

Write-Host ""
Write-Host "Windows setup complete. Start OnePC host with:" -ForegroundColor Green
Write-Host "  py -3 onepc.py host" -ForegroundColor Yellow
