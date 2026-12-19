<#
.SYNOPSIS
  Download, verify (pinned SHA-256 + Authenticode publisher), build Hive (Java 21), and install Hive's open-source tools on Windows 11.
.EXAMPLE
  .\scripts\setup_windows.ps1 -MicOnly -ConfigureFirewall
  .\scripts\setup_windows.ps1 -Full -ConfigureFirewall
  .\scripts\setup_windows.ps1 -Full -ConfigureFirewall -AllowPublicLocalSubnet
  .\scripts\setup_windows.ps1 -Full -DownloadOnly
#>
[CmdletBinding()]
param(
    [switch]$MicOnly,
    [switch]$Full,
    [switch]$DownloadOnly,
    [switch]$ConfigureFirewall,
    [switch]$AllowPublicLocalSubnet,
    [switch]$RegisterStartup
)

$ErrorActionPreference = "Stop"
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

if (-not $MicOnly -and -not $Full) {
    $MicOnly = $true
}
$setupMode = if ($Full) { "Full" } elseif ($MicOnly) { "MicOnly" } else { "MicOnly" }
Write-Host "==> [Hive Windows] Mode: $setupMode" -ForegroundColor Cyan

# Pinned upstream releases with verified official GitHub Release SHA-256 digests
$Pinned = @{
    usbip = @{
        Name      = "USBip-0.9.8.1-x64.exe"
        Url       = "https://github.com/vadimgrn/usbip-win2/releases/download/v.0.9.8.1/USBip-0.9.8.1-x64.exe"
        Sha256    = "38cad6d4432b52d5bb9409d9ad03b72fdffc4ada4cd3a48fbeca1a2752a8518a"
        Publisher = "CN=Cloudyne Systems (Scheibling Consulting AB)"
    }
    apollo = @{
        Name   = "Apollo-0.4.6.exe"
        Url    = "https://github.com/ClassicOldSong/Apollo/releases/download/v0.4.6/Apollo-0.4.6.exe"
        Sha256 = "42b2aefaacb3474511517a56b96ee9f0517f30ac38b5dd2fda9fd5b478f5021a"
    }
    deskflow = @{
        Name   = "deskflow-1.27.0-win-x64-portable.zip"
        Url    = "https://github.com/deskflow/deskflow/releases/download/v1.27.0/deskflow-1.27.0-win-x64-portable.zip"
        Sha256 = "8d19004cc3625623489d96580c1b58fd13ee78185689907fd4478595f93fab9a"
    }
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$dlDir = Join-Path $env:TEMP "hive-installers"
New-Item -ItemType Directory -Force -Path $dlDir | Out-Null

function Get-JavaMajorVersion([string]$JavaExePath) {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $verLines = & $JavaExePath -version 2>&1 | ForEach-Object { $_.ToString() } | Out-String
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($verLines -match '(?m)^(?!Picked up )[^\r\n"]+\bversion "(\d+)') {
        return [int]$Matches[1]
    }
    return 0
}

function Get-VerifiedArtifact([hashtable]$Spec) {
    $dest = Join-Path $dlDir $Spec.Name
    if (-not (Test-Path $dest)) {
        Write-Host "==> Downloading $($Spec.Name)..." -ForegroundColor Cyan
        Invoke-WebRequest -Uri $Spec.Url -OutFile $dest -UseBasicParsing
    } else {
        Write-Host "==> Using cached $($Spec.Name)..." -ForegroundColor DarkGray
    }

    $actual = (Get-FileHash -Path $dest -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $Spec.Sha256.ToLowerInvariant()) {
        Remove-Item -Force $dest -ErrorAction SilentlyContinue
        throw "SHA-256 mismatch for $($Spec.Name)! Expected $($Spec.Sha256), got $actual."
    }
    Write-Host "    SHA-256 verified: $($actual.Substring(0,16))..." -ForegroundColor Green

    if ($Spec.ContainsKey("Publisher")) {
        $sig = Get-AuthenticodeSignature -FilePath $dest
        if ($sig.Status -ne "Valid") {
            throw "Authenticode signature invalid for $($Spec.Name) (Status=$($sig.Status))."
        }
        $subj = [string]$sig.SignerCertificate.Subject
        if ($subj -notlike "*$($Spec.Publisher)*") {
            throw "Unexpected Authenticode publisher for $($Spec.Name): $subj"
        }
        Write-Host "    Authenticode publisher verified: $($Spec.Publisher)" -ForegroundColor Green
    }
    return $dest
}

# 1. Phase 1: Signed USB/IP Windows Client (WHQL-signed; no Test Signing required)
$hasUsbip = (-not $DownloadOnly) -and [bool](
    (Get-Command usbip.exe -ErrorAction SilentlyContinue) -or
    (Test-Path "C:\Program Files\USBip\usbip.exe") -or
    (Test-Path "C:\Program Files\usbip-win2\usbip.exe") -or
    (Test-Path "C:\Program Files (x86)\USBip\usbip.exe")
)
$usbipInstaller = if ($hasUsbip) {
    Write-Host "==> usbip-win2 already installed; skipping installer." -ForegroundColor DarkGray
    $null
} else {
    Get-VerifiedArtifact -Spec $Pinned.usbip
}

$apolloInstaller = $null
$deskflowZip = $null
if ($Full) {
    # 2. Phase 2: Apollo (Virtual Display + Stream Host)
    $hasApollo = (-not $DownloadOnly) -and [bool](Get-Service -Name "Apollo", "ApolloService", "SunshineService" -ErrorAction SilentlyContinue)
    if ($hasApollo) {
        Write-Host "==> Apollo already installed; skipping installer." -ForegroundColor DarkGray
    } else {
        $apolloInstaller = Get-VerifiedArtifact -Spec $Pinned.apollo
    }
    # 3. Phase 2: Deskflow portable (zero-UAC extraction into ./bin/deskflow)
    $deskflowZip = Get-VerifiedArtifact -Spec $Pinned.deskflow
}

if ($DownloadOnly) {
    Write-Host "All pinned artifacts downloaded and SHA-256 verified in: $dlDir" -ForegroundColor Green
    exit 0
}

Write-Host "==> Checking Java 21+ and building Hive JAR via Maven..." -ForegroundColor Cyan
$javaExe = $null
if ($env:JAVA_HOME -and (Test-Path (Join-Path $env:JAVA_HOME "bin\java.exe"))) {
    $javaExe = Join-Path $env:JAVA_HOME "bin\java.exe"
}
if ($null -eq $javaExe) {
    $javaCmd = Get-Command java.exe -ErrorAction SilentlyContinue
    if ($null -ne $javaCmd) {
        $javaExe = $javaCmd.Source
    }
}
if ($null -eq $javaExe) {
    throw "Java 21+ not found on PATH or JAVA_HOME. Install Eclipse Temurin JDK 21 before continuing."
}
$javaMajor = Get-JavaMajorVersion -JavaExePath $javaExe
if ($javaMajor -lt 21) {
    throw "Hive requires Java 21+ (found major version $javaMajor at $javaExe). Install Eclipse Temurin JDK 21."
}
Write-Host "    Java $javaMajor verified at $javaExe" -ForegroundColor Green

$mvnCmd = Get-Command mvn -ErrorAction SilentlyContinue
if ($null -eq $mvnCmd) {
    throw "Maven (mvn) not found on PATH. Install Maven 3.9+ before continuing."
}
mvn -f (Join-Path $repoRoot "pom.xml") -q package -DskipTests
if ($LASTEXITCODE -ne 0) {
    throw "Maven build failed with exit code $LASTEXITCODE."
}

if ($null -ne $usbipInstaller) {
    Write-Host "==> Installing usbip-win2 (Inno Setup, verified publisher & SHA-256)..." -ForegroundColor Cyan
    Start-Process -FilePath $usbipInstaller -ArgumentList "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART" -Wait
}

if ($Full) {
    if ($null -ne $apolloInstaller) {
        Write-Host "==> Installing Apollo (NSIS, SHA-256 verified)..." -ForegroundColor Cyan
        Start-Process -FilePath $apolloInstaller -ArgumentList "/S" -Wait
    }

    Write-Host "==> Extracting Deskflow portable into bin\deskflow (SHA-256 verified)..." -ForegroundColor Cyan
    $deskflowDir = Join-Path $repoRoot "bin\deskflow"
    New-Item -ItemType Directory -Force -Path $deskflowDir | Out-Null
    Expand-Archive -Path $deskflowZip -DestinationPath $deskflowDir -Force
}

if ($ConfigureFirewall) {
    $fwProfile = if ($AllowPublicLocalSubnet) { "Private,Public" } else { "Private" }
    Write-Host "==> Configuring port- and program-scoped Windows Firewall rules for Hive (Profile: $fwProfile, LocalSubnet only)..." -ForegroundColor Cyan
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )
    if (-not $isAdmin) {
        Write-Warning "Re-run PowerShell as Administrator to add firewall rules."
    } else {
        # Remove only Hive's own named rules (never touch unrelated Java Block/Allow rules)
        $hiveRuleNames = @(
            "Hive LAN Discovery (UDP 47820)",
            "Hive LAN RPC & Bench (TCP 47821,47823)",
            "Hive Java Host (java.exe)",
            "Hive Java Host (javaw.exe)",
            "Hive LAN Discovery (UDP 47820 - java.exe)",
            "Hive LAN Discovery (UDP 47820 - javaw.exe)",
            "Hive LAN RPC & Bench (TCP 47821,47823 - java.exe)",
            "Hive LAN RPC & Bench (TCP 47821,47823 - javaw.exe)",
            "Hive Native KVM & Media Inbound (UDP 47824,47825 - hive-engine.exe)",
            "Hive Native KVM & Media Outbound (UDP 47824,47825 - hive-engine.exe)"
        )
        foreach ($ruleName in $hiveRuleNames) {
            Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
        }

        $javawExe = Join-Path (Split-Path -Parent $javaExe) "javaw.exe"
        $javaPrograms = @(@{ Label = "java.exe"; Path = $javaExe })
        if (Test-Path $javawExe) {
            $javaPrograms += @{ Label = "javaw.exe"; Path = $javawExe }
        }
        foreach ($entry in $javaPrograms) {
            New-NetFirewallRule `
                -DisplayName "Hive LAN Discovery (UDP 47820 - $($entry.Label))" `
                -Direction Inbound `
                -Program $entry.Path `
                -Protocol UDP `
                -LocalPort 47820 `
                -RemoteAddress LocalSubnet `
                -Profile $fwProfile `
                -Action Allow `
                -ErrorAction Stop | Out-Null

            New-NetFirewallRule `
                -DisplayName "Hive LAN RPC & Bench (TCP 47821,47823 - $($entry.Label))" `
                -Direction Inbound `
                -Program $entry.Path `
                -Protocol TCP `
                -LocalPort 47821,47823 `
                -RemoteAddress LocalSubnet `
                -Profile $fwProfile `
                -Action Allow `
                -ErrorAction Stop | Out-Null
        }
        $hiveEngineExe = Join-Path $repoRoot "native\build\Release\hive-engine.exe"
        if (-not (Test-Path $hiveEngineExe)) {
            $hiveEngineExe = Join-Path $repoRoot "target\hive-engine.exe"
        }
        if (Test-Path $hiveEngineExe) {
            New-NetFirewallRule `
                -DisplayName "Hive Native KVM & Media Inbound (UDP 47824,47825 - hive-engine.exe)" `
                -Direction Inbound `
                -Program $hiveEngineExe `
                -Protocol UDP `
                -LocalPort 47824,47825 `
                -RemoteAddress LocalSubnet `
                -Profile $fwProfile `
                -Action Allow `
                -ErrorAction Stop | Out-Null

            New-NetFirewallRule `
                -DisplayName "Hive Native KVM & Media Outbound (UDP 47824,47825 - hive-engine.exe)" `
                -Direction Outbound `
                -Program $hiveEngineExe `
                -Protocol UDP `
                -RemotePort 47824,47825 `
                -RemoteAddress LocalSubnet `
                -Profile $fwProfile `
                -Action Allow `
                -ErrorAction Stop | Out-Null
        }
        Write-Host "Firewall rules added (UDP 47820 + TCP 47821,47823 for Java 21; UDP 47824,47825 for hive-engine.exe on $fwProfile LocalSubnet)." -ForegroundColor Green
    }
}

if ($RegisterStartup) {
    $javaw = Join-Path (Split-Path -Parent $javaExe) "javaw.exe"
    if (-not (Test-Path $javaw)) {
        $javaw = $javaExe
    }
    $jarPath = Join-Path $repoRoot "target\hive.jar"
    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $action = New-ScheduledTaskAction -Execute $javaw -Argument "-jar `"$jarPath`" host --no-browser" -WorkingDirectory $repoRoot
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $currentUser
    $principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName "Hive-Windows-Host" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    Write-Host "Registered user-level logon task 'Hive-Windows-Host'." -ForegroundColor Green
}

Write-Host ""
Write-Host "Windows setup complete. Start Hive host with:" -ForegroundColor Green
Write-Host "  .\hive.cmd pair --role host" -ForegroundColor Yellow
Write-Host "  .\hive.cmd host" -ForegroundColor Yellow
