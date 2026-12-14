<#
.SYNOPSIS
  Install clickable Windows Hive Desktop/Start Menu app shortcuts and user-level login/remote-boot task 'Hive-Windows-Host' (zero Admin/UAC needed).
.EXAMPLE
  .\scripts\install_windows_app.ps1
  .\scripts\install_windows_app.ps1 -NoAutoStart
#>
[CmdletBinding()]
param(
    [switch]$NoAutoStart
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$jarPath = Join-Path $repoRoot "target\hive.jar"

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

$javaExe = $null
if ($env:JAVA_HOME -and (Test-Path (Join-Path $env:JAVA_HOME "bin\java.exe"))) {
    $javaExe = Join-Path $env:JAVA_HOME "bin\java.exe"
}
if ($null -eq $javaExe) {
    $cmd = Get-Command java.exe -ErrorAction SilentlyContinue
    if ($null -ne $cmd) {
        $javaExe = $cmd.Source
    }
}
if ($null -eq $javaExe) {
    throw "java.exe not found; ensure Java 21+ (JDK/JRE) is installed and on PATH."
}
$javaMajor = Get-JavaMajorVersion -JavaExePath $javaExe
if ($javaMajor -lt 21) {
    throw "Hive requires Java 21+ (found major version $javaMajor at $javaExe). Install Eclipse Temurin JDK 21."
}

$javaw = Join-Path (Split-Path -Parent $javaExe) "javaw.exe"
if (-not (Test-Path $javaw)) {
    $cmdJavaw = Get-Command javaw.exe -ErrorAction SilentlyContinue
    if ($null -ne $cmdJavaw) {
        $javaw = $cmdJavaw.Source
    } else {
        throw "javaw.exe not found alongside $javaExe; ensure Java 21+ JDK/JRE is installed."
    }
}

if (-not (Test-Path $jarPath)) {
    Write-Host "==> Building Hive JAR via Maven..." -ForegroundColor Cyan
    mvn -f (Join-Path $repoRoot "pom.xml") -q package -DskipTests
    if ($LASTEXITCODE -ne 0) {
        throw "Maven build failed with exit code $LASTEXITCODE."
    }
}

$iconFile = Join-Path $repoRoot "src\main\resources\assets\hive.ico"
$iconLoc = if (Test-Path $iconFile) { "$iconFile,0" } else { "$env:SystemRoot\System32\imageres.dll,109" }

$wsh = New-Object -ComObject WScript.Shell

function New-HiveShortcut {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [string]$Path,
        [string]$Arguments,
        [string]$Description
    )
    if ($PSCmdlet.ShouldProcess($Path, "Create Hive shortcut")) {
        $lnk = $wsh.CreateShortcut($Path)
        $lnk.TargetPath = $javaw
        $lnk.Arguments = $Arguments
        $lnk.WorkingDirectory = $repoRoot
        $lnk.Description = $Description
        $lnk.IconLocation = $iconLoc
        $lnk.WindowStyle = 7
        $lnk.Save()
        Write-Host "    Created: $Path" -ForegroundColor Green
    }
}

$desktopLnk = Join-Path ([Environment]::GetFolderPath("Desktop")) "Hive.lnk"
$startMenuLnk = Join-Path "$env:APPDATA\Microsoft\Windows\Start Menu\Programs" "Hive.lnk"
$startupLnk = Join-Path "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup" "Hive-Daemon.lnk"
$taskName = "Hive-Windows-Host"

Write-Host "==> Creating clickable Hive app shortcuts..." -ForegroundColor Cyan
New-HiveShortcut -Path $desktopLnk -Arguments "-jar `"$jarPath`" app" -Description "Hive - Unified Windows + macOS Control App"
New-HiveShortcut -Path $startMenuLnk -Arguments "-jar `"$jarPath`" app" -Description "Hive - Unified Windows + macOS Control App"

if (-not $NoAutoStart) {
    Write-Host "==> Registering user-level logon & SSH remote-boot task '$taskName'..." -ForegroundColor Cyan
    try {
        $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        $action = New-ScheduledTaskAction -Execute $javaw -Argument "-jar `"$jarPath`" host --no-browser" -WorkingDirectory $repoRoot
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $currentUser
        $principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Limited
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0) -MultipleInstances IgnoreNew
        Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
        if (Test-Path $startupLnk) {
            Remove-Item -Force $startupLnk
        }
        Write-Host "    Registered scheduled task '$taskName' (aligned with macOS SSH remote boot)." -ForegroundColor Green
    } catch {
        Write-Warning "Could not register scheduled task '$taskName' ($($_.Exception.Message)); falling back to Startup shortcut."
        New-HiveShortcut -Path $startupLnk -Arguments "-jar `"$jarPath`" host --no-browser" -Description "Hive Background Host Daemon"
    }
} else {
    $existingTask = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($null -ne $existingTask) {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    }
    if (Test-Path $startupLnk) {
        Remove-Item -Force $startupLnk
    }
}

# Notify Windows Explorer to refresh desktop/shell shortcut icons immediately
try {
    Add-Type -Namespace HiveWin32 -Name ShellNotify -MemberDefinition '[System.Runtime.InteropServices.DllImport("shell32.dll")] public static extern void SHChangeNotify(int wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);' -ErrorAction SilentlyContinue
    [HiveWin32.ShellNotify]::SHChangeNotify(0x08000000, 0x0000, [IntPtr]::Zero, [IntPtr]::Zero)
} catch {
    Write-Verbose "Explorer shell notification skipped: $($_.Exception.Message)"
}

Write-Host ""
Write-Host "Done! Double-click 'Hive' on your Desktop (or search 'Hive' in Start Menu)." -ForegroundColor Green
