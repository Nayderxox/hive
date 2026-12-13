<#
.SYNOPSIS
  Install clickable Windows Hive Desktop/Start Menu app shortcuts and silent login auto-start (zero Admin/UAC needed).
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

if (-not (Test-Path $jarPath)) {
    Write-Host "==> Building Hive JAR via Maven..." -ForegroundColor Cyan
    mvn -f (Join-Path $repoRoot "pom.xml") -q package -DskipTests
    if ($LASTEXITCODE -ne 0) {
        throw "Maven build failed with exit code $LASTEXITCODE."
    }
}

$javaw = $null
if ($env:JAVA_HOME -and (Test-Path (Join-Path $env:JAVA_HOME "bin\javaw.exe"))) {
    $javaw = Join-Path $env:JAVA_HOME "bin\javaw.exe"
}
if (-not $javaw) {
    $cmd = Get-Command javaw.exe -ErrorAction SilentlyContinue
    if ($cmd) { $javaw = $cmd.Source }
}
if (-not $javaw) {
    $javaCmd = Get-Command java.exe -ErrorAction SilentlyContinue
    if ($javaCmd) {
        $cand = Join-Path (Split-Path -Parent $javaCmd.Source) "javaw.exe"
        if (Test-Path $cand) { $javaw = $cand }
    }
}
if (-not $javaw) {
    throw "javaw.exe not found; ensure Java 21+ (JDK/JRE) is installed and on PATH."
}

$iconFile = Join-Path $repoRoot "src\main\resources\assets\hive.ico"
$iconLoc = if (Test-Path $iconFile) { "$iconFile,0" } else { "$env:SystemRoot\System32\imageres.dll,109" }

$wsh = New-Object -ComObject WScript.Shell

function New-HiveShortcut([string]$Path, [string]$Arguments, [string]$Description) {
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

$desktopLnk = Join-Path ([Environment]::GetFolderPath("Desktop")) "Hive.lnk"
$startMenuLnk = Join-Path "$env:APPDATA\Microsoft\Windows\Start Menu\Programs" "Hive.lnk"
$startupLnk = Join-Path "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup" "Hive-Daemon.lnk"

Write-Host "==> Creating clickable Hive app shortcuts..." -ForegroundColor Cyan
New-HiveShortcut -Path $desktopLnk -Arguments "-Djava.awt.headless=true -jar `"$jarPath`" app" -Description "Hive — Unified Windows + macOS Control App"
New-HiveShortcut -Path $startMenuLnk -Arguments "-Djava.awt.headless=true -jar `"$jarPath`" app" -Description "Hive — Unified Windows + macOS Control App"

if (-not $NoAutoStart) {
    Write-Host "==> Enabling silent login auto-start daemon..." -ForegroundColor Cyan
    New-HiveShortcut -Path $startupLnk -Arguments "-Djava.awt.headless=true -jar `"$jarPath`" host --no-browser" -Description "Hive Background Host Daemon"
} elseif (Test-Path $startupLnk) {
    Remove-Item -Force $startupLnk
}

# Notify Windows Explorer to refresh desktop/shell shortcut icons immediately
try {
    Add-Type -Namespace HiveWin32 -Name ShellNotify -MemberDefinition '[System.Runtime.InteropServices.DllImport("shell32.dll")] public static extern void SHChangeNotify(int wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);' -ErrorAction SilentlyContinue
    [HiveWin32.ShellNotify]::SHChangeNotify(0x08000000, 0x0000, [IntPtr]::Zero, [IntPtr]::Zero)
} catch {}

Write-Host ""
Write-Host "Done! Double-click 'Hive' on your Desktop (or search 'Hive' in Start Menu)." -ForegroundColor Green
