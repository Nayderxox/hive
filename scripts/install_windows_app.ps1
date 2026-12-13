<#
.SYNOPSIS
  Install clickable Windows OnePC Desktop/Start Menu app shortcuts and silent login auto-start (zero Admin/UAC needed).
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

Write-Host "==> Installing OnePC Python package (editable)..." -ForegroundColor Cyan
py -3 -m pip install --quiet -e $repoRoot

$pyw = if (Test-Path "C:\Windows\pyw.exe") { "C:\Windows\pyw.exe" } else { (Get-Command pyw.exe -ErrorAction SilentlyContinue).Source }
if (-not $pyw) {
    throw "pyw.exe not found; ensure Python 3.9+ for Windows is installed."
}

$iconFile = Join-Path $repoRoot "onepc\assets\onepc.ico"
$iconLoc = if (Test-Path $iconFile) { "$iconFile,0" } else { "$env:SystemRoot\System32\imageres.dll,109" }

$wsh = New-Object -ComObject WScript.Shell

function New-OnePCShortcut([string]$Path, [string]$Arguments, [string]$Description) {
    $lnk = $wsh.CreateShortcut($Path)
    $lnk.TargetPath = $pyw
    $lnk.Arguments = $Arguments
    $lnk.WorkingDirectory = $repoRoot
    $lnk.Description = $Description
    $lnk.IconLocation = $iconLoc
    $lnk.WindowStyle = 7
    $lnk.Save()
    Write-Host "    Created: $Path" -ForegroundColor Green
}

$desktopLnk = Join-Path ([Environment]::GetFolderPath("Desktop")) "OnePC.lnk"
$startMenuLnk = Join-Path "$env:APPDATA\Microsoft\Windows\Start Menu\Programs" "OnePC.lnk"
$startupLnk = Join-Path "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup" "OnePC-Daemon.lnk"

Write-Host "==> Creating clickable OnePC app shortcuts..." -ForegroundColor Cyan
New-OnePCShortcut -Path $desktopLnk -Arguments "-3 -m onepc app" -Description "OnePC — Unified Windows + macOS Control App"
New-OnePCShortcut -Path $startMenuLnk -Arguments "-3 -m onepc app" -Description "OnePC — Unified Windows + macOS Control App"

if (-not $NoAutoStart) {
    Write-Host "==> Enabling silent login auto-start daemon..." -ForegroundColor Cyan
    New-OnePCShortcut -Path $startupLnk -Arguments "-3 -m onepc host --no-browser" -Description "OnePC Background Host Daemon"
} elseif (Test-Path $startupLnk) {
    Remove-Item -Force $startupLnk
}

# Notify Windows Explorer to refresh desktop/shell shortcut icons immediately
try {
    Add-Type -Namespace OnePCWin32 -Name ShellNotify -MemberDefinition '[System.Runtime.InteropServices.DllImport("shell32.dll")] public static extern void SHChangeNotify(int wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);' -ErrorAction SilentlyContinue
    [OnePCWin32.ShellNotify]::SHChangeNotify(0x08000000, 0x0000, [IntPtr]::Zero, [IntPtr]::Zero)
} catch {}

Write-Host ""
Write-Host "Done! Double-click 'OnePC' on your Desktop (or search 'OnePC' in Start Menu)." -ForegroundColor Green
