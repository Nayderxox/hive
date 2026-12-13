"""Standalone desktop app launcher, single-instance runtime state, and trusted remote boot."""

from __future__ import annotations

import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path
from typing import Any

from .security import chmod_owner_only, validate_ip_address, validate_ssh_user, windows_no_window_kwargs


def runtime_state_path(config_path: Path) -> Path:
    return config_path.parent / "runtime.json"


def write_runtime_state(
    config_path: Path,
    *,
    role: str,
    port: int,
    session_token: str,
    csrf_token: str,
) -> Path:
    path = runtime_state_path(config_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    chmod_owner_only(path.parent, is_dir=True)
    payload = {
        "pid": os.getpid(),
        "role": role,
        "port": port,
        "session_token": session_token,
        "csrf_token": csrf_token,
        "updated_at": time.time(),
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    chmod_owner_only(path, is_dir=False)
    return path


def clear_runtime_state(config_path: Path) -> None:
    path = runtime_state_path(config_path)
    try:
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            if data.get("pid") == os.getpid():
                path.unlink(missing_ok=True)
    except (OSError, ValueError):
        pass


def read_live_host_runtime(config_path: Path) -> dict[str, Any] | None:
    """Return live dashboard runtime dict if a OnePC host daemon is already listening on 127.0.0.1."""
    path = runtime_state_path(config_path)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        port = int(data.get("port") or 0)
        if port < 1 or port > 65535 or data.get("role") != "host":
            return None
        with socket.create_connection(("127.0.0.1", port), timeout=0.6):
            return data
    except (OSError, ValueError, TypeError):
        return None


def find_app_mode_browser() -> str | None:
    """Locate Edge or Chrome to open OnePC as a standalone frameless desktop app window."""
    if platform.system() == "Windows":
        candidates = [
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        ]
        for raw in candidates:
            if Path(raw).is_file():
                return raw
        return shutil.which("msedge") or shutil.which("chrome")
    if platform.system() == "Darwin":
        for raw in (
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        ):
            if Path(raw).is_file():
                return raw
    return shutil.which("chromium") or shutil.which("google-chrome")


def open_desktop_app_window(auth_url: str) -> str:
    """Launch OnePC in standalone desktop app mode (no browser tabs or URL bar)."""
    browser = find_app_mode_browser()
    if browser:
        if platform.system() == "Windows":
            profile_dir = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "OnePC" / "app-profile"
        else:
            profile_dir = Path.home() / ".onepc" / "app-profile"
        profile_dir.mkdir(parents=True, exist_ok=True)
        cmd = [
            browser,
            f"--app={auth_url}",
            f"--user-data-dir={profile_dir}",
            "--window-size=1120,780",
            "--no-first-run",
            "--no-default-browser-check",
        ]
        creationflags = getattr(subprocess, "DETACHED_PROCESS", 0) if platform.system() == "Windows" else 0
        subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
        return "standalone-app"
    webbrowser.open(auth_url)
    return "browser-fallback"


def spawn_detached_host_daemon(config_path: Path | None = None) -> None:
    """Launch the OnePC host daemon silently in the background (windowless pyw.exe on Windows)."""
    if platform.system() == "Windows":
        pyw = Path(sys.executable).with_name("pyw.exe")
        pythonw = Path(sys.executable).with_name("pythonw.exe")
        if pyw.is_file():
            exe = str(pyw)
        elif pythonw.is_file():
            exe = str(pythonw)
        elif Path(r"C:\Windows\pyw.exe").is_file():
            exe = r"C:\Windows\pyw.exe"
        else:
            exe = sys.executable
        args = [exe, "-m", "onepc", "host", "--no-browser"]
        if exe.lower().endswith("pyw.exe"):
            args = [exe, "-3", "-m", "onepc", "host", "--no-browser"]
        if config_path:
            args += ["--config", str(config_path)]
        flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
        subprocess.Popen(
            args,
            cwd=str(Path(__file__).resolve().parent.parent),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=flags,
        )
    else:
        args = [sys.executable, "-m", "onepc", "host", "--no-browser"]
        if config_path:
            args += ["--config", str(config_path)]
        subprocess.Popen(
            args,
            cwd=str(Path(__file__).resolve().parent.parent),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )


def remote_boot_mac_satellite(peer_ip: str, ssh_user: str, mac_repo_dir: str = "") -> dict[str, Any]:
    """Remotely start/kickstart the paired macOS satellite & Longcable over hardened SSH."""
    safe_ip = validate_ip_address(peer_ip, lan_only=True)
    safe_user = validate_ssh_user(ssh_user)
    if mac_repo_dir and any(ch in mac_repo_dir for ch in ("\r", "\n", ";", "&", "|", "`", "$", "'", '"')):
        raise ValueError("Invalid mac_repo_dir path")

    fallback_dir = mac_repo_dir.strip()
    if fallback_dir:
        start_fallback = f'nohup python3 "{fallback_dir}/onepc.py" satellite >/dev/null 2>&1 </dev/null &'
    else:
        start_fallback = 'nohup python3 -m onepc satellite >/dev/null 2>&1 </dev/null &'

    remote_cmd = (
        'export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"; '
        'UID_NUM="$(id -u)"; '
        'PLIST="$HOME/Library/LaunchAgents/com.onepc.satellite.plist"; '
        'if [ -f "$PLIST" ]; then '
        '  launchctl bootstrap "gui/$UID_NUM" "$PLIST" 2>/dev/null || true; '
        '  launchctl kickstart "gui/$UID_NUM/com.onepc.satellite" 2>/dev/null || true; '
        'elif ! pgrep -f "onepc.*satellite" >/dev/null 2>&1; then '
        f'  {start_fallback} '
        'fi; '
        'if [ -d /Applications/Longcable.app ]; then open -g /Applications/Longcable.app 2>/dev/null || true; fi; '
        'echo REMOTE_BOOT_OK'
    )
    proc = subprocess.run(
        [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "ConnectTimeout=3",
            "--",
            f"{safe_user}@{safe_ip}",
            remote_cmd,
        ],
        capture_output=True,
        text=True,
        timeout=8,
        **windows_no_window_kwargs(),
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(f"SSH remote boot failed: {err or 'host unreachable'}")
    return {"booted": True, "remote": "macos-satellite"}


def remote_boot_windows_host(peer_ip: str, win_ssh_user: str) -> dict[str, Any]:
    """Optional macOS -> Windows trusted SSH wake if OpenSSH Server is enabled on Windows."""
    safe_ip = validate_ip_address(peer_ip, lan_only=True)
    safe_user = validate_ssh_user(win_ssh_user)
    proc = subprocess.run(
        [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "ConnectTimeout=3",
            "--",
            f"{safe_user}@{safe_ip}",
            "schtasks /Run /TN OnePC-Windows-Host",
        ],
        capture_output=True,
        text=True,
        timeout=8,
        **windows_no_window_kwargs(),
    )
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout).strip() or "Windows SSH wake failed")
    return {"booted": True, "remote": "windows-host"}


def trigger_local_host_api(runtime: dict[str, Any], route: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
    """Call an already-running local OnePC host daemon using its owner-only runtime tokens."""
    port = int(runtime["port"])
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{route}",
        data=json.dumps(body or {}).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {runtime['session_token']}",
            "X-OnePC-CSRF": str(runtime["csrf_token"]),
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=8) as resp:
        return json.loads(resp.read().decode("utf-8"))


def mac_notify(title: str, message: str) -> None:
    """Display a native macOS Notification Center banner (safe argv passing, no shell eval)."""
    if platform.system() != "Darwin":
        return
    safe_title = title.replace('"', "'").replace("\n", " ")[:80]
    safe_msg = message.replace('"', "'").replace("\n", " ")[:180]
    script = f'display notification "{safe_msg}" with title "{safe_title}"'
    try:
        subprocess.run(["osascript", "-e", script], capture_output=True, timeout=3)
    except (OSError, subprocess.SubprocessError):
        pass
