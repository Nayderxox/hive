"""Tool discovery, parsers, and sanitized config generators for underlying open-source drivers."""

from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .security import validate_ip_address, validate_node_name, validate_tcp_port, windows_no_window_kwargs


@dataclass
class UsbIpDevice:
    busid: str
    description: str
    vid_pid: str = ""
    attached_port: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "busid": self.busid,
            "description": self.description,
            "vid_pid": self.vid_pid,
            "attached_port": self.attached_port,
        }


def find_executable(candidates: list[str], extra_paths: list[str] | None = None) -> str | None:
    for name in candidates:
        found = shutil.which(name)
        if found:
            return found
    for raw in extra_paths or []:
        p = Path(os.path.expandvars(os.path.expanduser(raw)))
        if p.is_file():
            return str(p)
    return None


def find_usbip_exe() -> str | None:
    return find_executable(
        ["usbip", "usbip.exe"],
        [
            r"C:\Program Files\USBip\usbip.exe",
            r"C:\Program Files\usbip-win2\usbip.exe",
            r"C:\Program Files (x86)\USBip\usbip.exe",
        ],
    )


def find_micbridge_exe() -> str | None:
    if platform.system() == "Darwin":
        return find_executable(
            ["micbridge"],
            [
                "/Applications/MicBridge.app/Contents/MacOS/micbridge",
                "~/Applications/MicBridge.app/Contents/MacOS/micbridge",
                "/usr/local/bin/micbridge",
                "/opt/homebrew/bin/micbridge",
            ],
        )
    return find_executable(
        ["micbridge", "micbridge.exe"],
        [
            r"%LOCALAPPDATA%\Programs\micbridge\micbridge.exe",
            r"%LOCALAPPDATA%\micbridge\micbridge.exe",
            r"C:\Program Files\micbridge\micbridge.exe",
        ],
    )


def find_deskflow_core() -> str | None:
    if platform.system() == "Darwin":
        return find_executable(
            ["deskflow-core", "deskflow-client"],
            [
                "/Applications/Deskflow.app/Contents/MacOS/deskflow-core",
                "/Applications/Deskflow.app/Contents/MacOS/deskflow-client",
            ],
        )
    repo_root = Path(__file__).resolve().parent.parent
    local_bins = (
        sorted(str(p) for p in (repo_root / "bin" / "deskflow").rglob("deskflow-core.exe"))
        if (repo_root / "bin" / "deskflow").exists()
        else []
    )
    return find_executable(
        ["deskflow-core", "deskflow-core.exe", "deskflow-server.exe"],
        local_bins
        + [
            r"C:\Program Files\Deskflow\deskflow-core.exe",
            r"C:\Program Files\Deskflow\deskflow-server.exe",
        ],
    )


def find_moonlight_mac() -> str | None:
    return find_executable(
        ["moonlight", "Moonlight"],
        [
            "/Applications/Moonlight.app/Contents/MacOS/Moonlight",
            "~/Applications/Moonlight.app/Contents/MacOS/Moonlight",
        ],
    )


def find_longcable_mac() -> str | None:
    return find_executable(
        ["longcable-server", "longcable"],
        [
            "/Library/Application Support/Longcable/longcable-server",
            "/Applications/Longcable.app/Contents/MacOS/Longcable",
            "/usr/local/bin/longcable-server",
            "/opt/homebrew/bin/longcable-server",
            "~/.local/bin/longcable-server",
        ],
    )


def parse_usbip_list(output: str) -> list[UsbIpDevice]:
    """Parse `usbip list -r <host>` stdout (including multi-line usbip-win2 output)."""
    devices: list[UsbIpDevice] = []
    busid_re = re.compile(r"^\s*([0-9]+-[0-9]+(?:\.[0-9]+)*)\s*:\s*(.+)$")
    cont_re = re.compile(r"^\s+:\s*(.+)$")
    vidpid_re = re.compile(r"\(([0-9a-fA-F]{4}:[0-9a-fA-F]{4})\)")
    current: UsbIpDevice | None = None

    for line in output.splitlines():
        m = busid_re.match(line)
        if m:
            busid = m.group(1).strip()
            rest = m.group(2).strip()
            if " : /sys/" in rest:
                rest = rest.split(" : /sys/", 1)[0].strip()
            vp = vidpid_re.search(rest)
            current = UsbIpDevice(
                busid=busid,
                description=rest[:256],
                vid_pid=vp.group(1).lower() if vp else "",
            )
            devices.append(current)
            continue

        cm = cont_re.match(line)
        if cm and current is not None:
            detail = cm.group(1).strip()
            if detail and not detail.startswith(("(Defined at", "/sys/")):
                if detail not in current.description and len(current.description) < 384:
                    current.description = f"{current.description} | {detail}"
    return devices


def parse_usbip_ports(output: str) -> dict[str, int]:
    """Parse `usbip port` stdout and map busid -> attached virtual port number."""
    attached: dict[str, int] = {}
    current_port: int | None = None
    port_re = re.compile(r"Port\s+(\d+)\s*:", re.IGNORECASE)
    busid_re = re.compile(r"->\s*usbip://[^/]+/([0-9]+-[0-9]+(?:\.[0-9]+)*)")
    alt_busid_re = re.compile(r"busid\s+([0-9]+-[0-9]+(?:\.[0-9]+)*)", re.IGNORECASE)

    for line in output.splitlines():
        pm = port_re.search(line)
        if pm:
            current_port = int(pm.group(1))
            continue
        if current_port is None:
            continue
        bm = busid_re.search(line) or alt_busid_re.search(line)
        if bm:
            attached[bm.group(1)] = current_port
    return attached


def pick_mic_device(devices: list[UsbIpDevice], keywords: list[str]) -> UsbIpDevice | None:
    lowered = [k.lower() for k in keywords]
    for kw in lowered:
        for dev in devices:
            if kw in dev.description.lower():
                return dev
    return None


def generate_deskflow_conf(host_name: str, mac_name: str, mac_edge: str = "left") -> str:
    """Generate Deskflow v1.27+ server layout file (strictly validated against INI injection)."""
    safe_host = validate_node_name(host_name)
    safe_mac = validate_node_name(mac_name)
    opposite = {
        "left": "right",
        "right": "left",
        "up": "down",
        "down": "up",
        "top": "down",
        "bottom": "up",
    }
    edge = mac_edge.lower().strip()
    if edge == "top":
        edge = "up"
    elif edge == "bottom":
        edge = "down"
    if edge not in {"left", "right", "up", "down"}:
        edge = "left"
    back = opposite[edge]
    return (
        "section: links\n"
        f"\t{safe_host}:\n"
        f"\t\t{edge} = {safe_mac}\n"
        f"\t{safe_mac}:\n"
        f"\t\t{back} = {safe_host}\n"
        "end\n\n"
        "section: options\n"
        "\trelativeMouseMoves = false\n"
        "\tclipboardSharing = true\n"
        "end\n"
    )


def generate_deskflow_server_settings(
    host_name: str,
    mac_name: str,
    layout_conf_path: str,
    port: int = 24800,
    tls_enabled: bool = False,
    bind_interface: str = "127.0.0.1",
) -> str:
    """Generate Deskflow 1.27+ Qt INI settings file for `deskflow-core server -s`.

    Defaults to binding strictly on 127.0.0.1 when paired with the SSH tunnel so port 24800
    is never exposed to untrusted LAN peers.
    """
    safe_host = validate_node_name(host_name)
    safe_mac = validate_node_name(mac_name)
    safe_port = validate_tcp_port(port)
    safe_iface = validate_ip_address(bind_interface)
    safe_path = layout_conf_path.replace("\\", "/")
    if any(ch in safe_path for ch in ("\r", "\n")):
        raise ValueError("Invalid layout path")
    tls = "true" if tls_enabled else "false"
    return (
        "[core]\n"
        f"computerName={safe_host}\n"
        f"port={safe_port}\n"
        f"interface={safe_iface}\n"
        "preventSleep=false\n\n"
        "[security]\n"
        f"tlsEnabled={tls}\n"
        "checkPeerFingerprints=false\n\n"
        "[server]\n"
        "externalConfig=true\n"
        f"externalConfigFile={safe_path}\n"
        "enableClipboard=true\n\n"
        f"[computer_{safe_host}]\n"
        f"name={safe_host}\n\n"
        f"[computer_{safe_mac}]\n"
        f"name={safe_mac}\n"
    )


def generate_deskflow_client_settings(
    mac_name: str,
    server_ip: str,
    port: int = 24800,
    tls_enabled: bool = False,
) -> str:
    """Generate Deskflow 1.27+ Qt INI settings file for `deskflow-core client -s`."""
    safe_mac = validate_node_name(mac_name)
    safe_ip = validate_ip_address(server_ip)
    safe_port = validate_tcp_port(port)
    tls = "true" if tls_enabled else "false"
    return (
        "[core]\n"
        f"computerName={safe_mac}\n"
        f"screenName={safe_mac}\n"
        f"port={safe_port}\n"
        "preventSleep=false\n\n"
        "[security]\n"
        f"tlsEnabled={tls}\n"
        "checkPeerFingerprints=false\n\n"
        "[client]\n"
        f"remoteHost={safe_ip}\n"
        "languageSync=false\n"
    )


def check_windows_service(names: list[str]) -> dict[str, Any]:
    """Query Windows service status via sc.exe (read-only, fast)."""
    if platform.system() != "Windows":
        return {"installed": False, "running": False, "service_name": None}
    for svc in names:
        proc = subprocess.run(
            ["sc", "query", svc],
            capture_output=True,
            text=True,
            timeout=3,
            **windows_no_window_kwargs(),
        )
        if proc.returncode == 0:
            running = "RUNNING" in proc.stdout.upper()
            return {"installed": True, "running": running, "service_name": svc}
    return {"installed": False, "running": False, "service_name": None}


def list_windows_audio_devices() -> list[str]:
    if platform.system() != "Windows":
        return []
    proc = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            "Get-CimInstance Win32_SoundDevice | Select-Object -ExpandProperty Name",
        ],
        capture_output=True,
        text=True,
        timeout=5,
        **windows_no_window_kwargs(),
    )
    if proc.returncode != 0:
        return []
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]
