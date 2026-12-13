"""Windows 11 primary host daemon for OnePC (hardened & fail-closed)."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import platform
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import OnePCConfig, default_config_path
from .drivers import (
    UsbIpDevice,
    check_windows_service,
    find_deskflow_core,
    find_micbridge_exe,
    find_usbip_exe,
    generate_deskflow_conf,
    generate_deskflow_server_settings,
    parse_usbip_list,
    parse_usbip_ports,
    pick_mic_device,
)
from .launcher import remote_boot_mac_satellite
from .protocol import (
    BenchServer,
    DiscoveryBeacon,
    RpcServer,
    get_primary_lan_ip,
    rpc_call,
    run_lan_benchmark,
)
from .security import (
    MAX_CLIPBOARD_BYTES,
    MAX_FILE_B64_CHARS,
    MAX_FILE_BYTES,
    open_bounded_log,
    safe_inbox_path,
    sanitize_node_name,
    validate_busid,
    validate_cli_label,
    validate_ip_address,
    validate_ssh_user,
    validate_usb_port,
    windows_no_window_kwargs,
)


def _read_windows_clipboard_native() -> str | None:
    """Zero-subprocess Win32 Unicode clipboard read (fast and never flashes a console)."""
    try:
        user32 = ctypes.windll.user32  # type: ignore[attr-defined]
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        user32.OpenClipboard.argtypes = [ctypes.c_void_p]
        user32.OpenClipboard.restype = ctypes.c_bool
        user32.IsClipboardFormatAvailable.argtypes = [ctypes.c_uint]
        user32.IsClipboardFormatAvailable.restype = ctypes.c_bool
        user32.GetClipboardData.argtypes = [ctypes.c_uint]
        user32.GetClipboardData.restype = ctypes.c_void_p
        user32.CloseClipboard.argtypes = []
        user32.CloseClipboard.restype = ctypes.c_bool
        kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
        kernel32.GlobalLock.restype = ctypes.c_void_p
        kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
        kernel32.GlobalUnlock.restype = ctypes.c_bool

        cf_unicodetext = 13
        if not user32.OpenClipboard(None):
            return None
        try:
            if not user32.IsClipboardFormatAvailable(cf_unicodetext):
                return ""
            handle = user32.GetClipboardData(cf_unicodetext)
            if not handle:
                return ""
            ptr = kernel32.GlobalLock(handle)
            if not ptr:
                return ""
            try:
                return ctypes.wstring_at(ptr)
            finally:
                kernel32.GlobalUnlock(handle)
        finally:
            user32.CloseClipboard()
    except (AttributeError, OSError, ValueError):
        return None


def read_windows_clipboard() -> str:
    if platform.system() != "Windows":
        return ""
    native = _read_windows_clipboard_native()
    if native is not None:
        return native
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", "Get-Clipboard -Raw"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=3,
        **windows_no_window_kwargs(),
    )
    return proc.stdout if proc.returncode == 0 else ""


def write_windows_clipboard(text: str) -> None:
    if platform.system() != "Windows":
        return
    subprocess.run(
        ["powershell", "-NoProfile", "-Command", "Set-Clipboard -Value ([Console]::In.ReadToEnd())"],
        input=text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=3,
        **windows_no_window_kwargs(),
    )


def _mask_token(token: str) -> str:
    if len(token) <= 8:
        return "****"
    return f"{token[:4]}...{token[-4:]}"


@dataclass
class PeerState:
    node_name: str = ""
    ip: str = ""
    rpc_port: int = 47821
    bench_port: int = 47823
    last_seen: float = 0.0
    satellite_info: dict[str, Any] = field(default_factory=dict)

    @property
    def online(self) -> bool:
        return bool(self.ip) and (time.time() - self.last_seen) < 12.0


class OnePCHost:
    """Orchestrates Windows (default primary) + macOS (satellite) as one unified PC."""

    def __init__(self, config: OnePCConfig, config_path: Path | None = None) -> None:
        self.config = config
        self.config.role = "host"
        self.config_path = config_path or default_config_path()

        self._lock = threading.RLock()
        self._stop = threading.Event()
        self.peer = PeerState(ip=config.peer_ip)

        self._micbridge_proc: subprocess.Popen[bytes] | None = None
        self._deskflow_proc: subprocess.Popen[bytes] | None = None
        self._kvm_tunnel_proc: subprocess.Popen[bytes] | None = None
        self._workspace_mode: str = "standalone"  # "standalone" | "extend" | "kvm"
        self._mic_active = False
        self._last_benchmark: dict[str, Any] | None = None
        self._last_win_clip_sha: str = ""
        self._last_mac_clip_sha: str = ""
        self._trusted_connected_once: bool = False
        self._shutdown_callback: Any = None
        self._logs: list[str] = []

        self._beacon: DiscoveryBeacon | None = None
        self._rpc: RpcServer | None = None
        self._bench: BenchServer | None = None

    def log(self, message: str) -> None:
        stamp = time.strftime("%H:%M:%S")
        line = f"[{stamp}] {message}"
        with self._lock:
            self._logs.append(line)
            if len(self._logs) > 80:
                self._logs = self._logs[-80:]

    def _open_child_log(self, name: str) -> Any:
        return open_bounded_log(self.config_path.parent / "logs", name)

    def start(self) -> None:
        self._bench = BenchServer("0.0.0.0", self.config.bench_port, self.config.pair_token)
        self._bench.start()

        self._rpc = RpcServer("0.0.0.0", self.config.rpc_port, self.config.pair_token, self._handle_rpc)
        self._rpc.start()

        if self.config.enable_udp_discovery:
            self._beacon = DiscoveryBeacon(
                port=self.config.discovery_port,
                role="host",
                node_name=self.config.node_name,
                token=self.config.pair_token,
                rpc_port=self.config.rpc_port,
                bench_port=self.config.bench_port,
                on_peer=self._on_peer_discovered,
            )
            self._beacon.start()

        threading.Thread(target=self._supervisor_loop, daemon=True, name="onepc-supervisor").start()
        self.log(f"Host started (ONEPC_V3 ChaCha20-Poly1305 RPC:{self.config.rpc_port})")
        if self.config.trusted_auto_boot and self.config.peer_ip and self.config.mac_ssh_user:
            threading.Thread(target=self._auto_boot_peer_async, daemon=True, name="onepc-autoboot").start()

    def _auto_boot_peer_async(self) -> None:
        self._poll_satellite_info()
        if not self.peer.online:
            try:
                self.boot_paired_peer()
            except (OSError, RuntimeError, ValueError) as exc:
                self.log(f"Auto-boot notice: {exc}")

    def boot_paired_peer(self) -> dict[str, Any]:
        """Boot/wake the paired macOS satellite over hardened SSH and wait briefly for handshake."""
        target_ip = self._target_peer_ip()
        if not self.config.mac_ssh_user.strip():
            raise RuntimeError("Set your macOS SSH username first to enable trusted remote boot.")
        res = remote_boot_mac_satellite(target_ip, self.config.mac_ssh_user, self.config.mac_repo_dir)
        self.log("Triggered paired macOS satellite boot via SSH")
        for _ in range(10):
            self._poll_satellite_info()
            if self.peer.online:
                self._run_trusted_auto_connect()
                break
            time.sleep(0.5)
        return {**res, "peer_online": self.peer.online}

    def _run_trusted_auto_connect(self) -> None:
        """Automatically connect Mic and/or KVM after an authenticated ONEPC_V3 handshake."""
        with self._lock:
            if self._trusted_connected_once or not self.peer.online:
                return
            self._trusted_connected_once = True

        if self.config.trusted_auto_connect_mic and not self._mic_active:
            try:
                self.connect_mic()
            except (OSError, RuntimeError, ValueError, PermissionError) as exc:
                self.log(f"Trusted auto-connect mic notice: {exc}")

        if self.config.trusted_auto_connect_kvm and self._workspace_mode != "kvm":
            try:
                self.set_workspace_mode("kvm")
            except (OSError, RuntimeError, ValueError, PermissionError) as exc:
                self.log(f"Trusted auto-connect KVM notice: {exc}")

    def stop(self) -> None:
        self._stop.set()
        for fn in (self.disconnect_mic, lambda: self.set_workspace_mode("standalone")):
            try:
                fn()
            except (OSError, RuntimeError, ValueError):
                pass
        if self._beacon:
            self._beacon.stop()
        if self._rpc:
            self._rpc.stop()
        if self._bench:
            self._bench.stop()

    def _on_peer_discovered(self, msg: dict[str, Any], source_ip: str) -> None:
        if msg.get("role") != "satellite":
            return
        try:
            safe_ip = validate_ip_address(source_ip, lan_only=True)
        except ValueError:
            return
        safe_name = sanitize_node_name(str(msg.get("node_name") or "MacBook"), fallback="MacBook")
        with self._lock:
            is_new = self.peer.ip != safe_ip or not self.peer.online
            self.peer.ip = safe_ip
            self.peer.node_name = safe_name
            self.peer.rpc_port = int(msg.get("rpc_port") or self.config.rpc_port)
            self.peer.bench_port = int(msg.get("bench_port") or self.config.bench_port)
            self.peer.last_seen = time.time()
        if is_new:
            self.log(f"Authenticated satellite '{self.peer.node_name}' discovered")
            self._poll_satellite_info()
            threading.Thread(target=self._run_trusted_auto_connect, daemon=True).start()

    def _handle_rpc(self, method: str, params: dict[str, Any], peer_ip: str) -> dict[str, Any]:
        if method == "hello":
            safe_ip = validate_ip_address(peer_ip, lan_only=True)
            safe_name = sanitize_node_name(
                str(params.get("node_name") or self.peer.node_name or "MacBook"),
                fallback="MacBook",
            )
            with self._lock:
                was_offline = not self.peer.online
                self.peer.ip = safe_ip
                self.peer.node_name = safe_name
                self.peer.rpc_port = int(params.get("rpc_port") or self.config.rpc_port)
                self.peer.bench_port = int(params.get("bench_port") or self.config.bench_port)
                self.peer.last_seen = time.time()
                if "info" in params and isinstance(params["info"], dict):
                    self.peer.satellite_info = params["info"]
            if was_offline:
                self.log(f"Authenticated handshake from '{safe_name}'")
                threading.Thread(target=self._run_trusted_auto_connect, daemon=True).start()
            return {"role": "host", "node_name": self.config.node_name}
        if method == "status":
            return self.get_status()
        if method == "file_receive":
            return self._receive_file_from_peer(params)
        raise ValueError(f"Unknown host RPC method: {method}")

    def _target_peer_ip(self) -> str:
        raw = self.peer.ip or self.config.peer_ip
        if not raw:
            raise RuntimeError("macOS satellite not discovered yet. Start satellite on macOS or set Peer IP.")
        return validate_ip_address(raw, lan_only=True)

    def _call_satellite(self, method: str, params: dict[str, Any] | None = None, timeout: float = 8.0) -> dict[str, Any]:
        target_ip = self._target_peer_ip()
        sender_id = self._rpc.instance_id if self._rpc else None
        resp = rpc_call(
            target_ip,
            self.peer.rpc_port,
            self.config.pair_token,
            method,
            params or {},
            timeout=timeout,
            sender_id=sender_id,
        )
        if not resp.get("ok"):
            raise RuntimeError(resp.get("error") or "Satellite RPC failed")
        return resp.get("result") or {}

    def _poll_satellite_info(self) -> None:
        try:
            info = self._call_satellite("status", timeout=3.0)
            with self._lock:
                self.peer.satellite_info = info
                if info.get("node_name"):
                    self.peer.node_name = sanitize_node_name(str(info["node_name"]), fallback="MacBook")
                self.peer.last_seen = time.time()
        except (OSError, RuntimeError, ValueError, PermissionError, TimeoutError):
            pass

    def _sync_awake_guard(self) -> None:
        """Keep macOS awake via caffeinate whenever Mic or Extended Screen is active."""
        if not self.config.keep_mac_awake or not (self.peer.ip or self.config.peer_ip):
            return
        should_stay_awake = self._mic_active or (self._workspace_mode == "extend")
        try:
            self._call_satellite("awake_set", {"enabled": should_stay_awake}, timeout=3.0)
        except (OSError, RuntimeError, ValueError, PermissionError, TimeoutError):
            pass

    def _supervisor_loop(self) -> None:
        while not self._stop.is_set():
            if self.peer.ip or self.config.peer_ip:
                was_online = self.peer.online
                self._poll_satellite_info()
                if not was_online and self.peer.online:
                    self._trusted_connected_once = False
                    self._run_trusted_auto_connect()
                elif not self.peer.online:
                    self._trusted_connected_once = False
                if self.config.auto_attach_mic and self._mic_active and self.config.mic_backend == "longcable":
                    try:
                        self._ensure_longcable_mic_attached()
                    except (OSError, RuntimeError, ValueError):
                        pass
                if self.config.clipboard_auto_sync and self.peer.online:
                    self._tick_clipboard_sync()
            self._stop.wait(4.0)

    # --- Module 1: Mic & USB Peripherals ---

    def list_remote_usb_devices(self) -> list[UsbIpDevice]:
        usbip = find_usbip_exe()
        raw_ip = self.peer.ip or self.config.peer_ip
        if not usbip or not raw_ip:
            return []
        target_ip = validate_ip_address(raw_ip, lan_only=True)
        list_proc = subprocess.run(
            [usbip, "list", "-r", target_ip],
            capture_output=True,
            text=True,
            timeout=5,
            **windows_no_window_kwargs(),
        )
        devices = parse_usbip_list(list_proc.stdout + "\n" + list_proc.stderr)
        port_proc = subprocess.run(
            [usbip, "port"],
            capture_output=True,
            text=True,
            timeout=5,
            **windows_no_window_kwargs(),
        )
        attached = parse_usbip_ports(port_proc.stdout)
        for dev in devices:
            dev.attached_port = attached.get(dev.busid)
        return devices

    def attach_usb_device(self, busid: str) -> dict[str, Any]:
        safe_busid = validate_busid(busid)
        usbip = find_usbip_exe()
        if not usbip:
            raise RuntimeError("usbip.exe not found. Run scripts/setup_windows.ps1 -MicOnly first.")
        target_ip = self._target_peer_ip()
        proc = subprocess.run(
            [usbip, "attach", "-r", target_ip, "-b", safe_busid],
            capture_output=True,
            text=True,
            timeout=8,
            **windows_no_window_kwargs(),
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()
            raise RuntimeError(f"usbip attach failed: {err}")
        self.log(f"Attached remote USB device {safe_busid}")
        return {"attached": safe_busid, "output": proc.stdout.strip()}

    def detach_usb_port(self, port: int) -> dict[str, Any]:
        safe_port = validate_usb_port(port)
        usbip = find_usbip_exe()
        if not usbip:
            raise RuntimeError("usbip.exe not found.")
        proc = subprocess.run(
            [usbip, "detach", "-p", str(safe_port)],
            capture_output=True,
            text=True,
            timeout=5,
            **windows_no_window_kwargs(),
        )
        if proc.returncode != 0:
            raise RuntimeError((proc.stderr or proc.stdout).strip() or "usbip detach failed")
        self.log(f"Detached USB/IP port {safe_port}")
        return {"detached_port": safe_port}

    def _ensure_longcable_mic_attached(self) -> dict[str, Any]:
        devices = self.list_remote_usb_devices()
        mic = pick_mic_device(devices, self.config.mic_match_keywords)
        if not mic:
            return {"status": "waiting_for_longcable_mic", "devices_found": len(devices)}
        if mic.attached_port is not None:
            return {"status": "already_attached", "busid": mic.busid, "port": mic.attached_port}
        return self.attach_usb_device(mic.busid)

    def connect_mic(self) -> dict[str, Any]:
        backend = self.config.mic_backend
        if backend == "longcable":
            try:
                self._call_satellite("mic_start", {"backend": "longcable"})
            except (OSError, RuntimeError, ValueError, PermissionError) as exc:
                self.log(f"Satellite mic_start notice: {exc}")
            time.sleep(0.5)
            res = self._ensure_longcable_mic_attached()
            self._mic_active = True
            self._sync_awake_guard()
            self.log(f"Mic connect (longcable): {res.get('status') or res.get('attached')}")
            return {"backend": "longcable", **res}

        if backend == "micbridge":
            exe = find_micbridge_exe()
            if not exe:
                raise RuntimeError("micbridge.exe not found. Install dieterpl/micbridge or use longcable.")
            win_dev = validate_cli_label(self.config.micbridge_win_device, "micbridge_win_device")
            mac_dev = validate_cli_label(self.config.micbridge_mac_device, "micbridge_mac_device", allow_empty=True)
            self.disconnect_mic()
            cmd = [exe, "recv", "--device", win_dev]
            with self._open_child_log("micbridge-host") as log_fp:
                self._micbridge_proc = subprocess.Popen(
                    cmd, stdout=log_fp, stderr=subprocess.STDOUT, **windows_no_window_kwargs()
                )
            sat_res = self._call_satellite(
                "mic_start",
                {
                    "backend": "micbridge",
                    "device": mac_dev,
                },
            )
            self._mic_active = True
            self._sync_awake_guard()
            self.log(f"Mic connect (micbridge -> {win_dev})")
            return {"backend": "micbridge", "satellite": sat_res}

        raise ValueError(f"Unsupported mic_backend: {backend}")

    def reconnect_mic(self) -> dict[str, Any]:
        """Clean detach + re-attach cycle to recover from Longcable post-sleep silence."""
        self.log("Reconnecting macOS mic...")
        self.disconnect_mic()
        time.sleep(0.6)
        return self.connect_mic()

    def disconnect_mic(self) -> dict[str, Any]:
        self._mic_active = False
        if self._micbridge_proc and self._micbridge_proc.poll() is None:
            self._micbridge_proc.terminate()
            try:
                self._micbridge_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._micbridge_proc.kill()
        self._micbridge_proc = None

        if self.config.mic_backend == "longcable":
            for dev in self.list_remote_usb_devices():
                if dev.attached_port is not None and pick_mic_device([dev], self.config.mic_match_keywords):
                    try:
                        self.detach_usb_port(dev.attached_port)
                    except (OSError, RuntimeError, ValueError):
                        pass
        try:
            if self.peer.ip or self.config.peer_ip:
                self._call_satellite("mic_stop", timeout=3.0)
        except (OSError, RuntimeError, ValueError, PermissionError, TimeoutError):
            pass
        self._sync_awake_guard()
        self.log("Mic bridge disconnected")
        return {"disconnected": True}

    # --- Unified Workspace Mode Switcher ---

    def set_workspace_mode(self, mode: str) -> dict[str, Any]:
        """Switch cleanly between 'extend' (Apollo+Moonlight), 'kvm' (Deskflow), and 'standalone'."""
        mode = mode.lower().strip()
        if mode not in {"standalone", "extend", "kvm"}:
            raise ValueError(f"Invalid workspace mode: {mode}")

        if mode == "standalone":
            self._stop_extended_screen_raw()
            self._stop_kvm_raw()
            self._workspace_mode = "standalone"
            self._sync_awake_guard()
            self.log("Workspace mode -> Standalone")
            return {"mode": "standalone"}

        if mode == "extend":
            self._stop_kvm_raw()
            res = self._start_extended_screen_raw()
            self._workspace_mode = "extend"
            self._sync_awake_guard()
            return {"mode": "extend", **res}

        self._stop_extended_screen_raw()
        res = self._start_kvm_raw()
        self._workspace_mode = "kvm"
        self._sync_awake_guard()
        return {"mode": "kvm", **res}

    def _start_extended_screen_raw(self) -> dict[str, Any]:
        apollo = check_windows_service(["Apollo", "ApolloService", "SunshineService"])
        if not apollo["installed"]:
            raise RuntimeError("Apollo service not installed on Windows. Run scripts/setup_windows.ps1 -Full.")
        if not apollo["running"] and apollo["service_name"]:
            subprocess.run(
                ["sc", "start", apollo["service_name"]],
                capture_output=True,
                text=True,
                timeout=5,
                **windows_no_window_kwargs(),
            )
        app_name = validate_cli_label(self.config.moonlight_app_name, "moonlight_app_name")
        res = self._call_satellite(
            "screen_start",
            {
                "app_name": app_name,
                "fps": max(15, min(int(self.config.moonlight_fps), 240)),
                "bitrate_kbps": max(1000, min(int(self.config.moonlight_bitrate_kbps), 150000)),
                "display_mode": self.config.moonlight_display_mode,
                "audio_on_mac": bool(self.config.moonlight_audio_on_mac),
            },
        )
        self.log(
            f"Workspace mode -> Extended Display (audio on {'Mac' if self.config.moonlight_audio_on_mac else 'Windows'})"
        )
        return {"apollo": apollo, "satellite": res}

    def _stop_extended_screen_raw(self) -> None:
        if self.peer.ip or self.config.peer_ip:
            try:
                self._call_satellite("screen_stop", timeout=3.0)
            except (OSError, RuntimeError, ValueError, PermissionError, TimeoutError):
                pass

    def _start_kvm_raw(self) -> dict[str, Any]:
        exe = find_deskflow_core()
        if not exe:
            raise RuntimeError("Deskflow not found on Windows. Run scripts/setup_windows.ps1 -Full.")
        self._stop_kvm_raw()

        target_ip = self._target_peer_ip()
        raw_mac_name = self.peer.node_name or (self.peer.satellite_info or {}).get("node_name") or "MacBook"
        mac_name = sanitize_node_name(str(raw_mac_name), fallback="MacBook")
        host_name = sanitize_node_name(self.config.node_name, fallback="Windows-PC")

        # FAIL CLOSED: never silently downgrade from encrypted SSH tunnel to plaintext 0.0.0.0!
        use_ssh = bool(self.config.deskflow_ssh_tunnel)
        if use_ssh:
            if not self.config.mac_ssh_user.strip():
                raise RuntimeError(
                    "Fail-closed: set your macOS SSH username before starting SSH-tunneled KVM "
                    "(prevents silent downgrade to unencrypted LAN)."
                )
            ssh_user = validate_ssh_user(self.config.mac_ssh_user)
            bind_iface = "127.0.0.1"
            tls_enabled = False  # Transport is encrypted end-to-end by Ed25519/ChaCha20 SSH tunnel
        else:
            if not self.config.deskflow_crypto:
                raise RuntimeError(
                    "Fail-closed: refusing plaintext KVM on LAN. Enable deskflow_ssh_tunnel or deskflow_crypto."
                )
            ssh_user = ""
            bind_iface = "0.0.0.0"
            tls_enabled = True

        layout_path = self.config_path.parent / "deskflow-layout.conf"
        settings_path = self.config_path.parent / "deskflow-host-settings.conf"
        layout_path.parent.mkdir(parents=True, exist_ok=True)
        layout_path.write_text(
            generate_deskflow_conf(host_name, mac_name, self.config.mac_screen_edge),
            encoding="utf-8",
        )
        settings_path.write_text(
            generate_deskflow_server_settings(
                host_name=host_name,
                mac_name=mac_name,
                layout_conf_path=str(layout_path),
                tls_enabled=tls_enabled,
                bind_interface=bind_iface,
            ),
            encoding="utf-8",
        )

        is_core = Path(exe).stem.lower() == "deskflow-core"
        cmd = (
            [exe, "server", "--new-instance", "-s", str(settings_path)]
            if is_core
            else [exe, "-f", "-c", str(layout_path)]
        )

        with self._open_child_log("deskflow-server") as log_fp:
            self._deskflow_proc = subprocess.Popen(
                cmd, stdout=log_fp, stderr=subprocess.STDOUT, **windows_no_window_kwargs()
            )
        time.sleep(0.7)

        if use_ssh:
            ssh_cmd = [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "ServerAliveInterval=15",
                "-o",
                "ExitOnForwardFailure=yes",
                "-N",
                "-R",
                "127.0.0.1:24800:127.0.0.1:24800",
                "--",
                f"{ssh_user}@{target_ip}",
            ]
            with self._open_child_log("deskflow-tunnel") as tun_log:
                self._kvm_tunnel_proc = subprocess.Popen(
                    ssh_cmd, stdout=tun_log, stderr=subprocess.STDOUT, **windows_no_window_kwargs()
                )
            time.sleep(1.0)
            if self._kvm_tunnel_proc.poll() is not None:
                self._stop_kvm_raw()
                raise RuntimeError(
                    "SSH tunnel for KVM failed to start (check mac_ssh_user, SSH key auth, and known_hosts)."
                )
            sat_target = "127.0.0.1"
        else:
            sat_target = ""  # Satellite uses authenticated peer_ip directly

        sat_res = self._call_satellite(
            "kvm_start",
            {
                "use_loopback": use_ssh,
                "mac_name": mac_name,
                "crypto": tls_enabled,
            },
        )
        self.log(
            f"Workspace mode -> Mouse & Keyboard KVM ('{mac_name}' on {self.config.mac_screen_edge}, "
            f"{'SSH tunnel 127.0.0.1' if use_ssh else 'TLS LAN'})"
        )
        return {
            "transport": "ssh-tunnel" if use_ssh else "tls-lan",
            "bind_interface": bind_iface,
            "sat_target": sat_target or "peer_ip",
            "satellite": sat_res,
        }

    def _stop_kvm_raw(self) -> None:
        for attr in ("_kvm_tunnel_proc", "_deskflow_proc"):
            proc = getattr(self, attr)
            if proc and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
            setattr(self, attr, None)
        if self.peer.ip or self.config.peer_ip:
            try:
                self._call_satellite("kvm_stop", timeout=3.0)
            except (OSError, RuntimeError, ValueError, PermissionError, TimeoutError):
                pass

    def start_extended_screen(self) -> dict[str, Any]:
        return self.set_workspace_mode("extend")

    def stop_extended_screen(self) -> dict[str, Any]:
        return self.set_workspace_mode("standalone")

    def start_kvm(self) -> dict[str, Any]:
        return self.set_workspace_mode("kvm")

    def stop_kvm(self) -> dict[str, Any]:
        return self.set_workspace_mode("standalone")

    # --- Internal Stuff Bridges: Encrypted Clipboard Sync & LAN File Drop ---

    def push_clipboard_to_mac(self, text: str | None = None) -> dict[str, Any]:
        payload = read_windows_clipboard() if text is None else str(text)
        raw = payload.encode("utf-8")
        if len(raw) > MAX_CLIPBOARD_BYTES:
            raise ValueError(f"Clipboard payload exceeds {MAX_CLIPBOARD_BYTES // (1024 * 1024)} MiB limit")
        digest = hashlib.sha256(raw).hexdigest() if raw else ""
        res = self._call_satellite("clipboard_set", {"text": payload, "strict": True})
        self._last_win_clip_sha = digest
        self._last_mac_clip_sha = digest
        self.log(f"Pushed encrypted clipboard to macOS ({len(payload)} chars)")
        return {"pushed_chars": len(payload), "satellite": res}

    def pull_clipboard_from_mac(self) -> dict[str, Any]:
        res = self._call_satellite("clipboard_get")
        if res.get("skipped"):
            raise ValueError(str(res.get("reason") or "Clipboard payload exceeds 2 MiB limit"))
        text = str(res.get("text") or "")
        raw = text.encode("utf-8")
        if len(raw) > MAX_CLIPBOARD_BYTES:
            raise ValueError(f"Clipboard payload exceeds {MAX_CLIPBOARD_BYTES // (1024 * 1024)} MiB limit")
        digest = str(res.get("sha256") or (hashlib.sha256(raw).hexdigest() if raw else ""))
        write_windows_clipboard(text)
        self._last_win_clip_sha = digest
        self._last_mac_clip_sha = digest
        self.log(f"Pulled encrypted clipboard from macOS ({len(text)} chars)")
        return {"pulled_chars": len(text)}

    def _tick_clipboard_sync(self) -> None:
        try:
            win_now = read_windows_clipboard()
            win_raw = win_now.encode("utf-8") if win_now else b""
            win_sha = hashlib.sha256(win_raw).hexdigest() if win_raw else ""
            if win_now and win_sha != self._last_win_clip_sha:
                if len(win_raw) > MAX_CLIPBOARD_BYTES:
                    self._last_win_clip_sha = win_sha
                    self.log(
                        f"Skipped clipboard auto-sync ({len(win_raw) // 1024} KiB exceeds "
                        f"{MAX_CLIPBOARD_BYTES // (1024 * 1024)} MiB limit)"
                    )
                    return
                self._call_satellite("clipboard_set", {"text": win_now}, timeout=2.0)
                self._last_win_clip_sha = win_sha
                self._last_mac_clip_sha = win_sha
                return

            res = self._call_satellite(
                "clipboard_get",
                {"known_sha256": self._last_mac_clip_sha},
                timeout=2.0,
            )
            if res.get("unchanged") or res.get("skipped"):
                if res.get("sha256"):
                    self._last_mac_clip_sha = str(res["sha256"])
                return
            mac_now = str(res.get("text") or "")
            if not mac_now:
                return
            mac_raw = mac_now.encode("utf-8")
            mac_sha = str(res.get("sha256") or hashlib.sha256(mac_raw).hexdigest())
            if len(mac_raw) > MAX_CLIPBOARD_BYTES:
                self._last_mac_clip_sha = mac_sha
                return
            if mac_sha != self._last_mac_clip_sha:
                write_windows_clipboard(mac_now)
                self._last_mac_clip_sha = mac_sha
                self._last_win_clip_sha = mac_sha
        except (OSError, RuntimeError, ValueError, PermissionError, TimeoutError):
            pass

    def send_file_to_mac(self, filename: str, content_b64: str) -> dict[str, Any]:
        if len(content_b64) > MAX_FILE_B64_CHARS:
            raise ValueError(f"File exceeds {MAX_FILE_BYTES // (1024 * 1024)} MiB limit")
        raw = base64.b64decode(content_b64, validate=True)
        if len(raw) > MAX_FILE_BYTES:
            raise ValueError(f"File exceeds {MAX_FILE_BYTES // (1024 * 1024)} MiB limit")
        safe_name = Path(filename).name
        if not safe_name:
            raise ValueError("Invalid filename")
        res = self._call_satellite(
            "file_receive",
            {"filename": safe_name, "content_b64": content_b64},
            timeout=20.0,
        )
        self.log(f"Sent encrypted file '{safe_name}' ({len(raw)} bytes) to macOS OnePC-Inbox")
        return res

    def _receive_file_from_peer(self, params: dict[str, Any]) -> dict[str, Any]:
        b64 = str(params.get("content_b64") or "")
        if len(b64) > MAX_FILE_B64_CHARS:
            raise ValueError(f"File exceeds {MAX_FILE_BYTES // (1024 * 1024)} MiB limit")
        raw = base64.b64decode(b64, validate=True)
        if len(raw) > MAX_FILE_BYTES:
            raise ValueError(f"File exceeds {MAX_FILE_BYTES // (1024 * 1024)} MiB limit")
        inbox = Path.home() / "Downloads" / "OnePC-Inbox"
        dst = safe_inbox_path(inbox, str(params.get("filename") or ""))
        dst.write_bytes(raw)
        self.log(f"Received encrypted file '{dst.name}' ({len(raw)} bytes)")
        return {"saved_to": str(dst), "bytes": len(raw)}

    # --- Authenticated LAN Speed & Latency Benchmark ---

    def run_benchmark(self) -> dict[str, Any]:
        target_ip = self._target_peer_ip()
        result = run_lan_benchmark(target_ip, self.peer.bench_port, self.config.pair_token).to_dict()
        with self._lock:
            self._last_benchmark = result
        self.log(
            f"LAN Bench: {result['rtt_avg_ms']} ms avg "
            f"(jitter {result['jitter_ms']} ms), {result['throughput_mbps']} Mbps"
        )
        return result

    def update_config(self, updates: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(updates, dict):
            raise ValueError("Config patch must be a JSON object")
        with self._lock:
            if "peer_ip" in updates:
                val = validate_ip_address(str(updates["peer_ip"]), allow_empty=True, lan_only=True)
                self.config.peer_ip = val
                if val:
                    self.peer.ip = val
            if "mic_backend" in updates:
                val = str(updates["mic_backend"]).strip()
                if val not in {"longcable", "micbridge"}:
                    raise ValueError("mic_backend must be 'longcable' or 'micbridge'")
                self.config.mic_backend = val
            if "mac_screen_edge" in updates:
                val = str(updates["mac_screen_edge"]).strip().lower()
                if val not in {"left", "right", "top", "bottom", "up", "down"}:
                    raise ValueError("Invalid mac_screen_edge")
                self.config.mac_screen_edge = val
            if "mac_ssh_user" in updates:
                self.config.mac_ssh_user = validate_ssh_user(str(updates["mac_ssh_user"]), allow_empty=True)
            if "micbridge_win_device" in updates:
                self.config.micbridge_win_device = validate_cli_label(
                    str(updates["micbridge_win_device"]), "micbridge_win_device"
                )
            if "micbridge_mac_device" in updates:
                self.config.micbridge_mac_device = validate_cli_label(
                    str(updates["micbridge_mac_device"]), "micbridge_mac_device", allow_empty=True
                )
            if "moonlight_app_name" in updates:
                self.config.moonlight_app_name = validate_cli_label(
                    str(updates["moonlight_app_name"]), "moonlight_app_name"
                )
            if "moonlight_fps" in updates:
                self.config.moonlight_fps = max(15, min(int(updates["moonlight_fps"]), 240))
            if "moonlight_bitrate_kbps" in updates:
                self.config.moonlight_bitrate_kbps = max(1000, min(int(updates["moonlight_bitrate_kbps"]), 150000))
            for bool_field in (
                "auto_attach_mic",
                "keep_mac_awake",
                "moonlight_audio_on_mac",
                "deskflow_crypto",
                "deskflow_ssh_tunnel",
                "clipboard_auto_sync",
                "enable_udp_discovery",
                "trusted_auto_boot",
                "trusted_auto_connect_mic",
                "trusted_auto_connect_kvm",
            ):
                if bool_field in updates:
                    setattr(self.config, bool_field, bool(updates[bool_field]))
            self.config.save(self.config_path)
        self._sync_awake_guard()
        self.log(f"Config updated: {', '.join(sorted(updates.keys()))}")
        return self.get_status()

    def get_status(self, reveal_sensitive: bool = False) -> dict[str, Any]:
        with self._lock:
            usb_devices: list[dict[str, Any]] = []
            if self.peer.online and find_usbip_exe():
                try:
                    usb_devices = [d.to_dict() for d in self.list_remote_usb_devices()]
                except (OSError, RuntimeError, ValueError):
                    usb_devices = []

            host_ip = get_primary_lan_ip() if reveal_sensitive else "[hidden]"
            peer_ip_raw = self.peer.ip or self.config.peer_ip
            peer_ip = peer_ip_raw if reveal_sensitive else ("[hidden]" if peer_ip_raw else "")
            cfg_peer_ip = self.config.peer_ip if reveal_sensitive else ""
            cfg_ssh_user = self.config.mac_ssh_user if reveal_sensitive else ""
            token_hint = _mask_token(self.config.pair_token) if reveal_sensitive else "[hidden]"
            bench = dict(self._last_benchmark) if self._last_benchmark else None
            if bench and not reveal_sensitive:
                bench["target_ip"] = "[hidden]"

            return {
                "privacy_masked": not reveal_sensitive,
                "host": {
                    "node_name": self.config.node_name,
                    "ip": host_ip,
                    "pair_token_hint": token_hint,
                    "tools": {
                        "usbip": bool(find_usbip_exe()),
                        "micbridge": bool(find_micbridge_exe()),
                        "deskflow": bool(find_deskflow_core()),
                        "apollo": check_windows_service(["Apollo", "ApolloService", "SunshineService"]),
                    },
                },
                "peer": {
                    "online": self.peer.online,
                    "node_name": self.peer.node_name or "(waiting for macOS...)",
                    "ip": peer_ip,
                    "last_seen_ago_s": round(time.time() - self.peer.last_seen, 1)
                    if self.peer.last_seen
                    else None,
                    "satellite_info": self.peer.satellite_info,
                },
                "modules": {
                    "workspace_mode": self._workspace_mode,
                    "mic_active": self._mic_active,
                    "mic_backend": self.config.mic_backend,
                    "micbridge_running": bool(self._micbridge_proc and self._micbridge_proc.poll() is None),
                    "screen_active": self._workspace_mode == "extend",
                    "kvm_running": bool(self._deskflow_proc and self._deskflow_proc.poll() is None),
                    "kvm_ssh_tunnel_running": bool(self._kvm_tunnel_proc and self._kvm_tunnel_proc.poll() is None),
                    "usb_devices": usb_devices,
                },
                "config": {
                    "peer_ip": cfg_peer_ip,
                    "peer_ip_configured": bool(self.config.peer_ip),
                    "mac_ssh_user": cfg_ssh_user,
                    "mac_ssh_user_configured": bool(self.config.mac_ssh_user),
                    "mic_backend": self.config.mic_backend,
                    "auto_attach_mic": self.config.auto_attach_mic,
                    "keep_mac_awake": self.config.keep_mac_awake,
                    "micbridge_win_device": self.config.micbridge_win_device,
                    "mac_screen_edge": self.config.mac_screen_edge,
                    "moonlight_app_name": self.config.moonlight_app_name,
                    "moonlight_fps": self.config.moonlight_fps,
                    "moonlight_audio_on_mac": self.config.moonlight_audio_on_mac,
                    "deskflow_ssh_tunnel": self.config.deskflow_ssh_tunnel,
                    "clipboard_auto_sync": self.config.clipboard_auto_sync,
                    "trusted_auto_boot": self.config.trusted_auto_boot,
                    "trusted_auto_connect_mic": self.config.trusted_auto_connect_mic,
                    "trusted_auto_connect_kvm": self.config.trusted_auto_connect_kvm,
                },
                "benchmark": bench,
                "logs": list(self._logs[-30:]),
            }
