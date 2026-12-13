"""macOS satellite daemon for OnePC (hardened & SSRF-locked)."""

from __future__ import annotations

import base64
import hashlib
import platform
import re
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from .config import OnePCConfig
from .drivers import (
    find_deskflow_core,
    find_longcable_mac,
    find_micbridge_exe,
    find_moonlight_mac,
    generate_deskflow_client_settings,
)
from .protocol import (
    BenchServer,
    DiscoveryBeacon,
    RpcServer,
    get_primary_lan_ip,
    rpc_call,
)
from .security import (
    MAX_CLIPBOARD_BYTES,
    MAX_FILE_B64_CHARS,
    MAX_FILE_BYTES,
    open_bounded_log,
    safe_inbox_path,
    sanitize_node_name,
    validate_cli_label,
    validate_ip_address,
)


_AUDIO_CACHE_TTL = 30.0
_audio_cache_ts: float = 0.0
_audio_cache_val: list[str] = []


def list_macos_audio_inputs(force: bool = False) -> list[str]:
    global _audio_cache_ts, _audio_cache_val
    if platform.system() != "Darwin":
        return []
    now = time.monotonic()
    if not force and _audio_cache_ts > 0.0 and (now - _audio_cache_ts) < _AUDIO_CACHE_TTL:
        return list(_audio_cache_val)
    try:
        proc = subprocess.run(
            ["system_profiler", "SPAudioDataType"],
            capture_output=True,
            text=True,
            timeout=2.5,
        )
        if proc.returncode != 0:
            _audio_cache_ts = now
            return list(_audio_cache_val)
        devices: list[str] = []
        current_name: str | None = None
        for line in proc.stdout.splitlines():
            stripped = line.strip()
            if stripped.endswith(":") and not stripped.startswith(("Audio:", "Devices:")):
                current_name = stripped[:-1]
            elif current_name and stripped.startswith("Input Channels:"):
                devices.append(current_name)
                current_name = None
        _audio_cache_val = devices
        _audio_cache_ts = now
        return list(devices)
    except (OSError, subprocess.SubprocessError):
        _audio_cache_ts = now
        return list(_audio_cache_val)


def read_macos_battery() -> dict[str, Any]:
    if platform.system() != "Darwin":
        return {}
    try:
        proc = subprocess.run(["pmset", "-g", "batt"], capture_output=True, text=True, timeout=3)
        if proc.returncode != 0:
            return {}
        out = proc.stdout
        pct_match = re.search(r"(\d+)%", out)
        charging = "AC Power" in out or "charging;" in out
        return {
            "percent": int(pct_match.group(1)) if pct_match else None,
            "ac_power": charging,
        }
    except (OSError, subprocess.SubprocessError):
        return {}


def read_macos_clipboard() -> str:
    if platform.system() != "Darwin":
        return ""
    proc = subprocess.run(["pbpaste"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=3)
    return proc.stdout if proc.returncode == 0 else ""


def write_macos_clipboard(text: str) -> None:
    if platform.system() != "Darwin":
        return
    subprocess.run(["pbcopy"], input=text, capture_output=True, text=True, encoding="utf-8", timeout=3)


class OnePCSatellite:
    """Runs on macOS; authenticates with Windows host and restricts target IPs to peer/loopback."""

    def __init__(self, config: OnePCConfig) -> None:
        self.config = config
        self.config.role = "satellite"

        self._lock = threading.RLock()
        self._stop = threading.Event()
        self.host_ip: str = config.peer_ip
        self.host_name: str = ""
        self.host_rpc_port: int = config.rpc_port

        self._micbridge_proc: subprocess.Popen[bytes] | None = None
        self._moonlight_proc: subprocess.Popen[bytes] | None = None
        self._deskflow_proc: subprocess.Popen[bytes] | None = None
        self._caffeinate_proc: subprocess.Popen[bytes] | None = None
        self._last_hello_err: str = ""

        self._beacon: DiscoveryBeacon | None = None
        self._rpc: RpcServer | None = None
        self._bench: BenchServer | None = None

    def start(self) -> None:
        self._bench = BenchServer("0.0.0.0", self.config.bench_port, self.config.pair_token)
        self._bench.start()

        self._rpc = RpcServer("0.0.0.0", self.config.rpc_port, self.config.pair_token, self._handle_rpc)
        self._rpc.start()

        if self.config.enable_udp_discovery:
            self._beacon = DiscoveryBeacon(
                port=self.config.discovery_port,
                role="satellite",
                node_name=self.config.node_name,
                token=self.config.pair_token,
                rpc_port=self.config.rpc_port,
                bench_port=self.config.bench_port,
                on_peer=self._on_host_discovered,
            )
            self._beacon.start()

        threading.Thread(target=self._heartbeat_loop, daemon=True, name="onepc-sat-hb").start()
        print(
            f"[OnePC Satellite] Online on {get_primary_lan_ip()} "
            f"(ONEPC_V3 ChaCha20-Poly1305 RPC:{self.config.rpc_port}, Auth Bench:{self.config.bench_port})"
        )

    def stop(self) -> None:
        self._stop.set()
        self._kill_proc("_micbridge_proc")
        self._kill_proc("_moonlight_proc")
        self._kill_proc("_deskflow_proc")
        self._kill_proc("_caffeinate_proc")
        if self._beacon:
            self._beacon.stop()
        if self._rpc:
            self._rpc.stop()
        if self._bench:
            self._bench.stop()

    def _kill_proc(self, attr: str) -> None:
        proc: subprocess.Popen[bytes] | None = getattr(self, attr)
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        setattr(self, attr, None)

    def _open_child_log(self, name: str) -> Any:
        return open_bounded_log(Path.home() / ".onepc" / "logs", name)

    def _set_awake(self, enabled: bool) -> dict[str, Any]:
        if not enabled:
            self._kill_proc("_caffeinate_proc")
            return {"awake_guard": False}
        if platform.system() != "Darwin":
            return {"awake_guard": False, "note": "caffeinate is macOS-only"}
        if self._caffeinate_proc and self._caffeinate_proc.poll() is None:
            return {"awake_guard": True}
        self._caffeinate_proc = subprocess.Popen(
            ["caffeinate", "-di"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return {"awake_guard": True}

    def _on_host_discovered(self, msg: dict[str, Any], source_ip: str) -> None:
        if msg.get("role") != "host":
            return
        try:
            safe_ip = validate_ip_address(source_ip, lan_only=True)
        except ValueError:
            return
        with self._lock:
            changed = self.host_ip != safe_ip
            self.host_ip = safe_ip
            self.host_name = sanitize_node_name(str(msg.get("node_name") or "Windows-Host"), fallback="Windows-Host")
            self.host_rpc_port = int(msg.get("rpc_port") or self.config.rpc_port)
        if changed:
            print(f"[OnePC Satellite] Authenticated Windows host '{self.host_name}' connected")
            self._send_hello()

    def _send_hello(self) -> None:
        target = self.host_ip or self.config.peer_ip
        if not target:
            return
        try:
            safe_target = validate_ip_address(target, lan_only=True)
            sender_id = self._rpc.instance_id if self._rpc else None
            rpc_call(
                safe_target,
                self.host_rpc_port,
                self.config.pair_token,
                "hello",
                {
                    "node_name": self.config.node_name,
                    "rpc_port": self.config.rpc_port,
                    "bench_port": self.config.bench_port,
                    "info": self.get_status(),
                },
                timeout=3.0,
                sender_id=sender_id,
            )
            self._last_hello_err = ""
        except (OSError, RuntimeError, ValueError, PermissionError, TimeoutError) as exc:
            err = str(exc)
            if err != self._last_hello_err:
                self._last_hello_err = err
                print(f"[OnePC Satellite] Hello to host failed: {err}")

    def _heartbeat_loop(self) -> None:
        while not self._stop.is_set():
            if self.host_ip or self.config.peer_ip:
                self._send_hello()
            self._stop.wait(4.0)

    def get_status(self) -> dict[str, Any]:
        return {
            "node_name": self.config.node_name,
            "os": platform.system(),
            "battery": read_macos_battery(),
            "tools": {
                "longcable": bool(find_longcable_mac()),
                "micbridge": bool(find_micbridge_exe()),
                "moonlight": bool(find_moonlight_mac()),
                "deskflow": bool(find_deskflow_core()),
            },
            "audio_inputs": list_macos_audio_inputs(),
            "running": {
                "micbridge": bool(self._micbridge_proc and self._micbridge_proc.poll() is None),
                "moonlight": bool(self._moonlight_proc and self._moonlight_proc.poll() is None),
                "deskflow": bool(self._deskflow_proc and self._deskflow_proc.poll() is None),
                "awake_guard": bool(self._caffeinate_proc and self._caffeinate_proc.poll() is None),
            },
        }

    def _handle_rpc(self, method: str, params: dict[str, Any], peer_ip: str) -> dict[str, Any]:
        safe_peer_ip = validate_ip_address(peer_ip, lan_only=True)

        if method == "status":
            return self.get_status()

        if method == "awake_set":
            return self._set_awake(bool(params.get("enabled", False)))

        if method == "clipboard_get":
            text = read_macos_clipboard()
            raw = text.encode("utf-8")
            digest = hashlib.sha256(raw).hexdigest()
            if len(raw) > MAX_CLIPBOARD_BYTES:
                return {
                    "text": "",
                    "skipped": True,
                    "sha256": digest,
                    "reason": f"Clipboard payload exceeds {MAX_CLIPBOARD_BYTES // (1024 * 1024)} MiB limit",
                }
            known_sha = str(params.get("known_sha256") or "")
            if known_sha and known_sha == digest:
                return {"unchanged": True, "sha256": digest}
            return {"text": text, "sha256": digest}

        if method == "clipboard_set":
            text = str(params.get("text") or "")
            raw = text.encode("utf-8")
            if len(raw) > MAX_CLIPBOARD_BYTES:
                if params.get("strict", False):
                    raise ValueError(f"Clipboard payload exceeds {MAX_CLIPBOARD_BYTES // (1024 * 1024)} MiB limit")
                return {
                    "ok": False,
                    "skipped": True,
                    "chars": 0,
                    "reason": f"Clipboard payload exceeds {MAX_CLIPBOARD_BYTES // (1024 * 1024)} MiB limit",
                }
            write_macos_clipboard(text)
            return {"ok": True, "chars": len(text), "sha256": hashlib.sha256(raw).hexdigest()}

        if method == "file_receive":
            b64 = str(params.get("content_b64") or "")
            if len(b64) > MAX_FILE_B64_CHARS:
                raise ValueError(f"File exceeds {MAX_FILE_BYTES // (1024 * 1024)} MiB limit")
            raw = base64.b64decode(b64, validate=True)
            if len(raw) > MAX_FILE_BYTES:
                raise ValueError(f"File exceeds {MAX_FILE_BYTES // (1024 * 1024)} MiB limit")
            inbox = Path.home() / "Downloads" / "OnePC-Inbox"
            dst = safe_inbox_path(inbox, str(params.get("filename") or ""))
            dst.write_bytes(raw)
            return {"saved_to": str(dst), "bytes": len(raw)}

        if method == "mic_start":
            backend = str(params.get("backend") or "longcable")
            if backend == "longcable":
                if platform.system() == "Darwin":
                    app_path = Path("/Applications/Longcable.app")
                    if app_path.exists():
                        subprocess.Popen(["open", "-g", str(app_path)])
                return {
                    "backend": "longcable",
                    "longcable_installed": bool(find_longcable_mac()),
                    "note": "Ensure 'Share the Mac's microphone' is toggled on in Longcable menu bar.",
                }
            if backend == "micbridge":
                exe = find_micbridge_exe()
                if not exe:
                    raise RuntimeError("micbridge binary not found on macOS.")
                self._kill_proc("_micbridge_proc")
                # SSRF-locked: stream strictly to the authenticated calling host IP
                cmd = [exe, "send", "--host", safe_peer_ip]
                dev = validate_cli_label(str(params.get("device") or ""), "device", allow_empty=True)
                if dev:
                    cmd += ["--device", dev]
                with self._open_child_log("micbridge-sat") as log_fp:
                    self._micbridge_proc = subprocess.Popen(cmd, stdout=log_fp, stderr=subprocess.STDOUT)
                return {"backend": "micbridge", "started": True}
            raise ValueError(f"Unsupported mic backend: {backend}")

        if method == "mic_stop":
            self._kill_proc("_micbridge_proc")
            return {"stopped": True}

        if method == "screen_start":
            exe = find_moonlight_mac()
            if not exe:
                raise RuntimeError("Moonlight.app not installed on macOS (brew install --cask moonlight).")
            self._kill_proc("_moonlight_proc")
            # SSRF-locked: connect Moonlight strictly to the authenticated calling host IP
            app_name = validate_cli_label(str(params.get("app_name") or "Desktop"), "app_name")
            fps = str(max(15, min(int(params.get("fps") or 60), 240)))
            bitrate = str(max(1000, min(int(params.get("bitrate_kbps") or 25000), 150000)))
            mode = str(params.get("display_mode") or "fullscreen").strip().lower()
            if mode not in {"fullscreen", "windowed", "borderless"}:
                raise ValueError("Invalid display_mode")
            audio_on_mac = bool(params.get("audio_on_mac", False))
            cmd = [
                exe,
                "stream",
                "--fps",
                fps,
                "--bitrate",
                bitrate,
                "--display-mode",
                mode,
            ]
            if not audio_on_mac:
                cmd.append("--no-mute-host")
            cmd += [safe_peer_ip, app_name]
            with self._open_child_log("moonlight") as log_fp:
                self._moonlight_proc = subprocess.Popen(cmd, stdout=log_fp, stderr=subprocess.STDOUT)
            return {"started": True, "app": app_name}

        if method == "screen_stop":
            self._kill_proc("_moonlight_proc")
            return {"stopped": True}

        if method == "kvm_start":
            exe = find_deskflow_core()
            if not exe:
                raise RuntimeError("Deskflow.app not installed on macOS.")
            self._kill_proc("_deskflow_proc")
            # SSRF-locked: allow ONLY loopback SSH tunnel (127.0.0.1) or authenticated calling host IP
            use_loopback = bool(params.get("use_loopback", True))
            target_server = "127.0.0.1" if use_loopback else safe_peer_ip
            crypto = bool(params.get("crypto", not use_loopback))
            if not use_loopback and not crypto:
                raise ValueError("Fail-closed: refusing plaintext KVM outside loopback SSH tunnel")

            mac_name = sanitize_node_name(str(params.get("mac_name") or self.config.node_name), fallback="MacBook")
            settings_path = Path.home() / ".onepc" / "deskflow-client.conf"
            settings_path.parent.mkdir(parents=True, exist_ok=True)
            settings_path.write_text(
                generate_deskflow_client_settings(
                    mac_name=mac_name,
                    server_ip=target_server,
                    tls_enabled=crypto,
                ),
                encoding="utf-8",
            )
            is_core = Path(exe).stem.lower() == "deskflow-core"
            cmd = (
                [exe, "client", "--new-instance", "-s", str(settings_path)]
                if is_core
                else [exe, "-f", "--name", mac_name, target_server]
            )
            with self._open_child_log("deskflow-client") as log_fp:
                self._deskflow_proc = subprocess.Popen(cmd, stdout=log_fp, stderr=subprocess.STDOUT)
            return {
                "started": True,
                "transport": "loopback-ssh" if use_loopback else "tls-lan",
                "name": mac_name,
            }

        if method == "kvm_stop":
            self._kill_proc("_deskflow_proc")
            return {"stopped": True}

        raise ValueError(f"Unknown satellite RPC method: {method}")
