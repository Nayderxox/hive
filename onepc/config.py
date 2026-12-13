"""Persistent configuration for OnePC host (Windows) and satellite (macOS)."""

from __future__ import annotations

import json
import os
import secrets
import socket
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .security import chmod_owner_only, sanitize_node_name, validate_pair_token

DEFAULT_DISCOVERY_PORT = 47820
DEFAULT_RPC_PORT = 47821
DEFAULT_DASHBOARD_PORT = 47822
DEFAULT_BENCH_PORT = 47823


def default_config_path() -> Path:
    base = os.environ.get("ONEPC_CONFIG_DIR")
    if base:
        return Path(base) / "config.json"
    return Path.home() / ".onepc" / "config.json"


def default_node_name() -> str:
    fallback = "MacBook" if os.name != "nt" else "Windows-PC"
    return sanitize_node_name(socket.gethostname(), fallback=fallback)


@dataclass
class OnePCConfig:
    role: str = "host"  # "host" (Windows primary) or "satellite" (macOS)
    node_name: str = field(default_factory=default_node_name)
    pair_token: str = field(default_factory=lambda: secrets.token_hex(32))

    discovery_port: int = DEFAULT_DISCOVERY_PORT
    rpc_port: int = DEFAULT_RPC_PORT
    dashboard_port: int = DEFAULT_DASHBOARD_PORT
    bench_port: int = DEFAULT_BENCH_PORT

    # Optional manual peer IP override (LAN/Tailscale only)
    peer_ip: str = ""
    enable_udp_discovery: bool = True  # Encrypted UDP beacons; can disable if peer_ip is static

    # Mic & USB peripheral module
    mic_backend: str = "longcable"  # "longcable" (USB/IP native) or "micbridge" (UDP PCM)
    auto_attach_mic: bool = True
    keep_mac_awake: bool = True  # Run caffeinate -di on macOS while Mic or Extended Screen is active
    mic_match_keywords: list[str] = field(
        default_factory=lambda: ["longcable", "mic", "audio"]
    )
    micbridge_win_device: str = "CABLE Input"
    micbridge_mac_device: str = ""

    # Extended display module (Apollo on Windows + Moonlight on macOS)
    moonlight_app_name: str = "Desktop"
    moonlight_fps: int = 60
    moonlight_bitrate_kbps: int = 25000
    moonlight_display_mode: str = "fullscreen"
    moonlight_audio_on_mac: bool = False  # False keeps sound on Windows PC (default primary)

    # KVM module (Deskflow: Windows server -> macOS client)
    mac_screen_edge: str = "left"  # edge of Windows desktop where Mac sits
    deskflow_crypto: bool = True  # Enforced if SSH tunnel is disabled (fail-closed)
    deskflow_ssh_tunnel: bool = True  # Reverse SSH tunnel: encrypts KVM & binds Deskflow to 127.0.0.1 only
    mac_ssh_user: str = ""  # Set locally in ~/.onepc/config.json (never hardcoded in repo)
    win_ssh_user: str = ""  # Optional: enables macOS -> Windows SSH remote boot if OpenSSH Server is enabled
    mac_repo_dir: str = ""  # Optional: override remote macOS OnePC path for SSH auto-boot

    # Paired-trusted auto-boot & auto-connect on authenticated handshake
    trusted_auto_boot: bool = True  # Clicking OnePC on Windows boots paired Mac satellite via SSH
    trusted_auto_connect_mic: bool = True  # Auto-attach Longcable Mic after authenticated handshake
    trusted_auto_connect_kvm: bool = False  # Opt-in: auto-start SSH-tunneled KVM after authenticated handshake

    # Built-in internal bridges
    clipboard_auto_sync: bool = False  # Off by default so copied passwords aren't mirrored unintentionally

    def save(self, path: Path | None = None) -> Path:
        validate_pair_token(self.pair_token)
        self.node_name = sanitize_node_name(self.node_name)
        target = path or default_config_path()
        target.parent.mkdir(parents=True, exist_ok=True)
        chmod_owner_only(target.parent, is_dir=True)
        target.write_text(json.dumps(asdict(self), indent=2), encoding="utf-8")
        chmod_owner_only(target, is_dir=False)
        return target

    @classmethod
    def load(cls, path: Path | None = None, create_if_missing: bool = True) -> "OnePCConfig":
        target = path or default_config_path()
        if target.exists():
            raw: dict[str, Any] = json.loads(target.read_text(encoding="utf-8"))
            valid_fields = {f.name for f in cls.__dataclass_fields__.values()}
            filtered = {k: v for k, v in raw.items() if k in valid_fields}
            cfg = cls(**filtered)
            cfg.node_name = sanitize_node_name(cfg.node_name)
            validate_pair_token(cfg.pair_token)
            return cfg
        cfg = cls()
        if create_if_missing:
            cfg.save(target)
        return cfg
