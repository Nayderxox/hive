"""Input validation, private-network enforcement, and path safety helpers for OnePC."""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
from pathlib import Path
from typing import Any

MIN_PAIR_TOKEN_LEN = 16
MAX_CLIPBOARD_BYTES = 2 * 1024 * 1024  # 2 MiB UTF-8 clipboard sync cap
MAX_FILE_BYTES = 15 * 1024 * 1024  # 15 MiB decoded file drop cap
MAX_FILE_B64_CHARS = 21 * 1024 * 1024  # Bounded before base64 decoding

_NODE_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SSH_USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$")
_BUSID_RE = re.compile(r"^[0-9]{1,3}-[0-9]{1,3}(?:\.[0-9]{1,3}){0,6}$")
_SAFE_LABEL_RE = re.compile(r"^[^-\x00-\x1f\x7f][^\x00-\x1f\x7f]{0,127}$")
_SAFE_FILENAME_CHARS_RE = re.compile(r"[^A-Za-z0-9._ -]")
_TAILSCALE_CGNAT = ipaddress.ip_network("100.64.0.0/10")


def validate_pair_token(token: str) -> str:
    if not isinstance(token, str) or len(token) < MIN_PAIR_TOKEN_LEN:
        raise ValueError(f"pair_token must be at least {MIN_PAIR_TOKEN_LEN} characters")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in token):
        raise ValueError("pair_token must not contain whitespace or control characters")
    return token


def sanitize_node_name(value: str, fallback: str = "OnePC-Node") -> str:
    """Strictly sanitize a hostname/screen name for safe Deskflow INI & UI rendering."""
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "-", (value or "").strip())
    cleaned = cleaned.strip("-")[:64]
    if not cleaned or cleaned.upper() in {"UNKNOWN", "LOCALHOST"}:
        return fallback
    return cleaned


def validate_node_name(value: str) -> str:
    if not isinstance(value, str) or not _NODE_NAME_RE.match(value):
        raise ValueError("node_name must match ^[A-Za-z0-9_-]{1,64}$")
    return value


def validate_ip_address(value: str, allow_empty: bool = False, lan_only: bool = False) -> str:
    """Validate IPv4/IPv6 literal. When lan_only=True, rejects public routable internet IPs."""
    text = (value or "").strip()
    if not text:
        if allow_empty:
            return ""
        raise ValueError("IP address cannot be empty")
    addr = ipaddress.ip_address(text)
    if lan_only:
        is_allowed = (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or (isinstance(addr, ipaddress.IPv4Address) and addr in _TAILSCALE_CGNAT)
        )
        if not is_allowed or addr.is_multicast or addr.is_unspecified:
            raise ValueError("Refusing non-LAN / public IP address (private LAN, loopback, or Tailscale only)")
    return str(addr)


def validate_ssh_user(value: str, allow_empty: bool = False) -> str:
    text = (value or "").strip()
    if not text:
        if allow_empty:
            return ""
        raise ValueError("SSH username cannot be empty")
    if not _SSH_USER_RE.match(text):
        raise ValueError("Invalid SSH username")
    return text


def validate_busid(value: str) -> str:
    text = (value or "").strip()
    if not _BUSID_RE.match(text):
        raise ValueError("Invalid USB/IP busid format")
    return text


def validate_usb_port(value: int) -> int:
    port = int(value)
    if port < 0 or port > 255:
        raise ValueError("USB/IP port must be between 0 and 255")
    return port


def validate_tcp_port(value: int) -> int:
    port = int(value)
    if port < 1 or port > 65535:
        raise ValueError("TCP/UDP port must be between 1 and 65535")
    return port


def validate_cli_label(value: str, field_name: str, allow_empty: bool = False) -> str:
    text = (value or "").strip()
    if not text:
        if allow_empty:
            return ""
        raise ValueError(f"{field_name} cannot be empty")
    if not _SAFE_LABEL_RE.match(text):
        raise ValueError(f"Invalid {field_name} (leading '-' and control characters are disallowed)")
    return text


def safe_inbox_path(inbox_dir: Path, raw_filename: str) -> Path:
    """Resolve a symlink-safe, traversal-proof, non-clobbering destination inside inbox_dir."""
    base_name = Path(raw_filename or "").name.strip()
    base_name = _SAFE_FILENAME_CHARS_RE.sub("_", base_name).lstrip(".")
    if not base_name or base_name in {".", ".."}:
        raise ValueError("Invalid filename")
    base_name = base_name[:180]

    inbox_dir.mkdir(parents=True, exist_ok=True)
    if inbox_dir.is_symlink():
        raise PermissionError("Refusing to write into symlinked inbox directory")
    resolved_inbox = inbox_dir.resolve()

    stem = Path(base_name).stem or "file"
    suffix = Path(base_name).suffix
    candidate = resolved_inbox / base_name
    counter = 1
    while candidate.exists() or candidate.is_symlink():
        candidate = resolved_inbox / f"{stem}_{counter}{suffix}"
        counter += 1
        if counter > 1000:
            raise RuntimeError("Too many duplicate filenames in inbox")

    resolved_candidate = candidate.resolve()
    if resolved_candidate.parent != resolved_inbox:
        raise PermissionError("Path traversal blocked")
    return resolved_candidate


def chmod_owner_only(path: Path, is_dir: bool = False) -> None:
    """Restrict secret config files/dirs to owner-only permissions on POSIX."""
    if os.name == "nt":
        return
    try:
        os.chmod(path, 0o700 if is_dir else 0o600)
    except OSError:
        pass


def open_bounded_log(log_dir: Path, name: str, max_bytes: int = 2 * 1024 * 1024) -> object:
    """Open a child-process log file, rotating/truncating if it exceeds max_bytes."""
    log_dir.mkdir(parents=True, exist_ok=True)
    chmod_owner_only(log_dir, is_dir=True)
    path = log_dir / f"{name}.log"
    if path.exists() and path.stat().st_size > max_bytes:
        backup = log_dir / f"{name}.log.old"
        try:
            if backup.exists():
                backup.unlink()
            path.replace(backup)
        except OSError:
            pass
    fp = open(path, "ab")
    chmod_owner_only(path, is_dir=False)
    return fp


def windows_no_window_kwargs() -> dict[str, Any]:
    """Return subprocess kwargs that prevent flashing console windows under pythonw.exe on Windows."""
    if os.name != "nt":
        return {}
    kwargs: dict[str, Any] = {}
    no_win = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    if no_win:
        kwargs["creationflags"] = no_win
    startupinfo_cls = getattr(subprocess, "STARTUPINFO", None)
    use_show = getattr(subprocess, "STARTF_USESHOWWINDOW", 0)
    if startupinfo_cls and use_show:
        si = startupinfo_cls()
        si.dwFlags |= use_show
        si.wShowWindow = getattr(subprocess, "SW_HIDE", 0)
        kwargs["startupinfo"] = si
    return kwargs
