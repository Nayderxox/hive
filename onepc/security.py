"""Input validation, path safety, and constant-time security helpers for OnePC."""

from __future__ import annotations

import ipaddress
import os
import re
from pathlib import Path

MIN_PAIR_TOKEN_LEN = 16
MAX_FILE_BYTES = 15 * 1024 * 1024  # 15 MiB decoded file drop cap

_NODE_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SSH_USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$")
_BUSID_RE = re.compile(r"^[0-9]{1,3}-[0-9]{1,3}(?:\.[0-9]{1,3}){0,6}$")
_SAFE_LABEL_RE = re.compile(r"^[^-\x00-\x1f\x7f][^\x00-\x1f\x7f]{0,127}$")
_SAFE_FILENAME_CHARS_RE = re.compile(r"[^A-Za-z0-9._ -]")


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


def validate_ip_address(value: str, allow_empty: bool = False) -> str:
    text = (value or "").strip()
    if not text:
        if allow_empty:
            return ""
        raise ValueError("IP address cannot be empty")
    ipaddress.ip_address(text)
    return text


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
