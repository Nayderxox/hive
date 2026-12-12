"""Hardened ONEPC_V2 wire protocol: Encrypt-then-MAC, anti-reflection, anti-Slowloris, encrypted discovery.

Security Design (zero third-party dependencies, Python 3.9+ stdlib):
1. Subkey separation via HMAC-SHA256 KDF from `pair_token` (rpc-enc, rpc-mac, discovery-enc/mac, bench-auth).
2. Two-stage authenticated framing (73-byte authenticated header verified BEFORE body allocation):
   - Header core (41B): magic(4B) || dir(1B) || sender_id(8B) || ts(8B) || nonce(16B) || body_len(4B)
   - Header MAC  (32B): HMAC-SHA256(mac_key, b"HDR:" || header_core)
   - Body        (body_len B): HMAC-SHA256 CTR-mode ciphertext (fast 32-byte word XOR)
   - Body MAC    (32B): HMAC-SHA256(mac_key, b"BODY:" || header_core || ciphertext)
3. Anti-reflection: direction byte (REQ vs RES) + unique per-process 64-bit `sender_id` rejected if equal to self.
4. Anti-replay: +/-30s UTC freshness window + bounded sliding-window seen-nonce cache.
5. Anti-Slowloris & DoS: total wall-clock deadlines on all socket reads + per-IP & global connection caps.
6. Privacy: UDP discovery beacons are fully encrypted (opaque ciphertext on shared Wi-Fi).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import socket
import statistics
import struct
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

from .security import sanitize_node_name, validate_pair_token

MAGIC = "ONEPC_V2"
FRAME_MAGIC = b"OPC2"
DIR_REQ = 0x01
DIR_RES = 0x02
DIR_DISC = 0x03

HEADER_CORE_LEN = 41  # 4 + 1 + 8 + 8 + 16 + 4
HEADER_TOTAL_LEN = 73  # 41 + 32
BODY_MAC_LEN = 32
MAX_RPC_BODY_BYTES = 24 * 1024 * 1024

BENCH_MAGIC_PING = b"PING"
BENCH_MAGIC_BULK = b"BULK"
MAX_CLOCK_SKEW_SECONDS = 30.0
REPLAY_TTL_SECONDS = 90.0
MAX_REPLAY_ENTRIES = 4096

_LOCAL_SENDER_ID = os.urandom(8)


def _derive_subkey(token: str, purpose: bytes) -> bytes:
    validate_pair_token(token)
    return hmac.new(token.encode("utf-8"), b"onepc-kdf-v2:" + purpose, hashlib.sha256).digest()


def _xor_keystream(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    """Fast 32-byte word XOR using HMAC-SHA256 PRF in CTR mode (NIST SP 800-108 style)."""
    total = len(data)
    if total == 0:
        return b""
    out = bytearray(total)
    mv = memoryview(data)
    block_idx = 0
    pos = 0
    while pos < total:
        ks = hmac.new(enc_key, nonce + struct.pack("!I", block_idx), hashlib.sha256).digest()
        rem = total - pos
        if rem >= 32:
            x = int.from_bytes(mv[pos : pos + 32], "big") ^ int.from_bytes(ks, "big")
            out[pos : pos + 32] = x.to_bytes(32, "big")
            pos += 32
        else:
            x = int.from_bytes(mv[pos:], "big") ^ int.from_bytes(ks[:rem], "big")
            out[pos:] = x.to_bytes(rem, "big")
            pos = total
        block_idx += 1
    return bytes(out)


class ReplayCache:
    """Thread-safe bounded sliding-window cache rejecting replayed or stale nonces."""

    def __init__(self, ttl_seconds: float = REPLAY_TTL_SECONDS, max_entries: int = MAX_REPLAY_ENTRIES) -> None:
        self._ttl = ttl_seconds
        self._max = max_entries
        self._lock = threading.Lock()
        self._seen: dict[bytes, float] = {}

    def check_and_record(self, nonce: bytes, ts: float, now: float | None = None) -> None:
        cur = time.time() if now is None else now
        if abs(cur - ts) > MAX_CLOCK_SKEW_SECONDS:
            raise PermissionError("Stale or future timestamp rejected (replay protection)")
        with self._lock:
            if len(self._seen) >= self._max:
                cutoff = cur - self._ttl
                self._seen = {k: v for k, v in self._seen.items() if v >= cutoff}
                if len(self._seen) >= self._max:
                    oldest = sorted(self._seen.items(), key=lambda kv: kv[1])[len(self._seen) // 2 :]
                    self._seen = dict(oldest)
            if nonce in self._seen:
                raise PermissionError("Replayed nonce rejected")
            self._seen[nonce] = cur


class PerIpLimiter:
    """Caps concurrent connections per peer IP to prevent a single LAN host from exhausting slots."""

    def __init__(self, max_global: int, max_per_ip: int = 4) -> None:
        self._max_global = max_global
        self._max_per_ip = max_per_ip
        self._lock = threading.Lock()
        self._total = 0
        self._counts: dict[str, int] = {}

    def acquire(self, ip: str) -> bool:
        with self._lock:
            if self._total >= self._max_global:
                return False
            cur = self._counts.get(ip, 0)
            if cur >= self._max_per_ip:
                return False
            self._total += 1
            self._counts[ip] = cur + 1
            return True

    def release(self, ip: str) -> None:
        with self._lock:
            self._total = max(0, self._total - 1)
            cur = self._counts.get(ip, 0) - 1
            if cur <= 0:
                self._counts.pop(ip, None)
            else:
                self._counts[ip] = cur


_DEFAULT_REPLAY_CACHE = ReplayCache()


def get_primary_lan_ip() -> str:
    """Return the outbound LAN IPv4 address without sending packets over the internet."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def seal_message(
    message: dict[str, Any],
    token: str,
    *,
    direction: int = DIR_REQ,
    sender_id: bytes | None = None,
    ts: float | None = None,
    key_scope: bytes = b"rpc",
) -> bytes:
    """Encrypt and authenticate a JSON object into a two-stage ONEPC_V2 frame."""
    enc_key = _derive_subkey(token, key_scope + b"-enc")
    mac_key = _derive_subkey(token, key_scope + b"-mac")
    plaintext = json.dumps(message, separators=(",", ":")).encode("utf-8")
    if len(plaintext) > MAX_RPC_BODY_BYTES:
        raise ValueError("Message exceeds max frame size")
    sid = sender_id if sender_id is not None else _LOCAL_SENDER_ID
    if len(sid) != 8:
        raise ValueError("sender_id must be 8 bytes")
    nonce = os.urandom(16)
    stamp = time.time() if ts is None else ts
    ciphertext = _xor_keystream(enc_key, nonce, plaintext)

    header_core = struct.pack("!4sB8sd16sI", FRAME_MAGIC, direction, sid, stamp, nonce, len(ciphertext))
    header_mac = hmac.new(mac_key, b"HDR:" + header_core, hashlib.sha256).digest()
    body_mac = hmac.new(mac_key, b"BODY:" + header_core + ciphertext, hashlib.sha256).digest()
    return header_core + header_mac + ciphertext + body_mac


def verify_header(
    header_bytes: bytes,
    token: str,
    *,
    expected_direction: int | None = None,
    reject_sender_id: bytes | None = None,
    max_body_bytes: int = MAX_RPC_BODY_BYTES,
    replay_cache: ReplayCache | None = _DEFAULT_REPLAY_CACHE,
    key_scope: bytes = b"rpc",
) -> tuple[bytes, bytes, int]:
    """Authenticate and validate the 73-byte header BEFORE allocating/reading body bytes."""
    if len(header_bytes) != HEADER_TOTAL_LEN:
        raise PermissionError("Truncated ONEPC_V2 header")
    header_core = header_bytes[:HEADER_CORE_LEN]
    header_mac = header_bytes[HEADER_CORE_LEN:]
    magic, direction, sender_id, stamp, nonce, body_len = struct.unpack("!4sB8sd16sI", header_core)
    if magic != FRAME_MAGIC:
        raise PermissionError("Invalid protocol magic")

    mac_key = _derive_subkey(token, key_scope + b"-mac")
    expected_hdr_mac = hmac.new(mac_key, b"HDR:" + header_core, hashlib.sha256).digest()
    if not hmac.compare_digest(expected_hdr_mac, header_mac):
        raise PermissionError("Invalid pair token or tampered header")

    if expected_direction is not None and direction != expected_direction:
        raise PermissionError("Unexpected frame direction (reflection blocked)")
    if reject_sender_id is not None and hmac.compare_digest(sender_id, reject_sender_id):
        raise PermissionError("Reflected own-instance frame rejected")
    if body_len > max_body_bytes:
        raise ValueError(f"Frame body exceeds limit ({body_len} > {max_body_bytes})")

    if replay_cache is not None:
        replay_cache.check_and_record(nonce, stamp)
    return header_core, nonce, body_len


def open_message(
    raw: bytes,
    token: str,
    *,
    expected_direction: int | None = None,
    reject_sender_id: bytes | None = None,
    replay_cache: ReplayCache | None = _DEFAULT_REPLAY_CACHE,
    key_scope: bytes = b"rpc",
) -> dict[str, Any]:
    """Verify header MAC, anti-reflection, freshness, nonce, and body MAC BEFORE decrypting."""
    if len(raw) < HEADER_TOTAL_LEN + BODY_MAC_LEN:
        raise PermissionError("Malformed or truncated ONEPC_V2 frame")
    header_core, nonce, body_len = verify_header(
        raw[:HEADER_TOTAL_LEN],
        token,
        expected_direction=expected_direction,
        reject_sender_id=reject_sender_id,
        replay_cache=replay_cache,
        key_scope=key_scope,
    )
    if len(raw) != HEADER_TOTAL_LEN + body_len + BODY_MAC_LEN:
        raise PermissionError("Frame length mismatch")

    ciphertext = raw[HEADER_TOTAL_LEN : HEADER_TOTAL_LEN + body_len]
    body_mac = raw[HEADER_TOTAL_LEN + body_len :]
    mac_key = _derive_subkey(token, key_scope + b"-mac")
    expected_body_mac = hmac.new(mac_key, b"BODY:" + header_core + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(expected_body_mac, body_mac):
        raise PermissionError("Tampered frame payload")

    enc_key = _derive_subkey(token, key_scope + b"-enc")
    plaintext = _xor_keystream(enc_key, nonce, ciphertext)
    obj = json.loads(plaintext.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("RPC frame body must be a JSON object")
    return obj


def recv_exact(sock: socket.socket, size: int, deadline: float | None = None) -> bytes:
    """Read exactly `size` bytes while enforcing an overall wall-clock deadline (anti-Slowloris)."""
    buf = bytearray()
    while len(buf) < size:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Total read deadline exceeded (anti-Slowloris)")
            sock.settimeout(remaining)
        chunk = sock.recv(min(65536, size - len(buf)))
        if not chunk:
            raise ConnectionError("Peer closed connection")
        buf.extend(chunk)
    return bytes(buf)


def send_frame(
    sock: socket.socket,
    message: dict[str, Any],
    token: str,
    *,
    direction: int = DIR_REQ,
    sender_id: bytes | None = None,
) -> None:
    sock.sendall(seal_message(message, token, direction=direction, sender_id=sender_id))


def recv_frame(
    sock: socket.socket,
    token: str,
    *,
    expected_direction: int | None = None,
    reject_sender_id: bytes | None = None,
    max_bytes: int = MAX_RPC_BODY_BYTES,
    replay_cache: ReplayCache | None = _DEFAULT_REPLAY_CACHE,
    total_timeout: float = 15.0,
) -> dict[str, Any]:
    """Two-stage streaming read: authenticates 73B header BEFORE reading/allocating body."""
    deadline = time.monotonic() + total_timeout
    header_bytes = recv_exact(sock, HEADER_TOTAL_LEN, deadline=deadline)
    header_core, nonce, body_len = verify_header(
        header_bytes,
        token,
        expected_direction=expected_direction,
        reject_sender_id=reject_sender_id,
        max_body_bytes=max_bytes,
        replay_cache=replay_cache,
    )
    payload_and_mac = recv_exact(sock, body_len + BODY_MAC_LEN, deadline=deadline)
    ciphertext = payload_and_mac[:body_len]
    body_mac = payload_and_mac[body_len:]

    mac_key = _derive_subkey(token, b"rpc-mac")
    expected_body_mac = hmac.new(mac_key, b"BODY:" + header_core + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(expected_body_mac, body_mac):
        raise PermissionError("Tampered frame payload")

    enc_key = _derive_subkey(token, b"rpc-enc")
    plaintext = _xor_keystream(enc_key, nonce, ciphertext)
    obj = json.loads(plaintext.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("RPC frame body must be a JSON object")
    return obj


def rpc_call(
    host: str,
    port: int,
    token: str,
    method: str,
    params: dict[str, Any] | None = None,
    timeout: float = 5.0,
    sender_id: bytes | None = None,
) -> dict[str, Any]:
    sid = sender_id if sender_id is not None else os.urandom(8)
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        send_frame(sock, {"method": method, "params": params or {}}, token, direction=DIR_REQ, sender_id=sid)
        return recv_frame(
            sock,
            token,
            expected_direction=DIR_RES,
            reject_sender_id=sid,
            total_timeout=max(timeout, 15.0),
        )


class RpcServer:
    """Encrypted, replay- & reflection-protected, Slowloris-proof TCP JSON-RPC server."""

    def __init__(
        self,
        bind_host: str,
        port: int,
        token: str,
        handler: Callable[[str, dict[str, Any], str], dict[str, Any]],
        max_concurrent: int = 16,
        max_per_ip: int = 6,
    ) -> None:
        validate_pair_token(token)
        self.bind_host = bind_host
        self.port = port
        self.token = token
        self.handler = handler
        self.instance_id = os.urandom(8)
        self._stop = threading.Event()
        self._limiter = PerIpLimiter(max_global=max_concurrent, max_per_ip=max_per_ip)
        self._replay = ReplayCache()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> int:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.bind_host, self.port))
        sock.listen(16)
        sock.settimeout(0.5)
        self._sock = sock
        self.port = sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True, name="onepc-rpc")
        self._thread.start()
        return self.port

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            peer_ip = addr[0]
            if not self._limiter.acquire(peer_ip):
                conn.close()
                continue
            threading.Thread(
                target=self._handle_client,
                args=(conn, peer_ip),
                daemon=True,
            ).start()

    def _handle_client(self, conn: socket.socket, peer_ip: str) -> None:
        try:
            with conn:
                try:
                    req = recv_frame(
                        conn,
                        self.token,
                        expected_direction=DIR_REQ,
                        reject_sender_id=self.instance_id,
                        replay_cache=self._replay,
                        total_timeout=15.0,
                    )
                except (PermissionError, TimeoutError, ConnectionError, OSError, ValueError):
                    # Drop unauthenticated/slow/tampered clients silently (no error oracle)
                    return
                try:
                    method = str(req.get("method", ""))
                    params = req.get("params") or {}
                    if not isinstance(params, dict):
                        raise ValueError("params must be an object")
                    result = self.handler(method, params, peer_ip)
                    send_frame(
                        conn,
                        {"ok": True, "result": result},
                        self.token,
                        direction=DIR_RES,
                        sender_id=self.instance_id,
                    )
                except Exception as exc:  # noqa: BLE001
                    try:
                        send_frame(
                            conn,
                            {"ok": False, "error": str(exc)},
                            self.token,
                            direction=DIR_RES,
                            sender_id=self.instance_id,
                        )
                    except OSError:
                        pass
        finally:
            self._limiter.release(peer_ip)

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass


def _bench_auth_tag(token: str, mode: bytes, stamp: float, nonce: bytes) -> bytes:
    key = _derive_subkey(token, b"bench-auth")
    return hmac.new(key, mode + struct.pack("!d", stamp) + nonce, hashlib.sha256).digest()


class BenchServer:
    """Authenticated, Slowloris-proof LAN RTT + raw throughput server."""

    def __init__(self, bind_host: str, port: int, token: str, max_concurrent: int = 4) -> None:
        validate_pair_token(token)
        self.bind_host = bind_host
        self.port = port
        self.token = token
        self._stop = threading.Event()
        self._limiter = PerIpLimiter(max_global=max_concurrent, max_per_ip=2)
        self._replay = ReplayCache()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> int:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.bind_host, self.port))
        sock.listen(8)
        sock.settimeout(0.5)
        self._sock = sock
        self.port = sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True, name="onepc-bench")
        self._thread.start()
        return self.port

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            peer_ip = addr[0]
            if not self._limiter.acquire(peer_ip):
                conn.close()
                continue
            threading.Thread(target=self._handle, args=(conn, peer_ip), daemon=True).start()

    def _handle(self, conn: socket.socket, peer_ip: str) -> None:
        try:
            with conn:
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                deadline = time.monotonic() + 12.0
                try:
                    auth = recv_exact(conn, 60, deadline=deadline)
                    mode = auth[:4]
                    (stamp,) = struct.unpack("!d", auth[4:12])
                    nonce = auth[12:28]
                    tag = auth[28:60]
                    if mode not in {BENCH_MAGIC_PING, BENCH_MAGIC_BULK}:
                        return
                    expected = _bench_auth_tag(self.token, mode, stamp, nonce)
                    if not hmac.compare_digest(expected, tag):
                        return
                    self._replay.check_and_record(nonce, stamp)

                    if mode == BENCH_MAGIC_PING:
                        (count,) = struct.unpack("!I", recv_exact(conn, 4, deadline=deadline))
                        for _ in range(min(count, 50)):
                            ping_tok = recv_exact(conn, 8, deadline=deadline)
                            conn.sendall(ping_tok)
                    elif mode == BENCH_MAGIC_BULK:
                        (total_bytes,) = struct.unpack("!Q", recv_exact(conn, 8, deadline=deadline))
                        remaining = min(total_bytes, 32 * 1024 * 1024)
                        chunk = b"\x5a" * 65536
                        while remaining > 0:
                            if time.monotonic() > deadline:
                                return
                            to_send = chunk if remaining >= len(chunk) else chunk[:remaining]
                            conn.sendall(to_send)
                            remaining -= len(to_send)
                except (OSError, PermissionError, ConnectionError, TimeoutError):
                    pass
        finally:
            self._limiter.release(peer_ip)

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass


@dataclass
class LanBenchmarkResult:
    target_ip: str
    rtt_min_ms: float
    rtt_avg_ms: float
    rtt_max_ms: float
    jitter_ms: float
    throughput_mbps: float
    verdict_mic: str
    verdict_kvm: str
    verdict_display: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_ip": self.target_ip,
            "rtt_min_ms": round(self.rtt_min_ms, 2),
            "rtt_avg_ms": round(self.rtt_avg_ms, 2),
            "rtt_max_ms": round(self.rtt_max_ms, 2),
            "jitter_ms": round(self.jitter_ms, 2),
            "throughput_mbps": round(self.throughput_mbps, 1),
            "verdict_mic": self.verdict_mic,
            "verdict_kvm": self.verdict_kvm,
            "verdict_display": self.verdict_display,
        }


def run_lan_benchmark(
    target_ip: str,
    bench_port: int,
    token: str,
    ping_count: int = 12,
    bulk_megabytes: int = 16,
    timeout: float = 8.0,
) -> LanBenchmarkResult:
    """Measure authenticated peer-to-peer LAN RTT, jitter, and throughput (Mbps)."""
    validate_pair_token(token)
    ping_count = max(1, min(int(ping_count), 50))
    bulk_megabytes = max(1, min(int(bulk_megabytes), 32))

    samples_ms: list[float] = []
    with socket.create_connection((target_ip, bench_port), timeout=timeout) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        deadline = time.monotonic() + timeout
        stamp = time.time()
        nonce = os.urandom(16)
        tag = _bench_auth_tag(token, BENCH_MAGIC_PING, stamp, nonce)
        sock.sendall(BENCH_MAGIC_PING + struct.pack("!d", stamp) + nonce + tag + struct.pack("!I", ping_count))
        for i in range(ping_count):
            payload = struct.pack("!Q", i)
            t0 = time.perf_counter()
            sock.sendall(payload)
            echo = recv_exact(sock, 8, deadline=deadline)
            t1 = time.perf_counter()
            if echo != payload:
                raise ValueError("Ping payload mismatch")
            samples_ms.append((t1 - t0) * 1000.0)

    total_bytes = bulk_megabytes * 1024 * 1024
    with socket.create_connection((target_ip, bench_port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        stamp = time.time()
        nonce = os.urandom(16)
        tag = _bench_auth_tag(token, BENCH_MAGIC_BULK, stamp, nonce)
        t0 = time.perf_counter()
        sock.sendall(BENCH_MAGIC_BULK + struct.pack("!d", stamp) + nonce + tag + struct.pack("!Q", total_bytes))
        received = 0
        deadline = time.monotonic() + max(timeout, 12.0)
        while received < total_bytes:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            sock.settimeout(rem)
            chunk = sock.recv(65536)
            if not chunk:
                break
            received += len(chunk)
        elapsed = max(time.perf_counter() - t0, 1e-6)
        if received < total_bytes:
            raise PermissionError("Benchmark rejected by peer (check pair_token)")

    throughput_mbps = (received * 8.0) / (elapsed * 1_000_000.0)
    rtt_min = min(samples_ms)
    rtt_avg = statistics.mean(samples_ms)
    rtt_max = max(samples_ms)
    jitter = statistics.pstdev(samples_ms) if len(samples_ms) > 1 else 0.0

    verdict_mic = "Seamless (imperceptible)" if rtt_avg < 15 and jitter < 8 else "Usable (minor Wi-Fi jitter)"
    verdict_kvm = "Seamless (instant cursor)" if rtt_avg < 10 and jitter < 5 else "Noticeable cursor drag"
    if throughput_mbps >= 80 and rtt_avg < 10:
        verdict_display = "Smooth 60 Hz extended screen"
    elif throughput_mbps >= 30 and rtt_avg < 20:
        verdict_display = "Good for 1080p/Retina productivity"
    else:
        verdict_display = "Congested Wi-Fi (check 5 GHz band)"

    return LanBenchmarkResult(
        target_ip=target_ip,
        rtt_min_ms=rtt_min,
        rtt_avg_ms=rtt_avg,
        rtt_max_ms=rtt_max,
        jitter_ms=jitter,
        throughput_mbps=throughput_mbps,
        verdict_mic=verdict_mic,
        verdict_kvm=verdict_kvm,
        verdict_display=verdict_display,
    )


class DiscoveryBeacon:
    """Encrypted, replay- & reflection-protected UDP LAN beacon (zero plaintext hostname leak)."""

    def __init__(
        self,
        port: int,
        role: str,
        node_name: str,
        token: str,
        rpc_port: int,
        bench_port: int,
        on_peer: Callable[[dict[str, Any], str], None],
    ) -> None:
        validate_pair_token(token)
        self.port = port
        self.role = role
        self.node_name = sanitize_node_name(node_name)
        self.token = token
        self.rpc_port = rpc_port
        self.bench_port = bench_port
        self.on_peer = on_peer
        self.instance_id = os.urandom(8)
        self._stop = threading.Event()
        self._replay = ReplayCache()
        self._listen_sock: socket.socket | None = None

    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except (AttributeError, OSError):
            pass
        sock.bind(("", self.port))
        sock.settimeout(0.5)
        self._listen_sock = sock

        threading.Thread(target=self._listen_loop, daemon=True, name="onepc-disc-rx").start()
        threading.Thread(target=self._broadcast_loop, daemon=True, name="onepc-disc-tx").start()

    def _listen_loop(self) -> None:
        assert self._listen_sock is not None
        while not self._stop.is_set():
            try:
                data, addr = self._listen_sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                body = open_message(
                    data,
                    self.token,
                    expected_direction=DIR_DISC,
                    reject_sender_id=self.instance_id,
                    replay_cache=self._replay,
                    key_scope=b"disc",
                )
                if body.get("magic") != MAGIC or body.get("role") == self.role:
                    continue
                body["node_name"] = sanitize_node_name(str(body.get("node_name") or ""))
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError, PermissionError):
                continue
            self.on_peer(body, addr[0])

    def _broadcast_loop(self) -> None:
        tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tx.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            while not self._stop.is_set():
                body = {
                    "magic": MAGIC,
                    "role": self.role,
                    "node_name": self.node_name,
                    "rpc_port": self.rpc_port,
                    "bench_port": self.bench_port,
                }
                packet = seal_message(
                    body,
                    self.token,
                    direction=DIR_DISC,
                    sender_id=self.instance_id,
                    key_scope=b"disc",
                )
                try:
                    tx.sendto(packet, ("255.255.255.255", self.port))
                except OSError:
                    pass
                self._stop.wait(2.5)
        finally:
            tx.close()

    def stop(self) -> None:
        self._stop.set()
        if self._listen_sock:
            try:
                self._listen_sock.close()
            except OSError:
                pass
