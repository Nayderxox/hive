"""Encrypted, replay-protected LAN RPC, authenticated discovery, and local throughput benchmark.

Wire Security (ONEPC_V2):
- Key separation via HMAC-SHA256 subkeys derived from `pair_token` (enc, mac, discovery, bench).
- Authenticated encryption (Encrypt-then-MAC): HMAC-SHA256 CTR keystream with fresh 128-bit CSPRNG
  nonce per message + constant-time HMAC-SHA256 tag verified BEFORE decryption.
- Replay protection: UTC timestamp freshness (+/-30s) + bounded in-memory seen-nonce cache.
- Zero third-party dependencies (100% Python 3.9+ stdlib).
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
FRAME_HEADER_MAGIC = b"OPC2"
BENCH_MAGIC_PING = b"PING"
BENCH_MAGIC_BULK = b"BULK"
MAX_CLOCK_SKEW_SECONDS = 30.0
REPLAY_TTL_SECONDS = 90.0
MAX_REPLAY_ENTRIES = 4096


def _derive_subkey(token: str, purpose: bytes) -> bytes:
    validate_pair_token(token)
    return hmac.new(token.encode("utf-8"), b"onepc-kdf-v2:" + purpose, hashlib.sha256).digest()


def _xor_keystream(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    """Standard HMAC-SHA256 PRF in CTR mode (NIST SP 800-108 style keystream)."""
    out = bytearray(len(data))
    mv = memoryview(data)
    block_idx = 0
    pos = 0
    total = len(data)
    while pos < total:
        ks = hmac.new(enc_key, nonce + struct.pack("!I", block_idx), hashlib.sha256).digest()
        chunk_len = min(32, total - pos)
        for i in range(chunk_len):
            out[pos + i] = mv[pos + i] ^ ks[i]
        pos += chunk_len
        block_idx += 1
    return bytes(out)


class ReplayCache:
    """Thread-safe bounded sliding-window cache rejecting replayed nonces."""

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
                    # Evict oldest half if flooded within TTL window
                    oldest = sorted(self._seen.items(), key=lambda kv: kv[1])[len(self._seen) // 2 :]
                    self._seen = dict(oldest)
            if nonce in self._seen:
                raise PermissionError("Replayed nonce rejected")
            self._seen[nonce] = cur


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


def seal_message(message: dict[str, Any], token: str, ts: float | None = None) -> bytes:
    """Encrypt and authenticate a JSON dict using Encrypt-then-MAC (ONEPC_V2)."""
    enc_key = _derive_subkey(token, b"rpc-enc")
    mac_key = _derive_subkey(token, b"rpc-mac")
    plaintext = json.dumps(message, separators=(",", ":")).encode("utf-8")
    nonce = os.urandom(16)
    stamp = time.time() if ts is None else ts
    ciphertext = _xor_keystream(enc_key, nonce, plaintext)
    header = FRAME_HEADER_MAGIC + struct.pack("!d", stamp) + nonce
    tag = hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()
    return header + tag + ciphertext


def open_message(
    raw: bytes,
    token: str,
    replay_cache: ReplayCache | None = _DEFAULT_REPLAY_CACHE,
) -> dict[str, Any]:
    """Verify MAC, freshness, and nonce uniqueness BEFORE decrypting."""
    # Minimum size: 4 (magic) + 8 (ts) + 16 (nonce) + 32 (tag) = 60 bytes
    if len(raw) < 60 or raw[:4] != FRAME_HEADER_MAGIC:
        raise PermissionError("Malformed or unencrypted ONEPC_V2 frame")
    enc_key = _derive_subkey(token, b"rpc-enc")
    mac_key = _derive_subkey(token, b"rpc-mac")
    header = raw[:28]
    tag = raw[28:60]
    ciphertext = raw[60:]

    expected_tag = hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(expected_tag, tag):
        raise PermissionError("Invalid pair token or tampered frame")

    (stamp,) = struct.unpack("!d", header[4:12])
    nonce = header[12:28]
    if replay_cache is not None:
        replay_cache.check_and_record(nonce, stamp)

    plaintext = _xor_keystream(enc_key, nonce, ciphertext)
    obj = json.loads(plaintext.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("RPC frame body must be a JSON object")
    return obj


def send_frame(sock: socket.socket, message: dict[str, Any], token: str) -> None:
    sealed = seal_message(message, token)
    sock.sendall(struct.pack("!I", len(sealed)) + sealed)


def recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise ConnectionError("Peer closed connection")
        buf.extend(chunk)
    return bytes(buf)


def recv_frame(
    sock: socket.socket,
    token: str,
    max_bytes: int = 24 * 1024 * 1024,
    replay_cache: ReplayCache | None = _DEFAULT_REPLAY_CACHE,
) -> dict[str, Any]:
    header = recv_exact(sock, 4)
    (length,) = struct.unpack("!I", header)
    if length < 60 or length > max_bytes:
        raise ValueError(f"Invalid frame size: {length}")
    raw = recv_exact(sock, length)
    return open_message(raw, token, replay_cache=replay_cache)


def rpc_call(
    host: str,
    port: int,
    token: str,
    method: str,
    params: dict[str, Any] | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        send_frame(sock, {"method": method, "params": params or {}}, token)
        return recv_frame(sock, token)


class RpcServer:
    """Encrypted, replay-protected, concurrency-bounded TCP JSON-RPC server."""

    def __init__(
        self,
        bind_host: str,
        port: int,
        token: str,
        handler: Callable[[str, dict[str, Any], str], dict[str, Any]],
        max_concurrent: int = 16,
    ) -> None:
        validate_pair_token(token)
        self.bind_host = bind_host
        self.port = port
        self.token = token
        self.handler = handler
        self._stop = threading.Event()
        self._sem = threading.BoundedSemaphore(max_concurrent)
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
            if not self._sem.acquire(blocking=False):
                conn.close()
                continue
            threading.Thread(
                target=self._handle_client,
                args=(conn, addr[0]),
                daemon=True,
            ).start()

    def _handle_client(self, conn: socket.socket, peer_ip: str) -> None:
        try:
            with conn:
                conn.settimeout(10.0)
                try:
                    req = recv_frame(conn, self.token, replay_cache=self._replay)
                except PermissionError:
                    # Drop unauthenticated/tampered connections silently without oracle detail
                    return
                try:
                    method = str(req.get("method", ""))
                    params = req.get("params") or {}
                    if not isinstance(params, dict):
                        raise ValueError("params must be an object")
                    result = self.handler(method, params, peer_ip)
                    send_frame(conn, {"ok": True, "result": result}, self.token)
                except Exception as exc:  # noqa: BLE001
                    try:
                        send_frame(conn, {"ok": False, "error": str(exc)}, self.token)
                    except OSError:
                        pass
        finally:
            self._sem.release()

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
    """Authenticated LAN RTT + raw throughput server (prevents unauthenticated LAN DoS)."""

    def __init__(self, bind_host: str, port: int, token: str, max_concurrent: int = 4) -> None:
        validate_pair_token(token)
        self.bind_host = bind_host
        self.port = port
        self.token = token
        self._stop = threading.Event()
        self._sem = threading.BoundedSemaphore(max_concurrent)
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
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self._sem.acquire(blocking=False):
                conn.close()
                continue
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            with conn:
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                conn.settimeout(10.0)
                try:
                    # Auth header: 4 (mode) + 8 (ts) + 16 (nonce) + 32 (hmac) = 60 bytes
                    auth = recv_exact(conn, 60)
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
                        (count,) = struct.unpack("!I", recv_exact(conn, 4))
                        for _ in range(min(count, 50)):
                            ping_tok = recv_exact(conn, 8)
                            conn.sendall(ping_tok)
                    elif mode == BENCH_MAGIC_BULK:
                        (total_bytes,) = struct.unpack("!Q", recv_exact(conn, 8))
                        remaining = min(total_bytes, 32 * 1024 * 1024)
                        chunk = b"\x5a" * 65536
                        while remaining > 0:
                            to_send = chunk if remaining >= len(chunk) else chunk[:remaining]
                            conn.sendall(to_send)
                            remaining -= len(to_send)
                except (OSError, PermissionError, ConnectionError):
                    pass
        finally:
            self._sem.release()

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
        sock.settimeout(timeout)
        stamp = time.time()
        nonce = os.urandom(16)
        tag = _bench_auth_tag(token, BENCH_MAGIC_PING, stamp, nonce)
        sock.sendall(BENCH_MAGIC_PING + struct.pack("!d", stamp) + nonce + tag + struct.pack("!I", ping_count))
        for i in range(ping_count):
            payload = struct.pack("!Q", i)
            t0 = time.perf_counter()
            sock.sendall(payload)
            echo = recv_exact(sock, 8)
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
        while received < total_bytes:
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


def _sign_beacon(token: str, body: dict[str, Any]) -> str:
    disc_key = _derive_subkey(token, b"discovery-v2")
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(disc_key, canonical, hashlib.sha256).hexdigest()


class DiscoveryBeacon:
    """HMAC-authenticated UDP LAN beacon (drops spoofed/unpaired devices silently)."""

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
                envelope = json.loads(data.decode("utf-8"))
                if not isinstance(envelope, dict):
                    continue
                sig = str(envelope.get("sig") or "")
                body = envelope.get("body")
                if not isinstance(body, dict) or body.get("magic") != MAGIC:
                    continue
                if body.get("role") == self.role:
                    continue
                expected = _sign_beacon(self.token, body)
                if not hmac.compare_digest(expected, sig):
                    continue
                nonce_hex = str(body.get("nonce") or "")
                stamp = float(body.get("ts") or 0.0)
                self._replay.check_and_record(bytes.fromhex(nonce_hex), stamp)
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
                    "ip": get_primary_lan_ip(),
                    "rpc_port": self.rpc_port,
                    "bench_port": self.bench_port,
                    "ts": time.time(),
                    "nonce": os.urandom(16).hex(),
                }
                payload = json.dumps(
                    {"sig": _sign_beacon(self.token, body), "body": body},
                    separators=(",", ":"),
                ).encode("utf-8")
                try:
                    tx.sendto(payload, ("255.255.255.255", self.port))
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
