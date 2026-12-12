# Security Architecture & Threat Model

OnePC is designed for **private LANs** while still hardening against **untrusted / shared Wi-Fi networks** (e.g. university or cafe networks) and **malicious browser tabs** on the host PC.

## Controls Implemented

### 1. Wire Encryption & Replay Protection (`ONEPC_V2`)
- All TCP RPC traffic (`47821`) — including clipboard contents and dropped files — is protected using **Encrypt-then-MAC** derived from a 256-bit `pair_token` stored locally in `~/.onepc/config.json` (`0600` on POSIX):
  - Domain-separated HMAC-SHA256 subkeys (`rpc-enc`, `rpc-mac`, `discovery-v2`, `bench-auth`).
  - Fresh 128-bit CSPRNG nonce (`os.urandom(16)`) per frame with HMAC-SHA256 CTR stream encryption.
  - Constant-time HMAC-SHA256 tag verification **before** decryption.
  - Replay protection: `±30s` timestamp freshness window + bounded sliding-window seen-nonce cache.
- **Authenticated UDP Discovery (`47820`):** Unsigned, stale, or wrong-token LAN beacons are silently dropped so rogue LAN hosts cannot hijack `peer_ip` or `host_ip`.
- **Authenticated LAN Benchmark (`47823`):** Requires a fresh HMAC-signed header and enforces bounded concurrency (`max 4`) to prevent unauthenticated LAN bandwidth DoS.

### 2. Local Web Dashboard Hardening (`127.0.0.1:47822`)
- Binds strictly to **loopback (`127.0.0.1`)** — never reachable from the LAN.
- **DNS Rebinding Protection:** Rejects any request whose `Host` header is not `127.0.0.1:<port>` or `localhost:<port>`.
- **CSRF & Cross-Origin Protection:** Every `/api/*` endpoint (`GET` and `POST`) requires a per-boot 256-bit `X-OnePC-CSRF` token + strict `Origin` / `Sec-Fetch-Site` checks.
- **Zero DOM XSS:** All dynamic UI state (hostnames, USB device descriptors, logs, errors) is rendered strictly via `textContent` / DOM builders — never interpolated into `innerHTML` or inline event handlers.
- **Secret Isolation:** The full `pair_token` is never returned over HTTP (only a masked prefix/suffix hint).
- **Strict Security Headers & Body Cap:** `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and a hard 24 MiB request size limit.

### 3. Input Validation & Process Isolation
- **Deskflow INI Injection Prevention:** Hostnames and screen names are strictly validated against `^[A-Za-z0-9_-]{1,64}$` so untrusted strings cannot inject INI sections or `core/enterCommand`.
- **SSH Tunnel Isolation (`deskflow_ssh_tunnel: true`):** Windows `deskflow-core` binds **strictly to `127.0.0.1:24800`** (zero LAN exposure) and tunnels KVM traffic over an authenticated SSH reverse forward (`-o BatchMode=yes -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -- user@ip`).
- **Argument Injection Prevention:** All IPs, USB/IP `busid`s, port numbers, SSH usernames, and CLI labels are strictly validated before invoking any subprocess.
- **Traversal- & Symlink-Safe File Drop:** Incoming files are capped at 15 MiB, stripped of path components, never overwrite existing files, refuse symlinks, and verify resolved paths stay strictly inside `~/Downloads/OnePC-Inbox`.

## Residual Risks & Recommendations
- **USB/IP (`Longcable`, port `3240`):** Longcable manages its own LAN allowlist on macOS. Keep Longcable's allowlist restricted to your home subnet or Tailscale when on public Wi-Fi, and toggle microphone sharing off when unused.
- **SSH Host Keys:** Connect once interactively via `ssh <user>@<mac-ip>` so your Mac's Ed25519 host key is pinned in Windows `~/.ssh/known_hosts` (`StrictHostKeyChecking=yes` rejects MITM attempts).
- **Secrets:** Never commit `~/.onepc/config.json` or share your `pair_token`.
