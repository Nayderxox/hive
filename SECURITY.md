# Security Architecture & Threat Model

Hive is engineered for **private LANs** while defending in depth against **untrusted / shared Wi-Fi networks** (e.g., university or cafe networks), **malicious browser tabs**, **other local OS accounts on a shared machine**, and **shell-history / process-list secret leaks**.

## Explicit Trust Boundaries
- **In scope (defended against):**
  - Passive eavesdroppers and active MITM/replay/reflection attackers on the local Wi-Fi or LAN.
  - Malicious web pages open in your browser attempting CSRF, cross-origin requests, or DNS rebinding against `127.0.0.1:47822`.
  - Other local OS user accounts on the same machine probing `http://127.0.0.1:47822` (blocked by per-boot session token authentication).
  - Accidental exposure during screen-sharing or screenshots (server-side Privacy Mode masks LAN IPs and SSH username by default).
- **Out of scope:**
  - Malicious code already executing **as your own local OS user** on Windows or macOS (that code already has read access to `~/.hive/config.json`, `~/.ssh/`, and OS input/audio APIs; OS-user privilege separation is the boundary).

## Controls Implemented

### 1. Wire Encryption, Integrity, Anti-Replay & Anti-Reflection (`HIVE_V3`)
All TCP RPC traffic (`47821`) and UDP discovery beacons (`47820`) use vetted standard primitives via the standard Java 21 JCE (`javax.crypto`):
- **Key derivation:** RFC 5869 **HKDF-SHA256** (`HmacSHA256` Extract-and-Expand) from a 256-bit `pair_token` stored in `~/.hive/config.json` (`0600` on POSIX) with distinct domain separation (`rpc-aead`, `rpc-hdr`, `disc-aead`, `disc-hdr`, `bench-auth`).
- **Authenticated encryption:** RFC 8439 **ChaCha20-Poly1305** with fresh 96-bit CSPRNG nonces (`SecureRandom`) and the full 37-byte header bound as Associated Data (AAD).
- **Two-stage authenticated framing (anti-RAM-amplification DoS):** Receiver authenticates the fixed **69-byte header** (`HmacSHA256`, constant-time `MessageDigest.isEqual`) and validates direction, sender ID, unsigned 32-bit size bounds, timestamp freshness (`±30s`), and seen-nonce cache **before reading or allocating ciphertext payload bytes**.
- **Anti-reflection:** Every frame carries a direction byte (`DIR_REQ` / `DIR_RES` / `DIR_DISC`) and an 8-byte per-process `sender_id`; servers reject frames matching their own `sender_id` or wrong direction.
- **Anti-Slowloris & connection caps:** Total wall-clock deadlines on all socket reads (`Protocol.recvExact`) plus global and per-IP concurrent connection limits (`PerIpLimiter`).
- **Encrypted UDP Discovery (`47820`):** Discovery beacons are ChaCha20-Poly1305 encrypted so hostnames/roles are opaque on shared Wi-Fi; broadcast can also be disabled with `--no-broadcast`.
- **Authenticated Benchmark (`47823`):** Requires a fresh HMAC-authenticated header with replay protection and per-IP connection limits.

### 2. Local Web Dashboard Hardening (`127.0.0.1:47822`)
- **Session authentication:** Per-boot 256-bit `session_token` printed only to the launching user's terminal (`http://127.0.0.1:47822/?auth=<token>` → sets `HttpOnly; SameSite=Strict` session cookie and `302` redirects to `/`). Requests without a valid session cookie or `Authorization: Bearer` header return **`401 Unauthorized`**, preventing unauthenticated local processes from reading `/` or scraping the CSRF token.
- **Strict CSP (zero `'unsafe-inline'`):** `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` serving static assets from an explicit bundled allowlist.
- **DNS rebinding & CSRF protection:** Strict `Host` allowlist (`127.0.0.1` / `localhost`), `Origin` / `Sec-Fetch-Site` validation, `Content-Type: application/json` enforcement on `POST`, and per-boot `X-Hive-CSRF` header verification.
- **Zero DOM XSS:** All dynamic text is written via `textContent` / DOM builders (zero `innerHTML` with dynamic data).
- **Server-side Privacy Mode:** `GET /api/status` redacts host IP, peer IP, SSH username, and token hint **on the server** unless `?reveal=1` is explicitly requested by an authenticated session. The raw `pair_token` is never returned over HTTP.

### 3. Fail-Closed Subprocess, KVM, Supply-Chain & Filesystem Isolation
- **Fail-closed KVM over OpenSSH:** When `deskflow_ssh_tunnel` is enabled (default), Windows `deskflow-core` binds strictly to `127.0.0.1:24800` and tunnels over an authenticated OpenSSH reverse forward (`-o BatchMode=yes -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -- user@ip`). Missing `mac_ssh_user` fails closed rather than downgrading to plaintext `0.0.0.0`.
- **SSRF-locked satellite & literal IP validator:** `kvm_start`, `screen_start`, and `micbridge` accept only the authenticated calling host's LAN IP (or `127.0.0.1` for SSH-tunneled KVM) and reject hostnames and public internet IPs without triggering DNS resolution.
- **Pinned installer verification:** `setup_windows.ps1` pins exact versions + SHA-256 digests for `usbip-win2`, `Apollo`, and `Deskflow`, and verifies the `usbip-win2` Authenticode publisher (`CN=Cloudyne Systems (Scheibling Consulting AB)`). `setup_macos.sh` pins Deskflow `v1.27.0` SHA-256 digests and verifies `codesign --verify --deep --strict` + Apple Developer Team ID (`5QCJCX8C37`).
- **Safe file inbox & secret hygiene:** Incoming files are capped at 15 MiB prior to base64 decoding, reject symlinks and path traversal (`/` and `\`), and auto-deduplicate instead of overwriting. Interactive `hive pair` uses `System.console().readPassword()` so tokens never hit shell history or `ps aux`; logs rotate at 2 MiB (`0600` on POSIX); clipboard text is never logged.

## Residual Operational Notes
- **USB/IP (`Longcable`, port `3240`):** Longcable manages its own LAN allowlist on macOS. Restrict Longcable's allowlist to your home subnet or Tailscale when travelling, and toggle microphone sharing off when unused.
- **Clipboard auto-sync:** Disabled by default (`clipboard_auto_sync: false`) so passwords copied from a password manager aren't mirrored automatically.
- **Reporting vulnerabilities:** Open a GitHub Security Advisory rather than posting exploit details publicly.
