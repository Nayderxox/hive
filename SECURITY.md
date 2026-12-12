# Security Architecture & Threat Model

OnePC is engineered for **private LANs** while defending in depth against **untrusted / shared Wi-Fi networks** (e.g., university or cafe networks), **malicious browser tabs**, and **local process/history snooping**.

## Threat Model & Implemented Defences

### 1. Wire Confidentiality, Integrity, Anti-Replay & Anti-Reflection (`ONEPC_V2`)
All TCP RPC traffic (`47821`) — including clipboard transfers, dropped files, telemetry, and hardware control commands — uses a zero-dependency Encrypt-then-MAC protocol derived from a 256-bit `pair_token` stored in `~/.onepc/config.json` (`0600` on POSIX):
- **Key separation:** Distinct HMAC-SHA256 subkeys derived for `rpc-enc`, `rpc-mac`, `disc-enc`, `disc-mac`, and `bench-auth`.
- **Two-stage authenticated framing (anti-RAM-amplification DoS):**
  1. Receiver reads only the fixed **73-byte header** (`magic || direction || sender_id || ts || nonce || body_len || header_mac`).
  2. `header_mac` is verified in constant time (`hmac.compare_digest`), followed by direction, sender-ID, size limit, timestamp freshness (`±30s`), and seen-nonce replay checks **before allocating or reading a single byte of payload**.
  3. Only after the header authenticates does the receiver read `body_len` bytes of ciphertext + 32-byte `body_mac` (`HMAC-SHA256(mac_key, b"BODY:" || header_core || ciphertext)`), verifying `body_mac` before decrypting via HMAC-SHA256 CTR (Bellare-Namprempre Encrypt-then-MAC).
- **Anti-reflection:** Every frame binds a direction byte (`DIR_REQ` vs `DIR_RES`) and a random 64-bit per-process `sender_id`. Servers reject any frame matching their own `sender_id` or wrong direction.
- **Anti-Slowloris & connection exhaustion:** Every socket read enforces a **total wall-clock deadline** (not a per-packet idle timeout) plus global and per-source-IP concurrent connection caps.
- **Encrypted UDP Discovery (`47820`):** Discovery beacons are encrypted with `ONEPC_V2` (`key_scope=b"disc"`) so hostnames and roles are opaque on shared Wi-Fi, and rogue/spoofed LAN hosts cannot hijack `peer_ip` or `host_ip`. Broadcasts can also be disabled completely with `--no-broadcast`.
- **Authenticated Benchmark (`47823`):** Requires a fresh HMAC-authenticated header with replay protection and bounded concurrency (`max 4`, `max 2` per IP).

### 2. Local Web Dashboard Hardening (`127.0.0.1:47822`)
- **Loopback-only bind** (`127.0.0.1`) with daemon threads and 10s socket timeouts.
- **Strict CSP (zero `'unsafe-inline'`):** `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` serving static assets from an explicit 3-file allowlist (`/` → `index.html`, `/styles.css`, `/app.js`).
- **DNS rebinding protection:** Rejects any request whose `Host` header is not `127.0.0.1:<port>` or `localhost:<port>`.
- **CSRF & cross-origin protection:** Every `/api/*` call requires a per-boot 256-bit `X-OnePC-CSRF` token, valid `Origin`/`Sec-Fetch-Site`, and `Content-Type: application/json` on `POST`.
- **Zero DOM XSS:** All dynamic text is written via `textContent` and DOM element builders; never interpolated into `innerHTML` or inline event attributes.
- **Streamer / Privacy Mode:** Enabled by default to mask LAN IPs, SSH username, and token hint during screen-shares or screenshots. The full `pair_token` is never exposed over HTTP.

### 3. Fail-Closed Subprocess, KVM, and Filesystem Isolation
- **Fail-closed KVM transport:** When `deskflow_ssh_tunnel` is enabled (default), Windows `deskflow-core` binds **strictly to `127.0.0.1:24800`** (zero LAN exposure) and tunnels over SSH (`-o BatchMode=yes -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -- user@ip`). If `mac_ssh_user` is missing, KVM refuses to start rather than silently downgrading to plaintext `0.0.0.0`.
- **SSRF-locked satellite:** `kvm_start`, `screen_start`, and `micbridge` accept **only** the authenticated calling host's LAN IP (or `127.0.0.1` for SSH-tunneled KVM) — never arbitrary hostnames or public internet IPs.
- **INI / CLI injection prevention:** All hostnames (`^[A-Za-z0-9_-]{1,64}$`), SSH usernames, private/Tailscale-only peer IPs, USB `busid`s, and CLI labels are strictly validated in `onepc/security.py`.
- **Symlink- & traversal-safe file drop:** Files are capped at 15 MiB (enforced prior to base64 decoding), stripped of path components, auto-renamed to prevent overwrites, reject symlinks, and verify resolved destinations remain inside `~/Downloads/OnePC-Inbox`.
- **Secret & log hygiene:** Interactive `onepc pair` uses `getpass()` (never hits shell history or `ps aux`); child process logs rotate at 2 MiB with `0600` POSIX permissions; clipboard payloads are never logged.

## Residual Operational Notes
- **USB/IP (`Longcable`, port `3240`):** Longcable enforces its own LAN allowlist on macOS. Keep its allowlist scoped to your home LAN or Tailscale when travelling, and switch mic sharing off when not needed.
- **Clipboard auto-sync:** Disabled by default (`clipboard_auto_sync: false`) so passwords copied from a password manager aren't automatically mirrored to the secondary machine.
- **Reporting vulnerabilities:** Open a private security advisory or issue on GitHub rather than posting live exploit details publicly.
