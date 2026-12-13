# Security Architecture & Threat Model

Hive is engineered for **private LANs** while defending in depth against **untrusted / shared Wi-Fi networks** (e.g., university or cafe networks), **malicious browser tabs**, **other local OS accounts on a shared machine**, and **shell-history / process-list secret leaks**.

## Explicit Trust Boundaries
- **In scope (defended against):**
  - Passive eavesdroppers and active MITM, replay, reflection, amplification, or Slowloris attackers on the local Wi-Fi or LAN.
  - Malicious web pages open in your browser attempting CSRF, cross-origin requests, or DNS rebinding against `127.0.0.1:47822`.
  - Other local OS user accounts on the same machine probing `http://127.0.0.1:47822` (blocked by per-boot session authentication and owner-only config/runtime file permissions).
  - Accidental exposure during screen-sharing or screenshots (server-side Privacy Mode masks LAN IPs and SSH username by default).
- **Out of scope:**
  - Malicious code already executing **as your own local OS user** on Windows or macOS (that code already has read access to `~/.hive/config.json`, `~/.ssh/`, and OS input/audio APIs; OS-user privilege separation is the boundary).

---

## Controls Implemented

### 1. Wire Encryption, Integrity, Anti-Replay & Anti-Reflection (`HIVE_V4`)
All TCP RPC traffic (`47821`), authenticated LAN benchmarks (`47823`), and UDP discovery beacons (`47820`) use standard JDK 21 JCE primitives (`javax.crypto`):
- **Key derivation & `KeyRing` caching:** RFC 5869 **HKDF-SHA256** (`HmacSHA256` Extract-and-Expand, salt `hive-v4-hkdf-salt-2026`, info prefix `hive-v4:`) from a 256-bit `pair_token` stored in `~/.hive/config.json` with strict domain separation (`rpc-aead`, `rpc-hdr`, `disc-aead`, `disc-hdr`, `bench-auth`). Derived subkeys are cached per-token in an immutable `HiveCrypto.KeyRing`.
- **Authenticated encryption:** RFC 8439 **ChaCha20-Poly1305** with fresh 96-bit CSPRNG nonces (`SecureRandom`) and the full 37-byte header core (including 64-bit `long` UTC epoch-ms timestamp) bound as Associated Data (AAD).
- **Two-stage authenticated framing (anti-RAM-amplification DoS):** Receiver reads the fixed **69-byte header** (`"HIV4"` + direction + 8B `senderId` + 8B `timestampMs` + 12B `nonce` + 4B unsigned `ctLen` + 32B `HMAC-SHA256`), authenticates the header MAC in constant time (`MessageDigest.isEqual`), verifies direction, anti-reflection `senderId`, ciphertext length bounds, `±30s` timestamp skew, and replay cache **before reading or allocating ciphertext payload bytes**.
- **Monotonic fail-closed `ReplayCache`:** Tracks seen nonces using monotonic `System.nanoTime()` expiration (immune to NTP wall-clock jumps). Active (unexpired) nonces are **never evicted** under load; if the cache saturates with unexpired entries, new requests fail closed until entries naturally expire.
- **Unified 76-byte signed `BenchV4` (`47823`) & write-side Slowloris watchdog:** Both ping (`"BPNG"`) and bulk (`"BBLK"`) requests authenticate every server-work parameter (`magic || senderId || timestampMs || nonce16 || param`) with `HMAC-SHA256` before executing, enforce anti-reflection and replay checks, and run under a scheduled deadline watchdog that closes sockets stalled inside blocking `OutputStream.write()` calls (blocking both read-side and write-side Slowloris).
- **Encrypted UDP Discovery (`47820`):** Broadcasts across active non-loopback IPv4 subnet broadcast addresses using ChaCha20-Poly1305 so hostnames/roles remain opaque on shared Wi-Fi; can be disabled at runtime with `--no-broadcast` or toggled live via `/api/config`.

### 2. Design Decision: Why `HIVE_V4` instead of TLS 1.3 / mTLS?
A common review question is why Hive implements a minimal AEAD framing protocol (`HIVE_V4`) instead of standard TLS 1.3 with mutual certificates (mTLS).

- **Why `HIVE_V4` fits Hive's two-machine personal LAN model:**
  1. **Zero-PKI single-secret pairing:** Two personal machines pair by pasting a single 256-bit `pair_token` via `hive pair` — no local Certificate Authority, X.509 SAN/IP renewal when DHCP leases change, Java `KeyStore` (`PKCS12`/`JKS`) password management, or certificate pinning UX.
  2. **Pre-body authenticated framing & UDP parity:** The same 69-byte `HIVE_V4` AEAD framing protects both TCP RPC and stateless UDP LAN discovery beacons (which standard TLS over TCP cannot encrypt) and authenticates payload lengths before body allocation.
  3. **Zero external crypto libraries:** Uses exclusively JDK 21's standard RFC 8439 `ChaCha20-Poly1305` and `HmacSHA256` providers (no custom ciphers or modes).
- **Explicit trade-offs (honest limitations):**
  - **No ephemeral forward secrecy:** Because `HIVE_V4` derives static subkeys from the pre-shared `pair_token` without an ephemeral X25519/ECDHE key exchange, an attacker who records LAN ciphertext *and later compromises `~/.hive/config.json`* could decrypt previously recorded frames.
  - **Mitigation & scope boundary:** Mitigated by keeping Hive strictly scoped to private LANs, storing `config.json` atomically with owner-only permissions (`0600` / Windows NTFS ACLs), and rotating `pair_token` via `hive pair` if compromise is suspected. For multi-tenant fleets, internet-facing services, or environments requiring forward secrecy, standard **TLS 1.3 with mTLS** (or WireGuard/Tailscale + mTLS) is the right choice.

### 3. Local Web Dashboard Hardening (`127.0.0.1:47822`)
- **Single-use 30-second bootstrap nonces:** Instead of placing the reusable `session_token` on the browser command line, Hive mints a single-use 256-bit bootstrap nonce valid for 30 monotonic seconds (`BootstrapTokenStore`). Navigating to `GET /?auth=<nonce>` burns the nonce immediately on first use, sets an independent `HttpOnly; SameSite=Strict; Path=/` session cookie, and `302` redirects to `/`. Replaying or reusing the nonce, presenting an expired nonce, or passing the raw `session_token` in `?auth=` returns `401 Unauthorized`. Single-instance re-attach (`hive app`) requests a fresh single-use nonce via `POST /api/auth/bootstrap` authenticated with `Authorization: Bearer` + `X-Hive-CSRF`.
- **Honest sub-second CLI launch boundary:** When launching Chrome/Edge in `--app=` mode, the single-use bootstrap URL (`/?auth=<nonce>`) is transiently visible in the local process argument list for the sub-second window before the browser issues its initial `GET` and burns the nonce. Any other local OS account racing that exact sub-second window before the browser connects could consume the single-use nonce instead (which would cause the user's browser tab to visibly receive `401`). Because the underlying `session_token` never touches browser CLI arguments or history, post-launch process-list inspection and browser history yield only an already-burned nonce.
- **Strict CSP, DNS-rebinding & CSRF controls:** `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`; strict `Host` allowlist (`127.0.0.1` / `localhost`); `Origin` and `Sec-Fetch-Site` enforcement; `Content-Type: application/json` (`415`); `X-Hive-CSRF` header (`403`); accurate `400`/`409`/`413`/`500`/`502` responses; zero `innerHTML` with dynamic data; server-side Privacy Mode hiding IPs and SSH username by default (raw `pair_token` is never returned over HTTP).

### 4. Fail-Closed Subprocess, KVM, Network & Filesystem Isolation
- **SSH-only fail-closed KVM:** Windows `deskflow-core` binds exclusively to `127.0.0.1:24800` and forwards over an authenticated OpenSSH reverse tunnel (`-o BatchMode=yes -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -- user@ip`). Unverified LAN TLS fallback (`checkPeerFingerprints=false`) has been completely removed on both host and satellite. Any startup failure (Deskflow exit, SSH tunnel exit, or failed satellite RPC) tears down all spawned subprocesses immediately.
- **Strict literal IP validator & SSRF lock:** Rejects hostnames without triggering DNS, rejects public IPs, rejects cloud metadata / link-local ranges (`169.254.0.0/16` and `fe80::/10`), and explicitly separates `allowLoopback` (`false` for peer config, SSH remote boot, USB/IP, and satellite RPCs; `true` only for KVM loopback and local integration tests).
- **Atomic owner-only secret files & safe inbox:** `SecureFiles` writes `config.json`, `runtime.json`, and Deskflow configs atomically via temp file + rename with owner-only permissions from birth (`0600` POSIX creation attributes and owner-only Windows NTFS ACLs via `AclFileAttributeView`). `FileInbox` writes incoming files atomically with `StandardOpenOption.CREATE_NEW`, blocking symlinks, path traversal (`/` and `\`), trailing dots/spaces, and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM0`–`COM9`, `LPT0`–`LPT9`).
- **Command-injection & log-forging defenses:** `mac_repo_dir` is validated against a strict POSIX path allowlist and single-quoted before remote SSH execution; macOS notifications pass arguments via `osascript` `on run argv` (zero AppleScript interpolation); Windows fallback browser launch uses `rundll32.exe url.dll,FileProtocolHandler` (never `cmd /c start`); log lines strip `\r`, `\n`, control, and Unicode bidi characters; subprocess execution (`ProcessUtil`) starts bounded stdout/stderr drainers before writing stdin to prevent pipe deadlocks and OOM.
- **Least-privilege Windows Firewall & pre-copy macOS verification:** `scripts/setup_windows.ps1` scopes rules strictly to `UDP 47820` and `TCP 47821,47823` bound to `java.exe`/`javaw.exe` on `LocalSubnet` and the **`Private`** profile by default (with explicit `-AllowPublicLocalSubnet` opt-in), and never removes unrelated Java `Block` rules. `scripts/setup_macos.sh` verifies Deskflow's pinned SHA-256 and runs `codesign --verify --deep --strict` + Apple Developer Team ID (`5QCJCX8C37`) **inside the mounted DMG before copying** via `ditto`.

---

## Residual Operational & Supply-Chain Trust Notes
- **Longcable third-party Homebrew tap:** `scripts/setup_macos.sh` installs Longcable via `brew install --cask sapd/longcable/longcable` (a third-party tap maintained by the Longcable author, not audited by Homebrew core, which prompts for `sudo` once for its virtual USB/CoreAudio driver). Users preferring manual verification can inspect or download releases directly from `https://github.com/Sapd/longcable/releases`.
- **USB/IP (`Longcable`, TCP `3240`):** Longcable manages its own LAN allowlist on macOS. Restrict Longcable's allowlist to your home subnet or Tailscale when travelling, and toggle microphone sharing off when unused.
- **Clipboard auto-sync:** Disabled by default (`clipboard_auto_sync: false`) so secrets copied from a password manager are not mirrored automatically.
- **Reporting vulnerabilities:** Open a GitHub Security Advisory rather than posting exploit details publicly.
