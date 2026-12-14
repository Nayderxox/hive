<p align="left">
  <img src="src/main/resources/assets/hive.png" alt="Hive icon" width="56" height="56" align="left">
</p>

# Hive

[![CI](https://github.com/Nayderxox/hive/actions/workflows/ci.yml/badge.svg)](https://github.com/Nayderxox/hive/actions/workflows/ci.yml)
[![Release v2.0.0](https://img.shields.io/badge/release-v2.0.0-blue.svg)](https://github.com/Nayderxox/hive/releases)
[![Java 21+](https://img.shields.io/badge/java-21%2B-orange.svg)](https://adoptium.net/)
[![Maven](https://img.shields.io/badge/build-Maven%203.9%2B-C71A36.svg)](pom.xml)
[![Zero Runtime Deps](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](pom.xml)
[![Crypto: HIVE_V4 ChaCha20-Poly1305](https://img.shields.io/badge/crypto-HIVE__V4%20ChaCha20--Poly1305-blue.svg)](SECURITY.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Zero-dependency Java 21 Windows 11 (primary) + macOS (satellite) unified desktop orchestrator over LAN.**

Hive unifies a Windows PC and a MacBook into one workstation — mounting the Mac's built-in microphone natively into Windows Device Manager (for Discord/games), sliding your Windows mouse and keyboard across to macOS over an authenticated OpenSSH reverse tunnel, extending your Windows desktop onto the Mac screen, and sharing clipboard/files over a hardened **`HIVE_V4` ChaCha20-Poly1305 + HKDF-SHA256** control plane powered entirely by standard JDK 21 APIs.

---

## Architecture

```mermaid
flowchart LR
    subgraph WIN["Windows 11 (Default Primary Host)"]
        UI["Loopback Web UI\n127.0.0.1:47822\nSingle-Use 30s Bootstrap -> HttpOnly Cookie\nStrict CSP + CSRF + Server-Side Privacy Mode"]
        HOST["dev.hive.host.HiveHost\nCohesive Controllers (Mic, Workspace,\nClipboard, Lock-Free Status)"]
        USB["usbip-win2\nWHQL-signed Driver"]
        DF_S["Deskflow 1.27 Server\n127.0.0.1:24800 ONLY"]
        APO["Apollo\nVirtual Display Host"]
        UI --> HOST
        HOST --> USB
        HOST --> DF_S
        HOST --> APO
    end

    subgraph MAC["macOS (Satellite)"]
        SAT["dev.hive.satellite.HiveSatellite\nMedia Controller + Telemetry + FileInbox"]
        LC["Longcable\nCoreAudio Virtual USB Mic"]
        DF_C["Deskflow 1.27 Client\n127.0.0.1:24800 ONLY"]
        ML["Moonlight\nExtended Screen Client"]
        SAT --> LC
        SAT --> DF_C
        SAT --> ML
    end

    HOST <-->|"HIVE_V4 (TCP 47821 / Bench TCP 47823 / UDP 47820)\nChaCha20-Poly1305 + HKDF-SHA256 KeyRing\nFail-Closed ReplayCache · Anti-Reflection · Read/Write Slowloris Guards"| SAT
    USB <-->|"USB/IP Zero-Copy (TCP 3240)\nDevice Manager Mic + USB Peripherals"| LC
    DF_S <-->|"SSH-Only Reverse Tunnel (TCP 22)\nStrictHostKeyChecking=yes · Loopback-Only Forwarding"| DF_C
    APO <-->|"Hardware-Encoded LAN Stream\nVirtual Display + Optional Audio"| ML
```

## Key Engineering & Security Decisions
- **Zero Runtime Dependencies (Pure Java 21):** Built solely with standard JDK 21 APIs (`javax.crypto.Cipher` ChaCha20-Poly1305, `HmacSHA256` RFC 5869 HKDF, `jdk.httpserver`, `java.net.http`, virtual threads, Java 21 `record`/`enum`). Only JUnit 5 is used in `test` scope.
- **Why LAN instead of a USB-C cable?** Standard USB 3.2 Type-C ports on Windows laptops are host-to-device and cannot form a host-to-host data bridge without USB4/Thunderbolt networking. Over local 5 GHz Wi-Fi ↔ 1 Gbps Ethernet, real peer-to-peer latency is ~5 ms (300+ Mbps) — imperceptible for Discord voice, cursor KVM, and 60 Hz extended displays.
- **Hardened `HIVE_V4` Wire Protocol (`ChaCha20-Poly1305` + `HKDF-SHA256`):** Uses RFC 8439 `ChaCha20-Poly1305`, RFC 5869 `HKDF-SHA256` with per-token `KeyRing` subkey caching, 64-bit `long` UTC epoch-ms timestamps, a 69-byte pre-body header MAC (blocks unauthenticated RAM amplification), direction + `senderId` reflection protection, a monotonic-clock **fail-closed `ReplayCache`** (never evicts active nonces under load), and a unified 76-byte MAC-authenticated `BenchV4` header with a write-side Slowloris watchdog.
- **Strict 256-Bit Hex Pairing & Hidden Secret Entry:** Enforces 64-character (256-bit) hexadecimal `pair_token` values with low-entropy/repeating-pattern rejection, refuses silent fallback to visible token prompts when no hidden `Console` is available (supporting `HIVE_PAIR_TOKEN` or explicit `--token-stdin`), and provides explicit migration (`--migrate-token`) and rotation (`--rotate-token`).
- **Explicit Microphone & Workspace State Machines:**
  - **Microphone (`MicState`):** Transitions explicitly through `disconnected`, `connecting`, `waiting_for_sharing`, `waiting_for_device`, `attaching`, `active`, `disconnecting`, and `failed` — distinguishing Longcable installation, macOS sharing toggle, USB/IP device export, and verified local port attachment while propagating failed `mic_start` RPCs and cleaning up partial connections on failure, reconnect, or disconnect.
  - **Workspace (`WorkspaceTransitionState`):** Transitions through `idle`, `transitioning`, `operational`, `failed`, and `recovering` — verifying Windows Apollo startup (`sc start` + `RUNNING` state) and macOS Moonlight/Deskflow post-launch health, tearing down both local and remote processes on failure, never reporting a failed mode as operational, and recovering cleanly via `Stop` or retry.
- **SSH-Only Fail-Closed KVM (`127.0.0.1`-only bind):** Hive binds `deskflow-core` strictly to `127.0.0.1:24800` on Windows and forwards it over an authenticated OpenSSH reverse tunnel (`StrictHostKeyChecking=yes`, `IdentitiesOnly=yes`). Unverified LAN TLS fallback (`checkPeerFingerprints=false`) is completely removed; missing `mac_ssh_user` or failed tunnel/RPC startup fails closed and cleans up all subprocesses.
- **Network Exposure & Firewall Hardening:** RPC (`47821`) and Bench (`47823`) default to `0.0.0.0` (overridable via `--bind` or `bind_address`) with pre-auth private-LAN source-IP filtering and per-IP/global concurrency limits; UDP discovery (`47820`) remains wildcard-bound unless disabled with `--no-broadcast`; the dashboard (`127.0.0.1:47822`) and Deskflow (`127.0.0.1:24800`) bind strictly to loopback. See [SECURITY.md](SECURITY.md) and `./scripts/setup_macos.sh --firewall-guidance` for Windows and macOS firewall rules.
- **Single-Use Bootstrap Dashboard, Clipboard Privacy & Streamer Safety:** Loopback-only (`127.0.0.1:47822`) UI exchanges a single-use 30-second bootstrap nonce (`GET /?auth=<nonce>`) into an independent `HttpOnly; SameSite=Strict` session cookie behind strict CSP, DNS-rebinding `Host` allowlist, `Origin`/`Sec-Fetch-Site`, `X-Hive-CSRF`, and **server-side Privacy Mode**. Clipboard auto-sync includes an immediate **Pause/Resume** control, header/card visibility, automatic sensitive-content blocking (keys, tokens, JWTs, credentials, cards, probable passwords), and zero clipboard content logging.
- **Atomic Owner-Only Persistence & Hardened Inbox:** Secrets (`config.json`, `runtime.json`) are written atomically via temp file + rename with owner-only creation permissions (`0600` POSIX attributes / Windows `AclFileAttributeView` NTFS ACLs). Incoming files use atomic `CREATE_NEW` writes in `FileInbox`, blocking path traversal, symlinks, trailing dots/spaces, and Windows reserved device names (`CON`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`).
- **Strict IP Allowlist & Runtime-Only CLI Overrides:** Rejects public IPs, hostnames, and link-local addresses (`169.254.0.0/16`, `fe80::/10`), keeping loopback disabled for LAN peers/SSH/USBIP. CLI overrides (`--peer`, `--host`, `--bind`, `--token`, `--dashboard-port`, `--no-broadcast`) apply only to the current process without mutating `config.json`.
- **Pinned Supply Chain & Build Quality Gates:** Setup scripts pin SHA-256 digests, verify `usbip-win2` Authenticode publisher (`Cloudyne Systems`), verify macOS `Deskflow.app` `codesign --verify --deep --strict` + Team ID (`5QCJCX8C37`) **before** copying via `ditto`, and scope Windows Firewall rules strictly to Hive's ports + Java binaries on the **`Private`** profile by default. Builds enforce `-Xlint:all -Werror`, Maven Enforcer (Java 21+, Maven 3.9+), Checkstyle, SpotBugs, JaCoCo, reproducible builds, and SHA-pinned GitHub Actions with `shellcheck`, `PSScriptAnalyzer`, and `node --check`.

See [SECURITY.md](SECURITY.md) for the complete threat model, trust boundaries, and the **"Why `HIVE_V4` instead of TLS 1.3 / mTLS?"** architecture decision record.

---

## Reproducible LAN Benchmark

Measured across a real home LAN:

| Metric | Measured Result | Conditions |
| :--- | :--- | :--- |
| **RTT (min / avg / max)** | **4.34 / 5.15 / 6.83 ms** | Windows 11 host (1 Gbps Ethernet) ↔ Apple Silicon macOS (5 GHz 80 MHz `802.11ac`, 526 Mbps PHY, −71 dBm RSSI) via home router |
| **Jitter (σ)** | **0.61 ms** | 15 consecutive `TCP_NODELAY` 8-byte echo probes |
| **Sustained Throughput** | **306.7 Mbps** | Authenticated 16 MiB TCP bulk transfer (~10× headroom for 25 Mbps 60 Hz display stream; ~200× headroom for 48 kHz voice) |

Reproduce on your own LAN once both machines are paired:
```powershell
.\hive.cmd bench <MAC_LAN_IP> --pings 15 --mb 16
```

---

## Quick Start

### 1. Windows 11 (Primary Host)
Ensure **Java 21+** (e.g. Eclipse Temurin JDK 21) and **Maven 3.9+** are installed, then run PowerShell as Administrator once to verify SHA-256 digests, build `target\hive.jar`, install `usbip-win2` (WHQL-signed), `Apollo`, and portable `Deskflow`, and add strictly port- and program-scoped `Private` `LocalSubnet` firewall rules (pass `-AllowPublicLocalSubnet` only if needed on a trusted Public-flagged LAN):
```powershell
git clone https://github.com/Nayderxox/hive.git
cd hive
.\setup-win.cmd -Full -ConfigureFirewall
```
Then pair and install the clickable **Hive** Desktop/Start Menu app + user-level logon/remote-boot task `Hive-Windows-Host` (no Admin required, ExecutionPolicy bypassed automatically):
```powershell
.\hive.cmd pair --role host
.\install-win.cmd
```
Click **`Hive`** on your Desktop or Start Menu — it starts or re-attaches the background daemon, exchanges a single-use 30-second bootstrap nonce into an `HttpOnly` session cookie, opens as a standalone desktop app window, auto-boots the paired MacBook over SSH if needed, and auto-connects your mic/KVM once the `HIVE_V4` handshake succeeds.

### 2. macOS (Satellite)
```bash
git clone https://github.com/Nayderxox/hive.git
cd hive
chmod +x hive scripts/setup_macos.sh scripts/install_macos_app.sh
./scripts/setup_macos.sh --full
./hive pair --role satellite   # hidden token input via Console
./scripts/install_macos_app.sh # installs /Applications/Hive.app + Aqua LaunchAgent
```
Open **Hive** from Spotlight or `/Applications/Hive.app` anytime (or let the LaunchAgent auto-start on login) — it starts the satellite + Longcable and handshakes automatically with Windows.

### 3. One-Time macOS Permissions
1. **Microphone (`Longcable`):** Open **Longcable** in the menu bar → toggle ON **"Share the Mac's microphone"** → click **Allow** on Microphone & Local Network → click **Connect Mic** on Windows (`Microphone (Longcable Mic)` appears in Windows Device Manager & Discord).
2. **Mouse & Keyboard KVM (`Deskflow` + OpenSSH):**
   - Enable *System Settings → General → Sharing → Remote Login* on macOS, add your Windows SSH public key to `~/.ssh/authorized_keys`, and connect once via `ssh <user>@<mac-ip>` to pin the host key in Windows `~/.ssh/known_hosts`.
   - In *System Settings → Privacy & Security → Accessibility*, add and enable **Deskflow** and **Terminal**.
3. **Extended Screen (`Apollo` + `Moonlight`):** Keep Apollo **Headless Mode OFF** (`https://localhost:47990`), pair Moonlight once with the 4-digit PIN, and press **Win + P → Extend** once if Windows mirrors on first connect.

---

## CLI Reference

> CLI flags (`--peer`, `--host`, `--bind`, `--token`, `--dashboard-port`, `--no-broadcast`) are **runtime-only overrides** and never overwrite `~/.hive/config.json`. Only `hive pair` and dashboard `/api/config` persist settings.

| Command | Platform | Purpose |
| :--- | :--- | :--- |
| `app [--config PATH]` | Windows / macOS | Single-instance desktop launcher (starts/attaches daemon via single-use bootstrap URL or kickstarts Mac LaunchAgent) |
| `pair --role <host\|satellite> [--migrate-token] [--rotate-token] [--token-stdin]` | Both | Interactive pairing wizard (strict 256-bit hex `pair_token`, hidden `Console` or explicit `HIVE_PAIR_TOKEN` / `--token-stdin`) |
| `host [--peer IP] [--bind IP] [--dashboard-port P] [--no-browser] [--no-broadcast]` | Windows | Runs primary host daemon, `HIVE_V4` RPC/Bench servers, and loopback web dashboard (`127.0.0.1:47822`) |
| `satellite [--host IP] [--bind IP] [--no-broadcast]` | macOS | Runs satellite daemon, `caffeinate` awake guard, and SSRF-locked device handlers |
| `bench <target_ip> [--pings N] [--mb M]` | Both | Runs `HIVE_V4` MAC-authenticated LAN RTT, jitter, and TCP bulk throughput benchmark |
| `--version` / `--help` | Both | Prints manifest-driven version (`hive 2.0.0`) or CLI usage |

---

## Project Structure

```text
hive/
├── pom.xml                                        # Java 21 + Maven 3.9+ build (zero runtime deps, Checkstyle, SpotBugs, JaCoCo, Enforcer)
├── config/checkstyle.xml                          # Checkstyle 10.x ruleset
├── hive / hive.cmd                                # Thin CLI launchers with Java 21+ version checks
├── setup-win.cmd / install-win.cmd                # One-click ExecutionPolicy-bypass Windows wrappers
├── src/main/java/dev/hive/
│   ├── HiveMain.java                              # Thin CLI router, manifest VERSION, idempotent shutdown hooks
│   ├── config/                                    # HiveConfig + NodeRole, WorkspaceMode, MicBackend, ScreenEdge, DisplayMode enums
│   ├── security/                                  # Security (strict IP allowlist/validators), SecureFiles (atomic 0600/NTFS ACL), FileInbox (CREATE_NEW)
│   ├── util/                                      # Strict RFC 8259 Json codec + deadlock-free bounded ProcessUtil
│   ├── protocol/                                  # HIVE_V4 HiveCrypto/KeyRing, fail-closed ReplayCache, TcpServerSupport, RpcServer, BenchServer, DiscoveryBeacon
│   ├── drivers/                                   # Cached tool discovery, immutable UsbIpDevice record, SSH-only Deskflow INI generators
│   ├── transfer/                                  # Shared FileTransferService (Base64 cap + FileInbox)
│   ├── host/                                      # HiveHost + PeerState, MicUsbController/MicState, WorkspaceController/WorkspaceTransitionState, ClipboardSyncController, HostStatusService
│   ├── satellite/                                 # HiveSatellite + MacOsTelemetry, SatelliteMediaController
│   ├── launcher/                                  # Atomic runtime.json, allowlisted single-quoted SSH boot, argv osascript, shell-free browser launch
│   └── dashboard/                                 # BootstrapTokenStore (30s single-use) + hardened loopback DashboardServer
├── src/main/resources/
│   ├── assets/                                    # Canonical app icons (hive.png, hive.ico, hive.icns — served directly by DashboardServer)
│   └── web/                                       # Static frontend (index.html, styles.css, app.js — zero inline JS/XSS)
├── scripts/
│   ├── setup_windows.ps1                          # Pinned SHA-256 + Authenticode setup, Private-profile port/program Firewall rules
│   ├── setup_macos.sh                             # Pinned SHA-256 + pre-copy codesign Team ID verification via ditto + macOS firewall guidance
│   ├── install_windows_app.ps1                    # Desktop/Start Menu shortcuts + user-level Hive-Windows-Host logon task
│   └── install_macos_app.sh                       # /Applications/Hive.app + XML-escaped Aqua LaunchAgent
├── src/test/java/dev/hive/                        # 13 focused JUnit 5 unit, lifecycle & adversarial security test suites
├── .github/workflows/ci.yml                       # SHA-pinned cross-OS CI + shellcheck, PSScriptAnalyzer, node --check
├── SECURITY.md
└── LICENSE
```

## Building & Verifying
```bash
mvn -B clean verify
java -jar target/hive.jar --version
java -jar target/hive.jar --help
shellcheck hive scripts/setup_macos.sh scripts/install_macos_app.sh
node --check src/main/resources/web/app.js
```
