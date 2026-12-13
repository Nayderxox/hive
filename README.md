<p align="left">
  <img src="src/main/resources/assets/hive.png" alt="Hive icon" width="56" height="56" align="left">
</p>

# Hive

[![CI](https://github.com/Nayderxox/hive/actions/workflows/ci.yml/badge.svg)](https://github.com/Nayderxox/hive/actions/workflows/ci.yml)
[![Release v1.0.0](https://img.shields.io/github/v/release/Nayderxox/hive)](https://github.com/Nayderxox/hive/releases/tag/v1.0.0)
[![Java 21+](https://img.shields.io/badge/java-21%2B-orange.svg)](https://adoptium.net/)
[![Maven](https://img.shields.io/badge/build-Maven-C71A36.svg)](pom.xml)
[![Zero Runtime Deps](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](pom.xml)
[![Crypto: ChaCha20-Poly1305](https://img.shields.io/badge/crypto-ChaCha20--Poly1305-blue.svg)](SECURITY.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Zero-dependency Java 21 Windows 11 (primary) + macOS (satellite) unified desktop orchestrator over LAN.**

Hive unifies a Windows PC and a MacBook into one workstation — mounting the Mac's built-in microphone natively into Windows Device Manager (for Discord/games), sliding your Windows mouse and keyboard across to macOS over an authenticated OpenSSH reverse tunnel, extending your Windows desktop onto the Mac screen, and sharing clipboard/files over a vetted **ChaCha20-Poly1305 + HKDF-SHA256** control plane powered entirely by the standard JDK 21 JCE (`javax.crypto`).

---

## Architecture

```mermaid
flowchart LR
    subgraph WIN["Windows 11 (Default Primary Host)"]
        UI["Loopback Web UI\n127.0.0.1:47822\nSession Auth + Strict CSP + CSRF\nServer-Side Privacy Mode"]
        HOST["dev.hive.host.HiveHost\nSupervisor & Mode Switcher"]
        USB["usbip-win2\nWHLK-signed Driver"]
        DF_S["Deskflow 1.27 Server\n127.0.0.1:24800 ONLY"]
        APO["Apollo\nVirtual Display Host"]
        UI --> HOST
        HOST --> USB
        HOST --> DF_S
        HOST --> APO
    end

    subgraph MAC["macOS (Satellite)"]
        SAT["dev.hive.satellite.HiveSatellite\ncaffeinate Guard + Telemetry"]
        LC["Longcable\nCoreAudio Virtual USB Mic"]
        DF_C["Deskflow 1.27 Client\n127.0.0.1:24800"]
        ML["Moonlight\nExtended Screen Client"]
        SAT --> LC
        SAT --> DF_C
        SAT --> ML
    end

    HOST <-->|"HIVE_V3 (TCP 47821)\nChaCha20-Poly1305 + HKDF-SHA256\nAnti-Replay · Anti-Reflection · Anti-Slowloris"| SAT
    USB <-->|"USB/IP Zero-Copy (TCP 3240)\nDevice Manager Mic + USB Peripherals"| LC
    DF_S <-->|"Authenticated OpenSSH Reverse Tunnel (TCP 22)\nStrictHostKeyChecking=yes · Loopback-Only Forwarding"| DF_C
    APO <-->|"Hardware-Encoded LAN Stream\nVirtual Display + Optional Audio"| ML
```

## Key Engineering & Security Decisions
- **Zero Runtime Dependencies (Pure Java 21):** Built solely with standard JDK 21 APIs (`javax.crypto.Cipher` ChaCha20-Poly1305, `HmacSHA256` RFC 5869 HKDF, `jdk.httpserver`, `java.net.http`, virtual threads). Only JUnit 5 is used in `test` scope.
- **Why LAN instead of a USB-C cable?** Standard USB 3.2 Type-C ports on Windows laptops are host-to-device and cannot form a host-to-host data bridge without USB4/Thunderbolt networking. Over local 5 GHz Wi-Fi ↔ 1 Gbps Ethernet, real peer-to-peer latency is ~5 ms (300+ Mbps) — imperceptible for Discord voice, cursor KVM, and 60 Hz extended displays.
- **Vetted AEAD (`ChaCha20-Poly1305` + `HKDF-SHA256`):** `HIVE_V3` uses RFC 8439 `ChaCha20-Poly1305` and RFC 5869 `HKDF-SHA256` via JDK 21 JCE, paired with a 69-byte pre-body header MAC (blocks unauthenticated RAM amplification), direction + sender-ID binding (blocks reflection), `±30s` + seen-nonce replay checks, and wall-clock socket deadlines (blocks Slowloris).
- **Mutually-aware Workspace Modes:** Running a software KVM (`Deskflow`) and a virtual monitor stream (`Apollo + Moonlight`) simultaneously causes the KVM edge hook to hijack your cursor before it can enter the extended Windows monitor. Hive switches cleanly between **`Mouse & Keyboard → Mac (KVM)`**, **`Extend Windows Screen`**, and **`Standalone`**, while keeping your mic, USB devices, and macOS `caffeinate -di` awake guard running uninterrupted.
- **Fail-closed KVM over OpenSSH (`127.0.0.1`-only bind):** Hive binds `deskflow-core` strictly to `127.0.0.1:24800` on Windows and forwards it over an authenticated OpenSSH reverse tunnel (`StrictHostKeyChecking=yes`, `IdentitiesOnly=yes`). If SSH credentials aren't configured, KVM fails closed rather than silently downgrading to plaintext LAN.
- **Authenticated, Streamer-Safe Dashboard:** Static assets (`src/main/resources/web/`) served exclusively on `127.0.0.1` behind a per-boot `HttpOnly; SameSite=Strict` session cookie (`401` on unauthenticated `GET /`), strict `Content-Security-Policy` (`script-src 'self'`, zero `'unsafe-inline'`), DNS-rebinding `Host` allowlist, per-boot `X-Hive-CSRF` token, and **server-side Privacy Mode** (LAN IPs and SSH username are redacted by `/api/status` unless explicitly revealed).
- **Pinned Supply Chain:** Setup scripts pin exact upstream release versions with verified SHA-256 digests, validate the `usbip-win2` Authenticode publisher (`Cloudyne Systems`), and verify macOS `Deskflow.app` via `codesign --verify --deep --strict` + Apple Developer Team ID (`5QCJCX8C37`).

See [SECURITY.md](SECURITY.md) for the complete threat model and explicit trust boundaries.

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
Ensure **Java 21+** (e.g. Eclipse Temurin JDK 21) and **Maven 3.9+** are installed, then run PowerShell as Administrator once to verify SHA-256 digests, build `target\hive.jar`, install `usbip-win2`, `Apollo`, and portable `Deskflow`, clear any Java firewall blocks, and add `LocalSubnet` allow rules:
```powershell
git clone https://github.com/Nayderxox/hive.git
cd hive
.\setup-win.cmd -Full -ConfigureFirewall
```
Then pair and install the clickable **Hive** Desktop/Start Menu app + silent login auto-start (no Admin required, ExecutionPolicy bypassed automatically):
```powershell
.\hive.cmd pair --role host
.\install-win.cmd
```
Click **`Hive`** on your Desktop or Start Menu — it launches as a standalone desktop app window (no browser tabs/URL bar), auto-boots the paired MacBook over SSH if needed, and auto-connects your mic/KVM once the `HIVE_V3` handshake succeeds. Closing the window leaves the background daemon running cleanly.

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

| Command | Platform | Purpose |
| :--- | :--- | :--- |
| `app` | Windows / macOS | Single-instance desktop launcher (starts/attaches daemon, opens app UI or kickstarts Mac LaunchAgent) |
| `pair --role <host\|satellite>` | Both | Interactive pairing wizard with hidden `pair_token` input |
| `host [--no-browser] [--no-broadcast]` | Windows | Runs primary host daemon, `HIVE_V3` RPC/Bench servers, and loopback web dashboard (`127.0.0.1:47822`) |
| `satellite [--host IP] [--no-broadcast]` | macOS | Runs satellite daemon, `caffeinate` awake guard, and SSRF-locked device handlers |
| `bench <target_ip> [--pings N] [--mb M]` | Both | Runs authenticated LAN RTT, jitter, and TCP bulk throughput benchmark |

---

## Project Structure

```text
hive/
├── pom.xml                                        # Java 21 + Maven build (zero runtime dependencies)
├── hive / hive.cmd                                # Thin CLI launchers for macOS/Linux & Windows
├── setup-win.cmd / install-win.cmd                # One-click ExecutionPolicy-bypass Windows wrappers
├── src/main/java/dev/hive/
│   ├── HiveMain.java                              # CLI entrypoint (`app | pair | host | satellite | bench`)
│   ├── config/HiveConfig.java                     # Owner-only persistent config (~/.hive/config.json)
│   ├── security/Security.java                     # Allowlist validators, LAN-only IP guard, symlink-safe inbox, log rotation
│   ├── util/Json.java                             # Zero-dependency RFC 8259 JSON parser & serializer
│   ├── protocol/                                  # HIVE_V3 (ChaCha20-Poly1305 + HKDF-SHA256), RPC/Bench servers, DiscoveryBeacon
│   ├── drivers/                                   # Multi-line usbip-win2 parser & validated Deskflow v1.27+ INI generators
│   ├── host/                                      # Windows primary supervisor, SSH KVM tunnel, mode switcher, server-side privacy
│   ├── launcher/Launcher.java                     # Single-instance desktop app launcher, trusted SSH remote-boot, macOS notifications
│   ├── satellite/HiveSatellite.java               # macOS satellite daemon, caffeinate awake guard, SSRF-locked handlers
│   └── dashboard/DashboardServer.java             # Loopback HTTP server (session auth cookie, strict CSP, CSRF, Host allowlist)
├── src/main/resources/
│   ├── assets/                                    # App icons (hive.png, hive.ico, hive.icns)
│   └── web/                                       # Static frontend (index.html, styles.css, app.js — zero inline JS/XSS)
├── scripts/
│   ├── setup_windows.ps1                          # Pinned SHA-256 + Authenticode publisher verified Windows setup
│   ├── setup_macos.sh                             # Pinned SHA-256 + Apple codesign Team ID verified macOS setup
│   ├── install_windows_app.ps1                    # Clickable Desktop/Start Menu app shortcuts + silent login auto-start
│   └── install_macos_app.sh                       # Clickable /Applications/Hive.app bundle + Aqua LaunchAgent auto-start
├── src/test/java/dev/hive/HiveTest.java           # Functional + adversarial security JUnit 5 regression suite
├── .github/workflows/ci.yml
├── SECURITY.md
└── LICENSE
```

## Building & Running Tests
```bash
mvn -B clean verify
java -jar target/hive.jar --help
```
