<p align="left">
  <img src="src/main/resources/assets/hive.png" alt="Hive icon" width="56" height="56" align="left">
</p>

# Hive

[![CI](https://github.com/Nayderxox/hive/actions/workflows/ci.yml/badge.svg)](https://github.com/Nayderxox/hive/actions/workflows/ci.yml)
[![Release v3.0.0](https://img.shields.io/badge/release-v3.0.0-blue.svg)](https://github.com/Nayderxox/hive/releases)
[![Java 21+](https://img.shields.io/badge/java-21%2B-orange.svg)](https://adoptium.net/)
[![C++20](https://img.shields.io/badge/native-C%2B%2B20%20hive--engine-00599C.svg)](CMakeLists.txt)
[![Maven](https://img.shields.io/badge/build-Maven%203.9%2B-C71A36.svg)](pom.xml)
[![Zero Runtime Deps](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](pom.xml)
[![Crypto: HIVE_V4 / HIVE_V5 X25519 PFS](https://img.shields.io/badge/crypto-HIVE__V4%20%2F%20HIVE__V5%20X25519%20PFS-blue.svg)](SECURITY.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Hive v3.0.0 Fabric: zero-runtime-dependency Java 21 control plane + isolated C++20 `hive-engine` cross-OS workstation and mesh fabric over LAN.**

Hive unifies Windows, macOS, Linux (including native Hyprland IPC), Android, iOS/iPadOS, and self-hosted browser thin displays into one seamless workstation and symmetric N-node mesh (`hive mesh`) — pairing a pure JDK 21 control plane (`HIVE_V4` + `HIVE_V5` X25519 ephemeral PFS) with a process-isolated C++20 `hive-engine` over an authenticated owner-only `AF_UNIX` `HIPC` channel for low-latency bidirectional UDP input, hardware-accelerated dual-stream media, window teleportation, cross-OS Dwindle/Master tiling, unified app launching, lazy virtual file drag-and-drop, and universal mobile/web displays.

---

## Architecture

```mermaid
flowchart LR
    subgraph CP["Java 21 Control Plane (Zero Runtime Deps)"]
        UI["Loopback Web UI & Thin Display\n127.0.0.1:47822\n30s Bootstrap -> HttpOnly Cookie\nStrict CSP + /web-display"]
        MESH["dev.hive.mesh.HiveNode\nPeerRegistry · LeaderElection\nGlobalSceneGraph (physical mm)\nLinkProber · BidirectionalInputRouter\nWindowTeleportCoordinator"]
        SERV["Services & Bridges\nCrossOsAppIndex · UnifiedLauncherService\nNotificationMirrorService · LayoutCoordinator\nLazyFileBroker · AndroidNodeBridge\nHyprlandBridge · UniversalDisplayHub"]
        UI --> MESH
        MESH --> SERV
    end

    subgraph ENG["Isolated C++20 hive-engine (native/)"]
        CORE["hive_core\nAF_UNIX HIPC + HIVE-IPC-AUTH-V1\nChaCha20-Poly1305 · HMAC-SHA256"]
        INP["hive_input\nEncrypted UDP Input (HINP)\nHID Keymap · game_guard"]
        STR["hive_stream\nEncrypted UDP Media · Cauchy RS-FEC\nQOI Dirty-Tile · 4:4:4 Chroma · 10ms Audio"]
        PRX["hive_proxy & hive_layout\nVirtual Display · PopupTree · drm_guard\nDwindle/Master · CBezierCurve · hive.conf"]
        XFER["hive_transfer & hive_mobile & hive_hyprland\nVirtual File Stubs · android_viewport\napple_usbmux · Hyprland IPC"]
        CORE --> INP
        CORE --> STR
        CORE --> PRX
        CORE --> XFER
    end

    CP <-->|"Owner-Only AF_UNIX HIPC\nStdin Secret + HIVE-IPC-AUTH-V1 HMAC-SHA256\nWatchdog + Crash-Loop Limiter"| CORE
    MESH <-->|"HIVE_V4 / HIVE_V5 X25519 PFS (TCP 47821 / Bench TCP 47823 / UDP 47820)\nChaCha20-Poly1305 + HKDF-SHA256 · Fail-Closed ReplayCache · Anti-Reflection"| PEERS["Paired Mesh Peers\nWindows · macOS · Linux\nAndroid · iOS/iPadOS · WebCodecs"]
    INP <-->|"Encrypted UDP (ChaCha20-Poly1305)"| PEERS
    STR <-->|"Encrypted UDP + RS-FEC"| PEERS
```

## Key Engineering & Security Decisions
- **Zero Runtime Dependencies (Pure Java 21) + Isolated C++20 `hive-engine`:** The control plane uses solely standard JDK 21 APIs (`javax.crypto.Cipher` ChaCha20-Poly1305, `X25519` KeyAgreement, `HmacSHA256` RFC 5869 HKDF, `jdk.httpserver`, `java.net.http`, virtual threads, Java 21 `record`/`enum`), with JUnit 5 in `test` scope only. Performance-critical capture, encoding, input injection, tiling, and virtual filesystem stubs run in a separate C++20 `hive-engine` process (`native/`) supervised by `NativeEngineSupervisor` over an owner-only `AF_UNIX` `HIPC` binary socket (96-byte path cap, stdin secret delivery, `HIVE-IPC-AUTH-V1` HMAC-SHA256 authentication, `secure_zero` key wiping, and a 5-crashes-in-60s crash-loop limiter).
- **Symmetric N-Node Mesh & Physical-mm Scene Graph (`M1`):** `hive mesh` launches `HiveNode` with `PeerRegistry`, deterministic `LeaderElection`, `GlobalSceneGraph` (modeling monitor geometries in physical millimeters `MonitorRect` for DPI-consistent edge transitions), and `LinkProber` multi-tier transport probing (`LinkTier`, `LinkCandidate`).
- **`HIVE_V4` + `HIVE_V5` X25519 Ephemeral PFS (`M1`):** `HIVE_V4` secures bootstrap, discovery (`UDP 47820`), RPC (`TCP 47821`), and benchmarks (`TCP 47823`) with RFC 8439 `ChaCha20-Poly1305`, RFC 5869 `HKDF-SHA256`, 69-byte pre-body header MACs, direction + `senderId` reflection protection, and a monotonic **fail-closed `ReplayCache`**. `HIVE_V5` (`SessionKeyExchange`) adds ephemeral `X25519` key agreement bound to the 256-bit `pair_token` via `HKDF-SHA256` (domain `hive-v5-pfs-2026`), rejecting all-zero shared secrets and deriving isolated 32-byte `mediaKey32` and `inputKey32` keys with a 1-hour TTL and 10-minute pre-expiry rotation.
- **Encrypted UDP Bidirectional Input & Topology UI (`M1.3`):** `hive_input` (`UdpInputChannel`) and `BidirectionalInputRouter` exchange 68-byte `HINP` ChaCha20-Poly1305 packets with anti-replay sequence windows, HID keymap translation, `game_guard` protected-process detection, and an interactive physical-mm topology view in the dashboard.
- **Encrypted UDP Media, RS-FEC, QOI & 10 ms Follow-Me Audio (`M2`):** `hive_stream` (`UdpMediaChannel`) delivers `ChaCha20-Poly1305` encrypted media shards with Cauchy Reed-Solomon FEC (`rs_fec`), QOI dirty-tile snap (`qoi_codec`, `dirty_tile_snap`), dual-stream 4:4:4 chroma (`chroma444`) with hardware video pipelines (VideoToolbox / MediaFoundation / D3D11 / Linux), and 10 ms follow-me per-app audio (`audio_pipeline`, `audio_codec`).
- **Window Teleport, Native Proxy Windows & DRM Guard (`M3`):** `hive_proxy` and `WindowTeleportCoordinator` teleport windows across OS boundaries using DPI-matched virtual displays (`virtual_display`), native proxy windows (`proxy_window`), transient popup tree overlays (`popup_tree`), and `drm_guard` (detecting `WindowDisplayAffinity`, HDCP, protected-content processes, and black-frame heuristics).
- **Cross-OS Hyprland-Style Tiling, Unified Launcher & Lazy Virtual File Drop (`M4`):** `hive_layout` and `LayoutCoordinator` provide Dwindle BSP and Master-stack tiling, `CBezierCurve` cubic-Bézier timing math, and `hive.conf` configuration (`HiveConfLoader`), with BSD-3-Clause attribution in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md). `CrossOsAppIndex`, `UnifiedLauncherService`, and `NotificationMirrorService` unify app launching and notifications across nodes, while `hive_transfer` and `LazyFileBroker` support lazy virtual file drag-and-drop stubs with allowlisted `1 MiB` chunk hydration and per-chunk SHA-256 verification.
- **Universal Endpoints — Linux/Hyprland, Android, iOS/iPadOS & WebCodecs (`M5`):** `hive_hyprland` + `HyprlandBridge` integrate native Linux/Hyprland IPC; `AndroidNodeBridge` + `android_viewport` drive bidirectional Android `scrcpy` `VirtualDisplay` sessions with safe-area cutouts; `apple_usbmux` supports iOS/iPadOS `usbmuxd` + VideoToolbox; and `UniversalDisplayHub` serves a zero-install self-hosted `/web-display` `WebCodecs` thin display client behind single-use 256-bit join tokens (120s TTL) and strict CSP.
- **Proven v2 Host/Satellite Hardening Preserved:** Retains SSH-only fail-closed Deskflow KVM (`127.0.0.1:24800`), Longcable USB/IP mic (`TCP 3240`), Apollo + Moonlight extended display, single-use 30s bootstrap dashboard (`127.0.0.1:47822`) with `HttpOnly; SameSite=Strict` cookies and Privacy Mode, clipboard sensitive-content blocking, atomic `0600`/NTFS-ACL `SecureFiles`, `FileInbox` `CREATE_NEW` traversal/symlink guards, strict IP allowlists, and SHA-256/Authenticode/codesign-pinned setup scripts.

See [SECURITY.md](SECURITY.md) for the complete threat model, trust boundaries, and the **"Why `HIVE_V4` + `HIVE_V5` instead of TLS 1.3 / mTLS?"** architecture decision record.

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
| `pair --role <host\|satellite\|peer> [--migrate-token] [--rotate-token] [--token-stdin]` | All | Interactive pairing wizard (strict 256-bit hex `pair_token`, hidden `Console` or explicit `HIVE_PAIR_TOKEN` / `--token-stdin`) |
| `host [--peer IP] [--bind IP] [--dashboard-port P] [--no-browser] [--no-broadcast]` | Windows | Runs primary host daemon, `HIVE_V4` RPC/Bench servers, and loopback web dashboard (`127.0.0.1:47822`) |
| `satellite [--host IP] [--bind IP] [--no-broadcast]` | macOS | Runs satellite daemon, `caffeinate` awake guard, and SSRF-locked device handlers |
| `mesh [--config PATH] [--bind IP] [--peer IP] [--no-broadcast]` | All | Runs symmetric N-node Hive Fabric mesh daemon (`HiveNode`, `HIVE_V5` X25519 PFS, `hive-engine` IPC) |
| `bench <target_ip> [--pings N] [--mb M]` | All | Runs `HIVE_V4` MAC-authenticated LAN RTT, jitter, and TCP bulk throughput benchmark |
| `--version` / `--help` | All | Prints manifest-driven version (`hive 3.0.0`) or CLI usage |

---

## Project Structure

```text
hive/
├── pom.xml                                        # Java 21 + Maven 3.9+ build (zero runtime deps, Checkstyle, SpotBugs, JaCoCo, Enforcer)
├── CMakeLists.txt                                 # C++20 native hive-engine + 8 CTest suites (Windows MSVC / Linux GCC / macOS Clang+ObjCXX)
├── THIRD_PARTY_LICENSES.md                        # MIT + BSD-3-Clause (Hyprland layout/bezier math) + RFC 6234/2104 attributions
├── config/checkstyle.xml                          # Checkstyle 10.x ruleset
├── hive / hive.cmd                                # Thin CLI launchers with Java 21+ version checks
├── setup-win.cmd / install-win.cmd                # One-click ExecutionPolicy-bypass Windows wrappers
├── native/                                        # Isolated C++20 hive-engine (core, input, stream, proxy, layout, transfer, linux, platform, tests)
├── src/main/java/dev/hive/
│   ├── HiveMain.java                              # Thin CLI router (app/pair/host/satellite/mesh/bench), manifest VERSION, shutdown hooks
│   ├── config/                                    # HiveConfig + NodeRole (host/satellite/peer), WorkspaceMode, MicBackend, ScreenEdge, DisplayMode
│   ├── security/                                  # Security (strict IP allowlist/validators), SecureFiles (atomic 0600/NTFS ACL), FileInbox
│   ├── util/                                      # Strict RFC 8259 Json codec + deadlock-free bounded ProcessUtil
│   ├── protocol/                                  # HIVE_V4 HiveCrypto/KeyRing, HIVE_V5 SessionKeyExchange (X25519 PFS), ReplayCache, RpcServer, BenchServer, DiscoveryBeacon
│   ├── ipc/                                       # NativeEngineSupervisor (AF_UNIX HIPC + HIVE-IPC-AUTH-V1), IpcFrame, NativeEngineLocator
│   ├── mesh/                                      # HiveNode, PeerRegistry, LeaderElection, GlobalSceneGraph, BidirectionalInputRouter, WindowTeleportCoordinator, HyprlandBridge
│   ├── transport/                                 # LinkProber, LinkCandidate, LinkTier multi-path transport probing
│   ├── layout/                                    # LayoutCoordinator, HiveConfLoader (Dwindle/Master + hive.conf)
│   ├── mobile/                                    # AndroidNodeBridge, AndroidSafeAreaViewport, UniversalDisplayHub (usbmuxd + WebCodecs)
│   ├── drivers/                                   # Cached tool discovery, immutable UsbIpDevice record, SSH-only Deskflow INI generators
│   ├── transfer/                                  # FileTransferService + LazyFileBroker (allowlisted 1 MiB chunk hydration + SHA-256)
│   ├── host/                                      # HiveHost + PeerState, MicUsbController/MicState, WorkspaceController, ClipboardSyncController, HostStatusService
│   ├── satellite/                                 # HiveSatellite + MacOsTelemetry, SatelliteMediaController
│   ├── launcher/                                  # Launcher, CrossOsAppIndex, UnifiedLauncherService, NotificationMirrorService
│   └── dashboard/                                 # BootstrapTokenStore (30s single-use) + hardened loopback DashboardServer (/ + /web-display)
├── src/main/resources/
│   ├── assets/                                    # Canonical app icons (hive.png, hive.ico, hive.icns)
│   └── web/                                       # Static frontend (index.html, styles.css, app.js, web-display.html, web-display.js)
├── scripts/                                       # Windows & macOS setup/install scripts (pinned SHA-256, Authenticode, codesign)
├── src/test/java/dev/hive/                        # 27 JUnit 5 unit, lifecycle, integration & adversarial security test suites
├── .github/workflows/ci.yml                       # SHA-pinned 3-OS CI (Windows MSVC, Ubuntu GCC, macOS Clang + lint)
├── SECURITY.md
└── LICENSE
```

## Building & Verifying
```bash
# Native C++20 hive-engine + 8 CTest suites
cmake -S . -B native/build -DCMAKE_BUILD_TYPE=Release
cmake --build native/build --config Release
ctest --test-dir native/build --output-on-failure -C Release

# Java 21 control plane + Enforcer, Checkstyle, SpotBugs, JaCoCo, JUnit 5
mvn -B clean verify
java -jar target/hive.jar --version
java -jar target/hive.jar --help

# Frontend & shell lint
node --check src/main/resources/web/app.js
node --check src/main/resources/web/web-display.js
shellcheck hive scripts/setup_macos.sh scripts/install_macos_app.sh
```
