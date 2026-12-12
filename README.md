# OnePC

[![CI](https://github.com/Nayderxox/onepc/actions/workflows/ci.yml/badge.svg)](https://github.com/Nayderxox/onepc/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen.svg)](#architecture)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Zero-dependency Windows 11 (primary) + macOS (satellite) desktop orchestrator over LAN.**

OnePC unifies a Windows PC and a MacBook into one workstation — mounting the Mac's built-in microphone natively into Windows Device Manager (for Discord/games), sliding your Windows mouse and keyboard across to macOS over an encrypted SSH tunnel, extending your Windows desktop onto the Mac screen, and sharing clipboard/files over an authenticated encrypted control plane — all using free, open-source tools and Python's standard library.

---

## Architecture

```mermaid
flowchart LR
    subgraph WIN["Windows 11 (Default Primary Host)"]
        UI["Loopback Web UI\n127.0.0.1:47822\nStrict CSP + CSRF + Privacy Mode"]
        HOST["onepc.host\nSupervisor & Mode Switcher"]
        USB["usbip-win2\nWHLK-signed Driver"]
        DF_S["Deskflow 1.27 Server\n127.0.0.1:24800 ONLY"]
        APO["Apollo\nVirtual Display Host"]
        UI --> HOST
        HOST --> USB
        HOST --> DF_S
        HOST --> APO
    end

    subgraph MAC["macOS (Satellite)"]
        SAT["onepc.satellite\ncaffeinate Guard + Telemetry"]
        LC["Longcable\nCoreAudio Virtual USB Mic"]
        DF_C["Deskflow 1.27 Client\n127.0.0.1:24800"]
        ML["Moonlight\nExtended Screen Client"]
        SAT --> LC
        SAT --> DF_C
        SAT --> ML
    end

    HOST <-->|"ONEPC_V2 (TCP 47821)\nEncrypt-then-MAC + Replay/Reflection Guard\nClipboard · File Drop · Telemetry · Control"| SAT
    USB <-->|"USB/IP Zero-Copy (TCP 3240)\nDevice Manager Mic + USB Peripherals"| LC
    DF_S <-->|"Reverse SSH Tunnel (TCP 22)\nEd25519 + ChaCha20 · Zero LAN Exposure"| DF_C
    APO <-->|"Hardware-Encoded LAN Stream\nVirtual Display + Optional Audio"| ML
```

## Key Engineering & Security Decisions
- **Why LAN instead of a USB-C cable?** Standard USB 3.2 Type-C ports on Windows laptops are host-to-device and cannot form a host-to-host data bridge without USB4/Thunderbolt networking. Over local 5 GHz Wi-Fi ↔ 1 Gbps Ethernet, real peer-to-peer latency is ~4–6 ms (~0.6 ms jitter, 300+ Mbps) — imperceptible for Discord voice, cursor KVM, and 60 Hz extended screens.
- **Mutually-aware Workspace Modes:** Running a software KVM (`Deskflow`) and a virtual monitor stream (`Apollo + Moonlight`) simultaneously causes the KVM edge hook to hijack your cursor before it can enter the extended Windows monitor. OnePC enforces clean transitions between **`Mouse & Keyboard → Mac (KVM)`**, **`Extend Windows Screen`**, and **`Standalone`**, while keeping your mic, USB devices, and awake guard (`caffeinate -di`) running uninterrupted.
- **Fail-closed KVM over SSH (`127.0.0.1`-only bind):** Instead of exposing Deskflow port `24800` on `0.0.0.0` (or wrestling with Windows firewall/WFP profiles), OnePC binds `deskflow-core` strictly to `127.0.0.1:24800` and opens an authenticated reverse SSH forward (`StrictHostKeyChecking=yes`, `IdentitiesOnly=yes`). If SSH credentials aren't configured, KVM fails closed rather than downgrading to plaintext LAN.
- **Hardened `ONEPC_V2` control protocol:** Two-stage authenticated framing verifies a 73-byte HMAC header, direction byte, sender instance ID (anti-reflection), timestamp freshness, and seen-nonce cache *before* allocating body memory, plus total wall-clock socket deadlines (anti-Slowloris) and encrypted UDP discovery beacons.
- **Zero-XSS, Streamer-Safe Dashboard:** Static assets (`onepc/web/`) served exclusively on `127.0.0.1` with strict `Content-Security-Policy` (`script-src 'self'`, zero `'unsafe-inline'`), DNS-rebinding `Host` allowlist, per-boot CSRF tokens, `textContent`-only rendering, and default-ON **Privacy Mode** masking LAN IPs and usernames during screen-shares.

See [SECURITY.md](SECURITY.md) for the complete threat model and hardening checklist.

---

## Quick Start

### 1. Windows 11 (Primary Host)
Run PowerShell as Administrator to install the WHLK-signed `usbip-win2` driver, `Apollo`, and portable `Deskflow`:
```powershell
git clone https://github.com/Nayderxox/onepc.git
cd onepc
.\scripts\setup_windows.ps1 -Full -ConfigureFirewall
```
Pair and start (normal PowerShell):
```powershell
py -3 onepc.py pair --role host
py -3 onepc.py host
```
The control panel opens at `http://127.0.0.1:47822` (with Privacy Mode enabled by default).

### 2. macOS (Satellite)
```bash
git clone https://github.com/Nayderxox/onepc.git
cd onepc
chmod +x scripts/setup_macos.sh
./scripts/setup_macos.sh --full
python3 onepc.py pair --role satellite   # hidden token input via getpass()
python3 onepc.py satellite
```

### 3. One-Time macOS Permissions
1. **Microphone (`Longcable`):** Open **Longcable** in the menu bar → toggle ON **"Share the Mac's microphone"** → click **Allow** on Microphone & Local Network → click **Connect Mic** on Windows (`Microphone (Longcable Mic)` appears in Windows Device Manager & Discord).
2. **Mouse & Keyboard KVM (`Deskflow` + SSH):**
   - Enable *System Settings → General → Sharing → Remote Login* on macOS and copy your Windows SSH public key to macOS (`~/.ssh/authorized_keys`), then connect once via `ssh <user>@<mac-ip>` to pin the host key in `~/.ssh/known_hosts`.
   - In *System Settings → Privacy & Security → Accessibility*, add and enable **Deskflow** and **Terminal**.
3. **Extended Screen (`Apollo` + `Moonlight`):** Keep Apollo **Headless Mode OFF** (`https://localhost:47990`), pair Moonlight once with the 4-digit PIN, and press **Win + P → Extend** once if Windows mirrors on first connect.

---

## Project Structure

```text
onepc/
├── onepc/
│   ├── __main__.py      # CLI entrypoint (`python -m onepc` -> pair | host | satellite | bench)
│   ├── config.py        # Owner-only persistent config (~/.onepc/config.json)
│   ├── security.py      # Allowlist validators, LAN-only IP guard, symlink-safe inbox, log rotation
│   ├── protocol.py      # ONEPC_V2 encrypted RPC, anti-reflection/Slowloris, encrypted UDP discovery, auth bench
│   ├── drivers.py       # Multi-line usbip-win2 parser & validated Deskflow v1.27+ INI generators
│   ├── host.py          # Windows primary supervisor, SSH KVM tunnel, mode switcher, clipboard & file drop
│   ├── satellite.py     # macOS satellite daemon, caffeinate awake guard, SSRF-locked handlers
│   ├── dashboard.py     # Loopback HTTP server (strict CSP, CSRF, Host/Origin allowlist)
│   └── web/             # Static frontend (index.html, styles.css, app.js — zero inline JS/XSS)
├── scripts/
│   ├── setup_windows.ps1 # Direct GitHub Releases installer + Authenticode check
│   └── setup_macos.sh    # Homebrew + mktemp-safe DMG installer
├── tests/
│   └── test_onepc.py    # Functional + adversarial security regression suite
├── .github/workflows/ci.yml
├── pyproject.toml
├── SECURITY.md
└── LICENSE
```

## Running Tests
```bash
python3 -m unittest discover -s tests -v
```
