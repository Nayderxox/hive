# OnePC — Windows 11 Primary + macOS Unified Orchestrator

Zero-cost, zero-pip-dependency Python 3 orchestrator that binds a **Windows 11 PC** (default primary) and a **macOS laptop** (satellite) into one seamless desktop over LAN using open-source tools and signed drivers.

## Features
- **macOS Mic & USB Peripherals in Windows Device Manager:** Mounts your Mac's built-in microphone (or connected USB devices) natively on Windows via [`Sapd/longcable`](https://github.com/Sapd/longcable) + WHLK-signed [`vadimgrn/usbip-win2`](https://github.com/vadimgrn/usbip-win2) (no Windows Test Signing required; works in Discord, games, etc.), with [`dieterpl/micbridge`](https://github.com/dieterpl/micbridge) supported as a fallback.
- **Seamless Mouse & Keyboard KVM (Encrypted SSH Tunnel):** Slide your Windows mouse and keyboard straight onto your Mac via [`deskflow/deskflow`](https://github.com/deskflow/deskflow) (`v1.27+`). When SSH tunneling is enabled, Deskflow binds strictly to `127.0.0.1:24800` on Windows and forwards over SSH — zero firewall exposure on port `24800`.
- **Extended Windows Display:** Turn your Mac screen into an extra Windows monitor via [`ClassicOldSong/Apollo`](https://github.com/ClassicOldSong/Apollo) + Moonlight, with mutually-aware mode switching so Deskflow and Apollo never fight over your cursor edge.
- **Built-In Encrypted Utilities:**
  - Bidirectional encrypted clipboard sync (`ONEPC_V2` Encrypt-then-MAC + replay protection).
  - Encrypted LAN file drop (up to 15 MiB → `~/Downloads/OnePC-Inbox`).
  - Automatic macOS `caffeinate -di` awake guard while Mic or Extended Screen is active.
  - Live macOS battery telemetry and authenticated LAN latency/jitter/throughput benchmark.

## Architecture

| Layer | Windows 11 (Primary Host) | macOS (Satellite) |
| :--- | :--- | :--- |
| **Control, Telemetry, Clipboard & File Drop** | `onepc.py host` (Loopback UI `127.0.0.1:47822`, Encrypted RPC `47821`, Auth Discovery `47820`, Auth Bench `47823`) | `onepc.py satellite` + auto `caffeinate -di` |
| **Mic + USB → Device Manager** | `vadimgrn/usbip-win2` (WHLK-signed) | `Sapd/longcable` (native CoreAudio virtual USB mic) |
| **Mouse / Keyboard / Clipboard KVM** | `Deskflow` `1.27+` (`127.0.0.1:24800` + SSH reverse tunnel) | `Deskflow` `1.27+` client (`127.0.0.1:24800`) |
| **Extended Screen** | `ClassicOldSong/Apollo` (keep physical monitors ON) | `Moonlight` CLI stream |

## Quick Start

### 1. Windows 11 (Primary Host)
Open PowerShell as Administrator (for the signed `usbip-win2` driver and optional firewall rules):
```powershell
git clone https://github.com/Nayderxox/onepc.git
cd onepc
.\scripts\setup_windows.ps1 -Full -ConfigureFirewall
```
Then launch the host (normal PowerShell):
```powershell
py -3 onepc.py host
```
This creates `~/.onepc/config.json` with a fresh 256-bit `pair_token` and opens the dashboard at `http://127.0.0.1:47822`.

### 2. macOS (Satellite)
```bash
git clone https://github.com/Nayderxox/onepc.git
cd onepc
chmod +x scripts/setup_macos.sh
./scripts/setup_macos.sh --full
```
Copy `pair_token` from Windows `~/.onepc/config.json` and start the satellite:
```bash
python3 onepc.py satellite --host <WINDOWS_LAN_IP> --token <PAIR_TOKEN>
```

### 3. One-Time macOS Permissions
1. **Mic (`Longcable`):** Open Longcable in the menu bar → toggle ON **"Share the Mac's microphone"** → click **Allow** on Microphone & Local Network → click **Connect Mic** on Windows (`Microphone (Longcable Mic)` appears in Device Manager & Discord).
2. **Mouse & Keyboard KVM (`Deskflow` + SSH Tunnel):**
   - Enable *System Settings → General → Sharing → Remote Login* on macOS and set up key-based SSH (`ssh-copy-id`) from Windows to macOS so `~/.ssh/known_hosts` pins your Mac's host key.
   - Enter your macOS SSH username in the OnePC dashboard (saved locally in `~/.onepc/config.json`).
   - In *System Settings → Privacy & Security → Accessibility*, add and enable **Deskflow** and **Terminal**.
   - Click **Mouse & Keyboard → Mac (KVM)** on the dashboard.
3. **Extended Screen (`Apollo` + `Moonlight`):** Keep Apollo **Headless Mode OFF** (`https://localhost:47990`), pair Moonlight once with the 4-digit PIN, and press **Win + P → Extend** once if Windows mirrors on first connect.

## Security
See [SECURITY.md](SECURITY.md) for the full threat model, `ONEPC_V2` authenticated encryption specification, CSRF/DNS-rebinding protections, and SSH-tunnel isolation details.

## Testing
```bash
python3 -m unittest discover -s tests -v
```
