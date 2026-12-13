"""Package CLI runner (`python -m onepc`)."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import platform
import signal
import subprocess
import sys
import time
from pathlib import Path

from .config import OnePCConfig, default_config_path
from .dashboard import DashboardServer
from .host import OnePCHost
from .launcher import (
    clear_runtime_state,
    mac_notify,
    open_desktop_app_window,
    read_live_host_runtime,
    remote_boot_windows_host,
    spawn_detached_host_daemon,
    trigger_local_host_api,
    write_runtime_state,
)
from .protocol import get_primary_lan_ip, rpc_call, run_lan_benchmark
from .satellite import OnePCSatellite
from .security import validate_ip_address, validate_pair_token, validate_ssh_user


def _resolve_token_arg(cli_token: str | None) -> str | None:
    if cli_token:
        print(
            "[Security Notice] Passing --token on the command line can expose it in shell history and process lists. "
            "Prefer `onepc pair` or the ONEPC_PAIR_TOKEN environment variable.",
            file=sys.stderr,
        )
        return validate_pair_token(cli_token)
    env_tok = os.environ.get("ONEPC_PAIR_TOKEN", "").strip()
    if env_tok:
        return validate_pair_token(env_tok)
    return None


def cmd_pair(args: argparse.Namespace) -> int:
    """Interactive pairing wizard using getpass() so secrets never hit shell history or ps aux."""
    cfg_path = Path(args.config) if args.config else default_config_path()
    cfg = OnePCConfig.load(cfg_path)
    cfg.role = args.role

    if args.role == "satellite":
        host_ip = input(f"Windows Host LAN IP [{cfg.peer_ip}]: ").strip() or cfg.peer_ip
        if host_ip:
            cfg.peer_ip = validate_ip_address(host_ip, lan_only=True)
        token = getpass.getpass("Paste pair_token from Windows ~/.onepc/config.json (hidden): ").strip()
        if token:
            cfg.pair_token = validate_pair_token(token)
    else:
        peer_ip = input(f"macOS Satellite LAN IP (optional, blank for auto) [{cfg.peer_ip}]: ").strip() or cfg.peer_ip
        cfg.peer_ip = validate_ip_address(peer_ip, allow_empty=True, lan_only=True)
        ssh_user = input(f"macOS SSH username for encrypted KVM & auto-boot [{cfg.mac_ssh_user}]: ").strip() or cfg.mac_ssh_user
        cfg.mac_ssh_user = validate_ssh_user(ssh_user, allow_empty=True)

    saved = cfg.save(cfg_path)
    print(f"Saved paired configuration to {saved} (owner-only permissions on POSIX).")
    return 0


def cmd_app(args: argparse.Namespace) -> int:
    """Clickable single-instance desktop app entrypoint for Windows (host) & macOS (satellite)."""
    cfg_path = Path(args.config) if args.config else default_config_path()
    cfg = OnePCConfig.load(cfg_path)

    if platform.system() == "Darwin" or cfg.role == "satellite":
        # macOS clickable app: ensure LaunchAgent/satellite + Longcable are running, handshake Windows
        uid = os.getuid() if hasattr(os, "getuid") else 0
        plist = Path.home() / "Library" / "LaunchAgents" / "com.onepc.satellite.plist"
        if plist.exists():
            subprocess.run(["launchctl", "bootstrap", f"gui/{uid}", str(plist)], capture_output=True)
            subprocess.run(["launchctl", "kickstart", f"gui/{uid}/com.onepc.satellite"], capture_output=True)
        else:
            subprocess.Popen(
                [sys.executable, "-m", "onepc", "satellite", "--config", str(cfg_path)],
                cwd=str(Path(__file__).resolve().parent.parent),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        if Path("/Applications/Longcable.app").exists():
            subprocess.Popen(["open", "-g", "/Applications/Longcable.app"])

        connected = False
        if cfg.peer_ip:
            try:
                resp = rpc_call(
                    validate_ip_address(cfg.peer_ip, lan_only=True),
                    cfg.rpc_port,
                    cfg.pair_token,
                    "hello",
                    {"node_name": cfg.node_name, "rpc_port": cfg.rpc_port, "bench_port": cfg.bench_port},
                    timeout=2.5,
                )
                connected = bool(resp.get("ok"))
            except (OSError, PermissionError, ValueError, TimeoutError):
                if cfg.win_ssh_user:
                    try:
                        remote_boot_windows_host(cfg.peer_ip, cfg.win_ssh_user)
                        time.sleep(2.5)
                        resp = rpc_call(
                            cfg.peer_ip,
                            cfg.rpc_port,
                            cfg.pair_token,
                            "hello",
                            {"node_name": cfg.node_name, "rpc_port": cfg.rpc_port, "bench_port": cfg.bench_port},
                            timeout=2.5,
                        )
                        connected = bool(resp.get("ok"))
                    except (OSError, RuntimeError, PermissionError, ValueError, TimeoutError):
                        pass

        if connected:
            mac_notify("OnePC Connected", "Paired with Windows host — Mic & KVM auto-connecting.")
        else:
            mac_notify("OnePC Ready", "Satellite & Longcable started — waiting for Windows host.")
        return 0

    # Windows clickable desktop app: attach to existing background daemon or spawn it detached
    runtime = read_live_host_runtime(cfg_path)
    if runtime is None:
        spawn_detached_host_daemon(cfg_path)
        for _ in range(30):
            time.sleep(0.25)
            runtime = read_live_host_runtime(cfg_path)
            if runtime is not None:
                break
    else:
        # Daemon already running — kick paired peer boot if offline
        if cfg.trusted_auto_boot and cfg.peer_ip and cfg.mac_ssh_user:
            try:
                trigger_local_host_api(runtime, "/api/peer/boot")
            except (OSError, ValueError):
                pass

    if runtime is None:
        print("OnePC host daemon did not start within timeout.", file=sys.stderr)
        return 1

    auth_url = f"http://127.0.0.1:{runtime['port']}/?auth={runtime['session_token']}"
    open_desktop_app_window(auth_url)
    return 0


def cmd_host(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config) if args.config else default_config_path()
    cfg = OnePCConfig.load(cfg_path)
    cfg.role = "host"
    if args.peer:
        cfg.peer_ip = validate_ip_address(args.peer, lan_only=True)
    tok = _resolve_token_arg(args.token)
    if tok:
        cfg.pair_token = tok
    if args.dashboard_port:
        cfg.dashboard_port = args.dashboard_port
    if args.no_broadcast:
        cfg.enable_udp_discovery = False
    cfg.save(cfg_path)

    host = OnePCHost(cfg, cfg_path)
    host.start()
    dash = DashboardServer(host, cfg.dashboard_port)
    port = dash.start()
    write_runtime_state(
        cfg_path,
        role="host",
        port=port,
        session_token=dash.session_token,
        csrf_token=dash.csrf_token,
    )

    stop = False

    def _request_stop(*_args: object) -> None:
        nonlocal stop
        stop = True

    host._shutdown_callback = _request_stop
    signal.signal(signal.SIGINT, _request_stop)
    signal.signal(signal.SIGTERM, _request_stop)

    auth_url = dash.auth_url
    if not args.no_browser:
        print("=" * 68)
        print(f"OnePC Windows Primary Host running on {get_primary_lan_ip()}")
        print(f"Desktop App URL (authenticated — do not share):\n  {auth_url}")
        print(f"Config: {cfg_path}")
        print("=" * 68)
        open_desktop_app_window(auth_url)

    try:
        while not stop:
            time.sleep(0.5)
    finally:
        clear_runtime_state(cfg_path)
        dash.stop()
        host.stop()
    return 0


def cmd_satellite(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config) if args.config else default_config_path()
    cfg = OnePCConfig.load(cfg_path)
    cfg.role = "satellite"
    tok = _resolve_token_arg(args.token)
    if tok:
        cfg.pair_token = tok
    if args.host:
        cfg.peer_ip = validate_ip_address(args.host, lan_only=True)
    if args.no_broadcast:
        cfg.enable_udp_discovery = False
    cfg.save(cfg_path)

    sat = OnePCSatellite(cfg)
    sat.start()

    stop = False

    def _sig(_signum: int, _frame: object) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)

    try:
        while not stop:
            time.sleep(0.5)
    finally:
        sat.stop()
    return 0


def cmd_bench(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config) if args.config else default_config_path()
    token = _resolve_token_arg(args.token)
    if not token:
        cfg = OnePCConfig.load(cfg_path, create_if_missing=False)
        token = cfg.pair_token
    res = run_lan_benchmark(
        validate_ip_address(args.target, lan_only=True),
        args.port,
        validate_pair_token(token),
        ping_count=args.pings,
        bulk_megabytes=args.mb,
    )
    print(json.dumps(res.to_dict(), indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="onepc",
        description="Treat a Windows 11 PC (primary) + macOS laptop as one unified PC over LAN.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_app = sub.add_parser("app", help="Open OnePC as a standalone desktop app and auto-handshake paired peer")
    p_app.add_argument("--config", help="Path to config.json")
    p_app.set_defaults(func=cmd_app)

    p_pair = sub.add_parser("pair", help="Interactive pairing wizard (hidden token input via getpass)")
    p_pair.add_argument("--role", choices=["host", "satellite"], required=True, help="Machine role")
    p_pair.add_argument("--config", help="Path to config.json")
    p_pair.set_defaults(func=cmd_pair)

    p_host = sub.add_parser("host", help="Run Windows primary host daemon + desktop UI")
    p_host.add_argument("--config", help="Path to config.json")
    p_host.add_argument("--peer", help="Optional macOS LAN IP override")
    p_host.add_argument("--token", help="Override pair token (prefer `onepc pair` or ONEPC_PAIR_TOKEN)")
    p_host.add_argument("--dashboard-port", type=int, help="Dashboard port (default 47822)")
    p_host.add_argument("--no-browser", action="store_true", help="Run headless in background without opening window")
    p_host.add_argument("--no-broadcast", action="store_true", help="Disable UDP discovery broadcast")
    p_host.set_defaults(func=cmd_host)

    p_sat = sub.add_parser("satellite", help="Run macOS satellite daemon")
    p_sat.add_argument("--config", help="Path to config.json")
    p_sat.add_argument("--host", help="Optional Windows LAN IP override")
    p_sat.add_argument("--token", help="Override pair token (prefer `onepc pair` or ONEPC_PAIR_TOKEN)")
    p_sat.add_argument("--no-broadcast", action="store_true", help="Disable UDP discovery broadcast")
    p_sat.set_defaults(func=cmd_satellite)

    p_bench = sub.add_parser("bench", help="Run authenticated LAN latency + throughput test against a OnePC peer")
    p_bench.add_argument("target", help="Peer LAN IP address")
    p_bench.add_argument("--config", help="Path to config.json (for pair_token)")
    p_bench.add_argument("--token", help="Override pair token (prefer ONEPC_PAIR_TOKEN)")
    p_bench.add_argument("--port", type=int, default=47823, help="Benchmark port (default 47823)")
    p_bench.add_argument("--pings", type=int, default=12, help="Number of ping samples (1-50)")
    p_bench.add_argument("--mb", type=int, default=16, help="Payload size in MB (1-32)")
    p_bench.set_defaults(func=cmd_bench)

    args = parser.parse_args()
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
