"""Package CLI runner (`python -m onepc`)."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import signal
import sys
import time
import webbrowser
from pathlib import Path

from .config import OnePCConfig, default_config_path
from .dashboard import DashboardServer
from .host import OnePCHost
from .protocol import get_primary_lan_ip, run_lan_benchmark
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
        ssh_user = input(f"macOS SSH username for encrypted KVM tunnel [{cfg.mac_ssh_user}]: ").strip() or cfg.mac_ssh_user
        cfg.mac_ssh_user = validate_ssh_user(ssh_user, allow_empty=True)

    saved = cfg.save(cfg_path)
    print(f"Saved paired configuration to {saved} (owner-only permissions on POSIX).")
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
    dash.start()

    auth_url = dash.auth_url
    print("=" * 68)
    print(f"OnePC Windows Primary Host running on {get_primary_lan_ip()}")
    print(f"Dashboard (authenticated one-time URL — do not share):")
    print(f"  {auth_url}")
    print(f"Config    : {cfg_path}")
    print("First-time macOS pairing (no secrets in shell history):")
    print("  python3 onepc.py pair --role satellite")
    print("  python3 onepc.py satellite")
    print("=" * 68)

    if not args.no_browser:
        webbrowser.open(auth_url)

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

    p_pair = sub.add_parser("pair", help="Interactive pairing wizard (hidden token input via getpass)")
    p_pair.add_argument("--role", choices=["host", "satellite"], required=True, help="Machine role")
    p_pair.add_argument("--config", help="Path to config.json")
    p_pair.set_defaults(func=cmd_pair)

    p_host = sub.add_parser("host", help="Run Windows primary host + local web dashboard")
    p_host.add_argument("--config", help="Path to config.json")
    p_host.add_argument("--peer", help="Optional macOS LAN IP override")
    p_host.add_argument("--token", help="Override pair token (prefer `onepc pair` or ONEPC_PAIR_TOKEN)")
    p_host.add_argument("--dashboard-port", type=int, help="Dashboard port (default 47822)")
    p_host.add_argument("--no-browser", action="store_true", help="Do not open browser automatically")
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
