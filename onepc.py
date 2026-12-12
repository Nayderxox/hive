#!/usr/bin/env python3
"""OnePC CLI entrypoint — run on Windows 11 (`host`) and macOS (`satellite`)."""

from __future__ import annotations

import argparse
import json
import signal
import sys
import time
import webbrowser
from pathlib import Path

from onepc.config import OnePCConfig, default_config_path
from onepc.dashboard import DashboardServer
from onepc.host import OnePCHost
from onepc.protocol import get_primary_lan_ip, run_lan_benchmark
from onepc.satellite import OnePCSatellite
from onepc.security import validate_ip_address, validate_pair_token


def cmd_host(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config) if args.config else default_config_path()
    cfg = OnePCConfig.load(cfg_path)
    cfg.role = "host"
    if args.peer:
        cfg.peer_ip = validate_ip_address(args.peer)
    if args.token:
        cfg.pair_token = validate_pair_token(args.token)
    if args.dashboard_port:
        cfg.dashboard_port = args.dashboard_port
    cfg.save(cfg_path)

    host = OnePCHost(cfg, cfg_path)
    host.start()
    dash = DashboardServer(host, cfg.dashboard_port)
    port = dash.start()

    url = f"http://127.0.0.1:{port}"
    print("=" * 68)
    print(f"OnePC Windows Primary Host running on {get_primary_lan_ip()}")
    print(f"Dashboard : {url} (loopback-only, CSRF + Host allowlist protected)")
    print(f"Config    : {cfg_path}")
    print("First-time macOS pairing (copy token from ~/.onepc/config.json):")
    print(f"  python3 onepc.py satellite --host {get_primary_lan_ip()} --token <PAIR_TOKEN>")
    print("=" * 68)

    if not args.no_browser:
        webbrowser.open(url)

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
    if args.token:
        cfg.pair_token = validate_pair_token(args.token)
    if args.host:
        cfg.peer_ip = validate_ip_address(args.host)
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
    token = args.token
    if not token:
        cfg = OnePCConfig.load(cfg_path, create_if_missing=False)
        token = cfg.pair_token
    res = run_lan_benchmark(
        validate_ip_address(args.target),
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

    p_host = sub.add_parser("host", help="Run Windows primary host + local web dashboard")
    p_host.add_argument("--config", help="Path to config.json")
    p_host.add_argument("--peer", help="Optional macOS IP override")
    p_host.add_argument("--token", help="Override pair token (min 16 chars)")
    p_host.add_argument("--dashboard-port", type=int, help="Dashboard port (default 47822)")
    p_host.add_argument("--no-browser", action="store_true", help="Do not open browser automatically")
    p_host.set_defaults(func=cmd_host)

    p_sat = sub.add_parser("satellite", help="Run macOS satellite daemon")
    p_sat.add_argument("--config", help="Path to config.json")
    p_sat.add_argument("--host", help="Optional Windows host IP override")
    p_sat.add_argument("--token", help="Pair token from Windows ~/.onepc/config.json")
    p_sat.set_defaults(func=cmd_satellite)

    p_bench = sub.add_parser("bench", help="Run authenticated LAN latency + throughput test against a running OnePC peer")
    p_bench.add_argument("target", help="Peer LAN IP address")
    p_bench.add_argument("--config", help="Path to config.json (for pair_token)")
    p_bench.add_argument("--token", help="Override pair token")
    p_bench.add_argument("--port", type=int, default=47823, help="Benchmark port (default 47823)")
    p_bench.add_argument("--pings", type=int, default=12, help="Number of ping samples (1-50)")
    p_bench.add_argument("--mb", type=int, default=16, help="Payload size in MB (1-32)")
    p_bench.set_defaults(func=cmd_bench)

    args = parser.parse_args()
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
