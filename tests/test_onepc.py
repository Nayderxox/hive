"""Automated functional + adversarial red-team security regression suite for OnePC."""

from __future__ import annotations

import base64
import json
import os
import socket
import struct
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from onepc.config import OnePCConfig
from onepc.dashboard import DashboardServer
from onepc.drivers import (
    generate_deskflow_client_settings,
    generate_deskflow_conf,
    generate_deskflow_server_settings,
    parse_usbip_list,
    parse_usbip_ports,
    pick_mic_device,
)
from onepc.host import OnePCHost
from onepc.protocol import (
    DIR_DISC,
    DIR_REQ,
    DIR_RES,
    FRAME_MAGIC,
    BenchServer,
    ReplayCache,
    RpcServer,
    open_message,
    recv_exact,
    rpc_call,
    run_lan_benchmark,
    seal_message,
    verify_header,
)
from onepc.satellite import OnePCSatellite
from onepc.security import (
    safe_inbox_path,
    validate_busid,
    validate_cli_label,
    validate_ip_address,
    validate_node_name,
    validate_pair_token,
    validate_ssh_user,
)

SAMPLE_USBIP_LIST = """Exportable USB devices
======================
- 192.0.2.20
    2-1    : Generic : pid.codes Test PID (1209:0001)
           : /macos/virtual/longcable-mic
           : (Defined at Interface level) (00/00/00)
           :  0 - Audio/Control Device/? (01/01/00)
   1-3: Example Corp. : USB Input Device (0458:706e) : /sys/devices/pci0000:00/usb1/1-3
"""

SAMPLE_USBIP_PORT = """Imported USB devices
====================
Port 01: <Port in Use> at Full Speed(12Mbps)
       Generic : pid.codes Test PID (1209:0001)
       2-1 -> usbip://192.0.2.20:3240/2-1
           -> remote bus/dev 002/001
"""

TEST_TOKEN = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
WRONG_TOKEN = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"


class OnePCTests(unittest.TestCase):
    def test_usbip_list_and_port_parsing(self) -> None:
        devices = parse_usbip_list(SAMPLE_USBIP_LIST)
        self.assertEqual(len(devices), 2)
        self.assertEqual(devices[0].busid, "2-1")
        self.assertEqual(devices[0].vid_pid, "1209:0001")
        self.assertIn("longcable-mic", devices[0].description)
        self.assertEqual(devices[1].busid, "1-3")
        self.assertNotIn("/sys/", devices[1].description)

        mic = pick_mic_device(devices, ["longcable", "mic"])
        self.assertIsNotNone(mic)
        assert mic is not None
        self.assertEqual(mic.busid, "2-1")

        ports = parse_usbip_ports(SAMPLE_USBIP_PORT)
        self.assertEqual(ports.get("2-1"), 1)

    def test_deskflow_config_generation_and_loopback_default(self) -> None:
        conf = generate_deskflow_conf("WIN-HOST", "MAC-BOOK", "left")
        self.assertNotIn("section: screens", conf)
        self.assertIn("left = MAC-BOOK", conf)
        self.assertIn("right = WIN-HOST", conf)

        srv = generate_deskflow_server_settings("WIN-HOST", "MAC-BOOK", "C:/tmp/layout.conf")
        self.assertIn("[computer_WIN-HOST]", srv)
        self.assertIn("[computer_MAC-BOOK]", srv)
        self.assertIn("interface=127.0.0.1", srv)

        cli = generate_deskflow_client_settings("MAC-BOOK", "127.0.0.1", tls_enabled=False)
        self.assertIn("remoteHost=127.0.0.1", cli)

    def test_wire_encryption_replay_reflection_and_header_mac_dos(self) -> None:
        sender_a = os.urandom(8)
        secret_msg = {"method": "clipboard_set", "params": {"text": "SUPER_SECRET_2FA_994411"}}
        sealed = seal_message(secret_msg, TEST_TOKEN, direction=DIR_REQ, sender_id=sender_a)

        # 1. Confidentiality: plaintext must not appear on the wire
        self.assertNotIn(b"SUPER_SECRET_2FA_994411", sealed)

        # 2. Normal decryption with fresh cache succeeds
        cache = ReplayCache()
        opened = open_message(sealed, TEST_TOKEN, expected_direction=DIR_REQ, replay_cache=cache)
        self.assertEqual(opened, secret_msg)

        # 3. Replay rejection: identical frame rejected immediately
        with self.assertRaises(PermissionError):
            open_message(sealed, TEST_TOKEN, expected_direction=DIR_REQ, replay_cache=cache)

        # 4. Reflection rejection: own sender_id OR wrong direction rejected
        with self.assertRaises(PermissionError):
            open_message(
                sealed,
                TEST_TOKEN,
                expected_direction=DIR_REQ,
                reject_sender_id=sender_a,
                replay_cache=ReplayCache(),
            )
        with self.assertRaises(PermissionError):
            open_message(
                sealed,
                TEST_TOKEN,
                expected_direction=DIR_RES,
                replay_cache=ReplayCache(),
            )

        # 5. Tamper rejection: flipping 1 bit of ciphertext fails body MAC before decryption
        tampered = bytearray(sealed)
        tampered[-1] ^= 0x01
        with self.assertRaises(PermissionError):
            open_message(bytes(tampered), TEST_TOKEN, expected_direction=DIR_REQ, replay_cache=ReplayCache())

        # 6. Stale timestamp rejection (>30s old)
        stale = seal_message(secret_msg, TEST_TOKEN, direction=DIR_REQ, ts=time.time() - 120.0)
        with self.assertRaises(PermissionError):
            open_message(stale, TEST_TOKEN, expected_direction=DIR_REQ, replay_cache=ReplayCache())

        # 7. Anti-RAM-amplification: forged 24 MiB header rejected at 73 bytes BEFORE body allocation
        forged_hdr = struct.pack("!4sB8sd16sI", FRAME_MAGIC, DIR_REQ, os.urandom(8), time.time(), os.urandom(16), 24_000_000) + (b"\x00" * 32)
        with self.assertRaises(PermissionError):
            verify_header(forged_hdr, TEST_TOKEN, expected_direction=DIR_REQ, replay_cache=ReplayCache())

        # 8. Encrypted discovery beacon hides hostname on shared Wi-Fi
        beacon = seal_message({"magic": "ONEPC_V2", "node_name": "PRIVATE-LAPTOP"}, TEST_TOKEN, direction=DIR_DISC, key_scope=b"disc")
        self.assertNotIn(b"PRIVATE-LAPTOP", beacon)
        self.assertEqual(
            open_message(beacon, TEST_TOKEN, expected_direction=DIR_DISC, replay_cache=ReplayCache(), key_scope=b"disc")["node_name"],
            "PRIVATE-LAPTOP",
        )

    def test_slowloris_total_deadline_enforced(self) -> None:
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.listen(1)
        port = srv_sock.getsockname()[1]
        cli = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        conn, _ = srv_sock.accept()
        try:
            # Send 1 byte only; recv_exact for 10 bytes must hit total deadline cleanly
            cli.sendall(b"A")
            t0 = time.monotonic()
            with self.assertRaises((TimeoutError, socket.timeout)):
                recv_exact(conn, 10, deadline=t0 + 0.25)
            self.assertLess(time.monotonic() - t0, 1.5)
        finally:
            conn.close()
            cli.close()
            srv_sock.close()

    def test_input_injection_lan_ip_and_fail_closed_kvm(self) -> None:
        with self.assertRaises(ValueError):
            validate_pair_token("short")
        with self.assertRaises(ValueError):
            validate_node_name("host\n[core]\nenableEnterCommand=true")
        with self.assertRaises(ValueError):
            generate_deskflow_conf("bad\nname", "MAC-BOOK")
        with self.assertRaises(ValueError):
            validate_ssh_user("-oProxyCommand=calc")
        with self.assertRaises(ValueError):
            validate_busid("--evil")
        with self.assertRaises(ValueError):
            validate_cli_label("-badflag", "app_name")

        # Public internet IPs rejected when lan_only=True; RFC1918 & Tailscale CGNAT allowed
        with self.assertRaises(ValueError):
            validate_ip_address("8.8.8.8", lan_only=True)
        self.assertEqual(validate_ip_address("10.0.0.5", lan_only=True), "10.0.0.5")
        self.assertEqual(validate_ip_address("100.100.1.2", lan_only=True), "100.100.1.2")

        # Fail-closed KVM: empty mac_ssh_user must refuse rather than downgrade to plaintext 0.0.0.0
        with tempfile.TemporaryDirectory() as tmp:
            cfg = OnePCConfig(
                role="host",
                pair_token=TEST_TOKEN,
                peer_ip="10.0.0.9",
                deskflow_ssh_tunnel=True,
                mac_ssh_user="",
            )
            host = OnePCHost(cfg, Path(tmp) / "host.json")
            with self.assertRaises(RuntimeError) as ctx:
                host._start_kvm_raw()
            self.assertTrue("Fail-closed" in str(ctx.exception) or "Deskflow not found" in str(ctx.exception))

            # Path traversal & duplicate overwrite protection
            inbox = Path(tmp) / "inbox"
            p1 = safe_inbox_path(inbox, "../../etc/passwd")
            self.assertEqual(p1.parent, inbox.resolve())
            self.assertEqual(p1.name, "passwd")
            p1.write_bytes(b"a")
            p2 = safe_inbox_path(inbox, "passwd")
            self.assertNotEqual(p1, p2)

    def test_authenticated_rpc_and_bench_reject_wrong_token(self) -> None:
        srv = RpcServer("127.0.0.1", 0, TEST_TOKEN, lambda m, p, ip: {"echo": m, "p": p})
        port = srv.start()
        bench = BenchServer("127.0.0.1", 0, TEST_TOKEN)
        bport = bench.start()
        try:
            ok = rpc_call("127.0.0.1", port, TEST_TOKEN, "ping", {"x": 42})
            self.assertTrue(ok["ok"])
            self.assertEqual(ok["result"]["p"]["x"], 42)

            with self.assertRaises((PermissionError, ConnectionError)):
                rpc_call("127.0.0.1", port, WRONG_TOKEN, "ping")

            res = run_lan_benchmark("127.0.0.1", bport, TEST_TOKEN, ping_count=4, bulk_megabytes=2)
            self.assertGreater(res.throughput_mbps, 50.0)

            with self.assertRaises((PermissionError, ConnectionError, OSError)):
                run_lan_benchmark("127.0.0.1", bport, WRONG_TOKEN, ping_count=2, bulk_megabytes=1)
        finally:
            bench.stop()
            srv.stop()

    def test_dashboard_strict_csp_csrf_dns_rebinding_and_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            host_cfg = OnePCConfig(
                role="host",
                node_name="WinHost",
                pair_token=TEST_TOKEN,
                discovery_port=0,
                rpc_port=0,
                dashboard_port=0,
                bench_port=0,
            )
            sat_cfg = OnePCConfig(
                role="satellite",
                node_name="MacSatellite",
                pair_token=TEST_TOKEN,
                discovery_port=0,
                rpc_port=0,
                bench_port=0,
            )

            host = OnePCHost(host_cfg, Path(tmp) / "host.json")
            sat = OnePCSatellite(sat_cfg)

            host._bench = BenchServer("127.0.0.1", 0, TEST_TOKEN)
            host._bench.start()
            host._rpc = RpcServer("127.0.0.1", 0, TEST_TOKEN, host._handle_rpc)
            host_rpc_port = host._rpc.start()

            sat._bench = BenchServer("127.0.0.1", 0, TEST_TOKEN)
            sat_bench_port = sat._bench.start()
            sat._rpc = RpcServer("127.0.0.1", 0, TEST_TOKEN, sat._handle_rpc)
            sat_rpc_port = sat._rpc.start()

            sat.config.rpc_port = sat_rpc_port
            sat.config.bench_port = sat_bench_port
            sat.host_ip = "127.0.0.1"
            sat.host_rpc_port = host_rpc_port
            sat._send_hello()

            dash = DashboardServer(host, 0)
            dash_port = dash.start()
            try:
                # 1. Verify strict CSP (NO unsafe-inline!) and static asset delivery
                with urllib.request.urlopen(f"http://127.0.0.1:{dash_port}/", timeout=5) as resp:
                    csp = resp.headers.get("Content-Security-Policy") or ""
                    self.assertIn("script-src 'self'", csp)
                    self.assertNotIn("unsafe-inline", csp)
                with urllib.request.urlopen(f"http://127.0.0.1:{dash_port}/app.js", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)

                # 2. Missing CSRF header must be rejected (403)
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"http://127.0.0.1:{dash_port}/api/status", timeout=5)
                self.assertEqual(ctx.exception.code, 403)

                # 3. DNS rebinding (bad Host header) must be rejected (403)
                bad_host_req = urllib.request.Request(
                    f"http://127.0.0.1:{dash_port}/",
                    headers={"Host": "attacker.example:47822"},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx2:
                    urllib.request.urlopen(bad_host_req, timeout=5)
                self.assertEqual(ctx2.exception.code, 403)

                # 4. Non-JSON Content-Type POST rejected (415)
                bad_ct_req = urllib.request.Request(
                    f"http://127.0.0.1:{dash_port}/api/mode",
                    data=b"mode=standalone",
                    headers={"Content-Type": "text/plain", "X-OnePC-CSRF": dash.csrf_token},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_ct:
                    urllib.request.urlopen(bad_ct_req, timeout=5)
                self.assertEqual(ctx_ct.exception.code, 415)

                # 5. Cross-origin POST rejected even with valid CSRF token (403)
                xorigin_req = urllib.request.Request(
                    f"http://127.0.0.1:{dash_port}/api/mode",
                    data=b'{"mode":"standalone"}',
                    headers={
                        "Content-Type": "application/json",
                        "Origin": "https://evil.example",
                        "X-OnePC-CSRF": dash.csrf_token,
                    },
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx3:
                    urllib.request.urlopen(xorigin_req, timeout=5)
                self.assertEqual(ctx3.exception.code, 403)

                # 6. Authorized request succeeds, never leaks pair_token or unused audio device list
                ok_req = urllib.request.Request(
                    f"http://127.0.0.1:{dash_port}/api/status",
                    headers={"X-OnePC-CSRF": dash.csrf_token},
                )
                with urllib.request.urlopen(ok_req, timeout=5) as resp:
                    raw_status = resp.read().decode("utf-8")
                    status = json.loads(raw_status)
                self.assertNotIn(TEST_TOKEN, raw_status)
                self.assertNotIn("audio_devices", status["host"])
                self.assertTrue(status["peer"]["online"])
                self.assertEqual(status["peer"]["node_name"], "MacSatellite")

                # 7. Encrypted LAN file drop via dashboard API works
                drop_body = json.dumps(
                    {
                        "filename": "onepc-security-test.txt",
                        "content_b64": base64.b64encode(b"encrypted-payload").decode("ascii"),
                    }
                ).encode("utf-8")
                drop_req = urllib.request.Request(
                    f"http://127.0.0.1:{dash_port}/api/file/send",
                    data=drop_body,
                    headers={
                        "Content-Type": "application/json",
                        "X-OnePC-CSRF": dash.csrf_token,
                    },
                    method="POST",
                )
                with urllib.request.urlopen(drop_req, timeout=5) as resp:
                    drop = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(drop["bytes"], 17)
                saved = Path(drop["saved_to"])
                self.assertTrue(saved.exists())
                saved.unlink(missing_ok=True)
            finally:
                dash.stop()
                sat.stop()
                host.stop()


if __name__ == "__main__":
    unittest.main()
