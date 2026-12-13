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
from unittest import mock
import urllib.error
import urllib.request
from pathlib import Path

from onepc.config import OnePCConfig
from onepc.dashboard import SESSION_COOKIE_NAME, DashboardServer
from onepc.launcher import clear_runtime_state, read_live_host_runtime, write_runtime_state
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
    MAX_CLIPBOARD_BYTES,
    safe_inbox_path,
    validate_busid,
    validate_cli_label,
    validate_ip_address,
    validate_node_name,
    validate_pair_token,
    validate_ssh_user,
    windows_no_window_kwargs,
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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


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

    def test_chacha20_poly1305_replay_reflection_and_header_mac_dos(self) -> None:
        sender_a = os.urandom(8)
        secret_msg = {"method": "clipboard_set", "params": {"text": "SUPER_SECRET_2FA_994411"}}
        sealed = seal_message(secret_msg, TEST_TOKEN, direction=DIR_REQ, sender_id=sender_a)

        # 1. Confidentiality: plaintext must not appear on the wire
        self.assertNotIn(b"SUPER_SECRET_2FA_994411", sealed)

        # 2. Normal AEAD decryption succeeds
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

        # 5. Tamper rejection: flipping 1 bit fails Poly1305 tag
        tampered = bytearray(sealed)
        tampered[-1] ^= 0x01
        with self.assertRaises(PermissionError):
            open_message(bytes(tampered), TEST_TOKEN, expected_direction=DIR_REQ, replay_cache=ReplayCache())

        # 6. Stale timestamp rejection (>30s old)
        stale = seal_message(secret_msg, TEST_TOKEN, direction=DIR_REQ, ts=time.time() - 120.0)
        with self.assertRaises(PermissionError):
            open_message(stale, TEST_TOKEN, expected_direction=DIR_REQ, replay_cache=ReplayCache())

        # 7. Anti-RAM-amplification: forged 24 MiB 69-byte header rejected BEFORE body allocation
        forged_hdr = (
            struct.pack("!4sB8sd12sI", FRAME_MAGIC, DIR_REQ, os.urandom(8), time.time(), os.urandom(12), 24_000_000)
            + (b"\x00" * 32)
        )
        with self.assertRaises(PermissionError):
            verify_header(forged_hdr, TEST_TOKEN, expected_direction=DIR_REQ, replay_cache=ReplayCache())

        # 8. Encrypted discovery beacon hides hostname on shared Wi-Fi
        beacon = seal_message(
            {"magic": "ONEPC_V3", "node_name": "PRIVATE-LAPTOP"},
            TEST_TOKEN,
            direction=DIR_DISC,
            key_scope=b"disc",
        )
        self.assertNotIn(b"PRIVATE-LAPTOP", beacon)
        self.assertEqual(
            open_message(beacon, TEST_TOKEN, expected_direction=DIR_DISC, replay_cache=ReplayCache(), key_scope=b"disc")[
                "node_name"
            ],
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

        with self.assertRaises(ValueError):
            validate_ip_address("8.8.8.8", lan_only=True)
        self.assertEqual(validate_ip_address("10.0.0.5", lan_only=True), "10.0.0.5")
        self.assertEqual(validate_ip_address("100.100.1.2", lan_only=True), "100.100.1.2")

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

    def test_dashboard_session_auth_server_privacy_csrf_and_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            host_cfg = OnePCConfig(
                role="host",
                node_name="WinHost",
                pair_token=TEST_TOKEN,
                peer_ip="10.0.0.22",
                mac_ssh_user="demo_user",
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
            auth_cookie = f"{SESSION_COOKIE_NAME}={dash.session_token}"
            try:
                # 1. Unauthenticated GET / MUST fail (401) so local processes cannot scrape CSRF token
                with self.assertRaises(urllib.error.HTTPError) as ctx_unauth:
                    urllib.request.urlopen(f"http://127.0.0.1:{dash_port}/", timeout=5)
                self.assertEqual(ctx_unauth.exception.code, 401)

                # 2. Bootstrap login URL sets HttpOnly; SameSite=Strict cookie and redirects (302)
                no_redir = urllib.request.build_opener(_NoRedirect)
                with self.assertRaises(urllib.error.HTTPError) as ctx_login:
                    no_redir.open(dash.auth_url, timeout=5)
                self.assertEqual(ctx_login.exception.code, 302)
                set_cookie = ctx_login.exception.headers.get("Set-Cookie") or ""
                self.assertIn("HttpOnly", set_cookie)
                self.assertIn("SameSite=Strict", set_cookie)

                # 3. Authenticated GET / returns strict CSP (no unsafe-inline)
                idx_req = urllib.request.Request(f"http://127.0.0.1:{dash_port}/", headers={"Cookie": auth_cookie})
                with urllib.request.urlopen(idx_req, timeout=5) as resp:
                    csp = resp.headers.get("Content-Security-Policy") or ""
                    self.assertIn("script-src 'self'", csp)
                    self.assertNotIn("unsafe-inline", csp)

                # 4. Missing CSRF header rejected even with valid session cookie (403)
                no_csrf_req = urllib.request.Request(
                    f"http://127.0.0.1:{dash_port}/api/status",
                    headers={"Cookie": auth_cookie},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_csrf:
                    urllib.request.urlopen(no_csrf_req, timeout=5)
                self.assertEqual(ctx_csrf.exception.code, 403)

                # 5. DNS rebinding (bad Host header) rejected (403)
                bad_host_req = urllib.request.Request(
                    f"http://127.0.0.1:{dash_port}/",
                    headers={"Host": "attacker.example:47822", "Cookie": auth_cookie},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_host:
                    urllib.request.urlopen(bad_host_req, timeout=5)
                self.assertEqual(ctx_host.exception.code, 403)

                # 6. Non-JSON Content-Type POST rejected (415)
                bad_ct_req = urllib.request.Request(
                    f"http://127.0.0.1:{dash_port}/api/mode",
                    data=b"mode=standalone",
                    headers={
                        "Content-Type": "text/plain",
                        "Cookie": auth_cookie,
                        "X-OnePC-CSRF": dash.csrf_token,
                    },
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_ct:
                    urllib.request.urlopen(bad_ct_req, timeout=5)
                self.assertEqual(ctx_ct.exception.code, 415)

                # 7. Cross-origin POST rejected even with cookie + CSRF (403)
                xorigin_req = urllib.request.Request(
                    f"http://127.0.0.1:{dash_port}/api/mode",
                    data=b'{"mode":"standalone"}',
                    headers={
                        "Content-Type": "application/json",
                        "Origin": "https://evil.example",
                        "Cookie": auth_cookie,
                        "X-OnePC-CSRF": dash.csrf_token,
                    },
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_xo:
                    urllib.request.urlopen(xorigin_req, timeout=5)
                self.assertEqual(ctx_xo.exception.code, 403)

                # 8. Server-side Privacy Mode: default /api/status hides IPs & SSH user on the wire
                priv_req = urllib.request.Request(
                    f"http://127.0.0.1:{dash_port}/api/status",
                    headers={"Cookie": auth_cookie, "X-OnePC-CSRF": dash.csrf_token},
                )
                with urllib.request.urlopen(priv_req, timeout=5) as resp:
                    raw_priv = resp.read().decode("utf-8")
                    priv_status = json.loads(raw_priv)
                self.assertNotIn(TEST_TOKEN, raw_priv)
                self.assertNotIn("demo_user", raw_priv)
                self.assertEqual(priv_status["host"]["ip"], "[hidden]")
                self.assertEqual(priv_status["peer"]["ip"], "[hidden]")
                self.assertTrue(priv_status["config"]["mac_ssh_user_configured"])
                self.assertTrue(priv_status["peer"]["online"])

                # 9. Explicit ?reveal=1 reveals configured SSH user while still hiding raw pair_token
                rev_req = urllib.request.Request(
                    f"http://127.0.0.1:{dash_port}/api/status?reveal=1",
                    headers={"Cookie": auth_cookie, "X-OnePC-CSRF": dash.csrf_token},
                )
                with urllib.request.urlopen(rev_req, timeout=5) as resp:
                    raw_rev = resp.read().decode("utf-8")
                    rev_status = json.loads(raw_rev)
                self.assertNotIn(TEST_TOKEN, raw_rev)
                self.assertEqual(rev_status["config"]["mac_ssh_user"], "demo_user")

                # 10. Encrypted ChaCha20-Poly1305 LAN file drop via authenticated dashboard API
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
                        "Cookie": auth_cookie,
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

                # 11. Single-instance runtime state lifecycle (live port check + clean removal)
                cfg_file = Path(tmp) / "host.json"
                write_runtime_state(
                    cfg_file,
                    role="host",
                    port=dash_port,
                    session_token=dash.session_token,
                    csrf_token=dash.csrf_token,
                )
                rt = read_live_host_runtime(cfg_file)
                self.assertIsNotNone(rt)
                assert rt is not None
                self.assertEqual(rt["port"], dash_port)
                clear_runtime_state(cfg_file)
                self.assertIsNone(read_live_host_runtime(cfg_file))
            finally:
                dash.stop()
                sat.stop()
                host.stop()

    def test_windows_no_window_kwargs(self) -> None:
        kwargs = windows_no_window_kwargs()
        if os.name == "nt":
            self.assertIn("creationflags", kwargs)
            self.assertTrue(kwargs["creationflags"] & 0x08000000)
            self.assertIn("startupinfo", kwargs)
        else:
            self.assertEqual(kwargs, {})


    def test_clipboard_oversized_no_retry_flood_and_sha_dedup(self) -> None:
        oversized = "A" * (MAX_CLIPBOARD_BYTES + 1024)
        with tempfile.TemporaryDirectory() as tmp:
            host_cfg = OnePCConfig(role="host", pair_token=TEST_TOKEN, peer_ip="127.0.0.1")
            sat_cfg = OnePCConfig(role="satellite", pair_token=TEST_TOKEN)
            host = OnePCHost(host_cfg, Path(tmp) / "host.json")
            sat = OnePCSatellite(sat_cfg)

            # 1. Host pre-check blocks oversized auto-sync BEFORE sending a single byte and does not loop
            rpc_calls: list[tuple[str, dict[str, object]]] = []

            def fake_call(method: str, params: dict[str, object] | None = None, timeout: float = 8.0) -> dict[str, object]:
                rpc_calls.append((method, params or {}))
                if method == "clipboard_get":
                    return {"unchanged": True, "sha256": "abc"}
                return {"ok": True}

            with mock.patch("onepc.host.read_windows_clipboard", return_value=oversized), mock.patch.object(
                host, "_call_satellite", side_effect=fake_call
            ):
                host._tick_clipboard_sync()
                host._tick_clipboard_sync()
                host._tick_clipboard_sync()

            self.assertEqual([m for m, _ in rpc_calls if m == "clipboard_set"], [])
            skip_logs = [line for line in host._logs if "Skipped clipboard auto-sync" in line]
            self.assertEqual(len(skip_logs), 1)

            # 2. Manual push_clipboard_to_mac fails fast locally without calling satellite
            with mock.patch.object(host, "_call_satellite", side_effect=AssertionError("must not call RPC")):
                with self.assertRaises(ValueError):
                    host.push_clipboard_to_mac(oversized)

            # 3. Satellite refuses to write oversized clipboard; non-strict acknowledges skip to stop old-host floods
            with mock.patch("onepc.satellite.write_macos_clipboard") as mock_pbcopy:
                res = sat._handle_rpc("clipboard_set", {"text": oversized}, "127.0.0.1")
                self.assertTrue(res["skipped"])
                self.assertFalse(res["ok"])
                mock_pbcopy.assert_not_called()

                with self.assertRaises(ValueError):
                    sat._handle_rpc("clipboard_set", {"text": oversized, "strict": True}, "127.0.0.1")
                mock_pbcopy.assert_not_called()

            # 4. Satellite clipboard_get deduplicates unchanged payload via SHA-256 and skips >2 MiB macOS clipboards
            with mock.patch("onepc.satellite.read_macos_clipboard", return_value="hello-mac"):
                first = sat._handle_rpc("clipboard_get", {}, "127.0.0.1")
                self.assertEqual(first["text"], "hello-mac")
                second = sat._handle_rpc("clipboard_get", {"known_sha256": first["sha256"]}, "127.0.0.1")
                self.assertTrue(second["unchanged"])
                self.assertNotIn("text", second)

            with mock.patch("onepc.satellite.read_macos_clipboard", return_value=oversized):
                big = sat._handle_rpc("clipboard_get", {}, "127.0.0.1")
                self.assertTrue(big["skipped"])
                self.assertEqual(big["text"], "")

if __name__ == "__main__":
    unittest.main()
