"""Hardened loopback-only web dashboard for OnePC.

Security Controls:
- Session authentication: per-boot 256-bit `session_token` printed only to the launching user's
  terminal (`/?auth=<session_token>` -> sets `HttpOnly; SameSite=Strict` cookie and redirects to `/`).
  Requests without a valid session cookie or Bearer header receive HTTP 401 (blocking other local
  users/processes from scraping the CSRF token from `GET /`).
- DNS rebinding protection: strict `Host` header allowlist (`127.0.0.1` / `localhost` only).
- CSRF & cross-origin protection: per-boot `X-OnePC-CSRF`, `Origin` / `Sec-Fetch-Site`, and
  `Content-Type: application/json` enforcement on all state-changing `POST` endpoints.
- Strict CSP (`script-src 'self'; style-src 'self'`; zero `'unsafe-inline'`).
- Server-side Privacy Mode: `GET /api/status` masks IPs and SSH username on the server unless
  `?reveal=1` is explicitly requested by an authenticated session.
"""

from __future__ import annotations

import hmac
import json
import secrets
import socketserver
import threading
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .host import OnePCHost

MAX_HTTP_BODY_BYTES = 24 * 1024 * 1024
WEB_DIR = Path(__file__).resolve().parent / "web"
SESSION_COOKIE_NAME = "onepc_session"
STRICT_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; "
    "connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)


class _HardenedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def server_bind(self) -> None:
        # Skip HTTPServer's socket.getfqdn('127.0.0.1') which stalls on Windows & macOS
        socketserver.TCPServer.server_bind(self)
        self.server_name = "127.0.0.1"
        self.server_port = self.server_address[1]


class DashboardServer:
    """Loopback-only HTTP server with session auth, CSRF, Host/Origin allowlist, and strict CSP."""

    def __init__(self, host: OnePCHost, port: int) -> None:
        self.host = host
        self.port = port
        self.session_token = secrets.token_hex(32)
        self.csrf_token = secrets.token_hex(32)
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def auth_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/?auth={self.session_token}"

    def start(self) -> int:
        host_ref = self.host
        session_ref = self.session_token
        csrf_ref = self.csrf_token
        server_ref = self

        index_html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
        styles_css = (WEB_DIR / "styles.css").read_bytes()
        app_js = (WEB_DIR / "app.js").read_bytes()
        icon_png = (WEB_DIR / "icon.png").read_bytes() if (WEB_DIR / "icon.png").exists() else b""
        favicon_ico = (WEB_DIR / "favicon.ico").read_bytes() if (WEB_DIR / "favicon.ico").exists() else b""

        class Handler(BaseHTTPRequestHandler):
            timeout = 10

            def address_string(self) -> str:
                return str(self.client_address[0])

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _allowed_hosts(self) -> set[str]:
                p = server_ref.port
                return {f"127.0.0.1:{p}", f"localhost:{p}", "127.0.0.1", "localhost"}

            def _allowed_origins(self) -> set[str]:
                p = server_ref.port
                return {f"http://127.0.0.1:{p}", f"http://localhost:{p}"}

            def _send_security_headers(self) -> None:
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Cross-Origin-Resource-Policy", "same-origin")
                self.send_header("Content-Security-Policy", STRICT_CSP)

            def _send_bytes(
                self,
                content: bytes,
                content_type: str,
                status: int = HTTPStatus.OK,
                extra_headers: list[tuple[str, str]] | None = None,
            ) -> None:
                self.send_response(status)
                self._send_security_headers()
                for k, v in extra_headers or []:
                    self.send_header(k, v)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)

            def _send_json(self, payload: dict[str, Any], status: int = 200) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self._send_bytes(raw, "application/json; charset=utf-8", status=status)

            def _is_session_authenticated(self) -> bool:
                auth_hdr = (self.headers.get("Authorization") or "").strip()
                if auth_hdr.startswith("Bearer "):
                    if hmac.compare_digest(session_ref, auth_hdr[7:].strip()):
                        return True
                cookie_hdr = self.headers.get("Cookie") or ""
                if cookie_hdr:
                    jar: SimpleCookie[str] = SimpleCookie()
                    try:
                        jar.load(cookie_hdr)
                    except Exception:  # noqa: BLE001
                        return False
                    morsel = jar.get(SESSION_COOKIE_NAME)
                    if morsel and hmac.compare_digest(session_ref, morsel.value):
                        return True
                return False

            def _check_request(
                self,
                *,
                require_session: bool = True,
                require_csrf: bool = False,
                require_json: bool = False,
            ) -> bool:
                host_hdr = (self.headers.get("Host") or "").strip().lower()
                if host_hdr not in self._allowed_hosts():
                    self._send_json({"error": "Forbidden Host header (DNS rebinding protection)"}, status=403)
                    return False

                origin = (self.headers.get("Origin") or "").strip().lower()
                if origin and origin not in self._allowed_origins():
                    self._send_json({"error": "Forbidden cross-origin request"}, status=403)
                    return False

                sec_fetch = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
                if sec_fetch and sec_fetch not in {"same-origin", "none"}:
                    self._send_json({"error": "Forbidden cross-site request"}, status=403)
                    return False

                if require_session and not self._is_session_authenticated():
                    self._send_json(
                        {"error": "Authentication required — open the tokenized URL printed in your OnePC terminal."},
                        status=401,
                    )
                    return False

                if require_json:
                    ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
                    if ctype != "application/json":
                        self._send_json({"error": "Content-Type must be application/json"}, status=415)
                        return False

                if require_csrf:
                    provided = (self.headers.get("X-OnePC-CSRF") or "").strip()
                    if not hmac.compare_digest(csrf_ref, provided):
                        self._send_json({"error": "Missing or invalid CSRF token"}, status=403)
                        return False
                return True

            def _read_json(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length") or 0)
                if length < 0 or length > MAX_HTTP_BODY_BYTES:
                    raise ValueError(f"Request body too large (max {MAX_HTTP_BODY_BYTES} bytes)")
                if length == 0:
                    return {}
                raw = self.rfile.read(length)
                obj = json.loads(raw.decode("utf-8"))
                if not isinstance(obj, dict):
                    raise ValueError("JSON body must be an object")
                return obj

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlsplit(self.path)
                route = parsed.path
                query = parse_qs(parsed.query)

                # Bootstrap login URL: /?auth=<session_token> -> HttpOnly SameSite=Strict cookie -> 302 /
                if route in {"/", "/index.html"} and "auth" in query:
                    if not self._check_request(require_session=False):
                        return
                    candidate = (query.get("auth") or [""])[0]
                    if not hmac.compare_digest(session_ref, candidate):
                        self._send_json({"error": "Invalid session auth token"}, status=401)
                        return
                    cookie = f"{SESSION_COOKIE_NAME}={session_ref}; HttpOnly; SameSite=Strict; Path=/"
                    self.send_response(HTTPStatus.FOUND)
                    self._send_security_headers()
                    self.send_header("Set-Cookie", cookie)
                    self.send_header("Location", "/")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                if route in {"/", "/index.html"}:
                    if not self._check_request(require_session=True):
                        return
                    body = index_html.replace("__CSRF_TOKEN__", csrf_ref).encode("utf-8")
                    self._send_bytes(body, "text/html; charset=utf-8")
                    return
                if route == "/styles.css":
                    if not self._check_request(require_session=True):
                        return
                    self._send_bytes(styles_css, "text/css; charset=utf-8")
                    return
                if route == "/app.js":
                    if not self._check_request(require_session=True):
                        return
                    self._send_bytes(app_js, "application/javascript; charset=utf-8")
                    return
                if route == "/icon.png" and icon_png:
                    if not self._check_request(require_session=False):
                        return
                    self._send_bytes(icon_png, "image/png")
                    return
                if route == "/favicon.ico" and favicon_ico:
                    if not self._check_request(require_session=False):
                        return
                    self._send_bytes(favicon_ico, "image/x-icon")
                    return
                if route == "/api/status":
                    if not self._check_request(require_session=True, require_csrf=True):
                        return
                    reveal = (query.get("reveal") or ["0"])[0] == "1"
                    self._send_json(host_ref.get_status(reveal_sensitive=reveal))
                    return
                self._send_json({"error": "Not found"}, status=404)

            def do_POST(self) -> None:  # noqa: N802
                if not self._check_request(require_session=True, require_csrf=True, require_json=True):
                    return
                route = urlsplit(self.path).path
                try:
                    body = self._read_json()
                    if route == "/api/mic/connect":
                        self._send_json(host_ref.connect_mic())
                    elif route == "/api/mic/reconnect":
                        self._send_json(host_ref.reconnect_mic())
                    elif route == "/api/mic/disconnect":
                        self._send_json(host_ref.disconnect_mic())
                    elif route == "/api/usb/attach":
                        self._send_json(host_ref.attach_usb_device(str(body["busid"])))
                    elif route == "/api/usb/detach":
                        self._send_json(host_ref.detach_usb_port(int(body["port"])))
                    elif route == "/api/mode":
                        self._send_json(host_ref.set_workspace_mode(str(body["mode"])))
                    elif route == "/api/screen/start":
                        self._send_json(host_ref.start_extended_screen())
                    elif route == "/api/screen/stop":
                        self._send_json(host_ref.stop_extended_screen())
                    elif route == "/api/kvm/start":
                        self._send_json(host_ref.start_kvm())
                    elif route == "/api/kvm/stop":
                        self._send_json(host_ref.stop_kvm())
                    elif route == "/api/clipboard/push":
                        self._send_json(host_ref.push_clipboard_to_mac(body.get("text")))
                    elif route == "/api/clipboard/pull":
                        self._send_json(host_ref.pull_clipboard_from_mac())
                    elif route == "/api/file/send":
                        self._send_json(
                            host_ref.send_file_to_mac(str(body["filename"]), str(body["content_b64"]))
                        )
                    elif route == "/api/bench":
                        self._send_json(host_ref.run_benchmark())
                    elif route == "/api/peer/boot":
                        self._send_json(host_ref.boot_paired_peer())
                    elif route == "/api/daemon/shutdown":
                        self._send_json({"stopping": True})
                        cb = host_ref._shutdown_callback
                        if callable(cb):
                            threading.Thread(target=cb, daemon=True).start()
                    elif route == "/api/config":
                        self._send_json(host_ref.update_config(body))
                    else:
                        self._send_json({"error": "Not found"}, status=404)
                except (ValueError, KeyError, RuntimeError, PermissionError, OSError) as exc:
                    self._send_json({"error": str(exc)}, status=400)

        self._httpd = _HardenedHTTPServer(("127.0.0.1", self.port), Handler)
        self.port = self._httpd.server_port
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            daemon=True,
            name="onepc-dashboard",
        )
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
