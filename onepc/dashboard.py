"""Hardened loopback-only web dashboard for OnePC (CSRF, Host/Origin checks, zero DOM XSS)."""

from __future__ import annotations

import hmac
import json
import secrets
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .host import OnePCHost

MAX_HTTP_BODY_BYTES = 24 * 1024 * 1024  # 24 MiB cap before reading request body

DASHBOARD_HTML_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="onepc-csrf" content="__CSRF_TOKEN__">
<title>OnePC Control — Windows Primary + macOS</title>
<style>
  :root {
    --bg: #0e1118; --card: #171c27; --border: #273044;
    --text: #e8edf7; --muted: #8c98b0; --accent: #5b8cff;
    --ok: #3ad29f; --warn: #f5b942; --err: #f06464;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: var(--bg); color: var(--text); padding: 20px; }
  .wrap { max-width: 1080px; margin: 0 auto; display: grid; gap: 16px; }
  .header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
  h1 { margin: 0; font-size: 1.35rem; letter-spacing: -0.02em; }
  .pill { padding: 4px 10px; border-radius: 999px; font-size: 0.78rem; font-weight: 600; background: #22293a; color: var(--muted); }
  .pill.ok { background: rgba(58,210,159,.15); color: var(--ok); }
  .pill.warn { background: rgba(245,185,66,.15); color: var(--warn); }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; display: flex; flex-direction: column; gap: 12px; }
  .card h2 { margin: 0; font-size: 0.98rem; display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  button { background: var(--accent); color: #fff; border: 0; border-radius: 8px; padding: 8px 13px; font-weight: 600; cursor: pointer; font-size: 0.84rem; }
  button.sec { background: #262e40; color: var(--text); }
  button.active { background: var(--ok); color: #091310; }
  button.danger { background: rgba(240,100,100,.18); color: var(--err); border: 1px solid rgba(240,100,100,.35); }
  input, select { background: #10141d; color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 7px 10px; font-size: 0.84rem; }
  .kv { font-size: 0.83rem; color: var(--muted); display: grid; gap: 4px; }
  .kv strong { color: var(--text); }
  code { background: #10141d; padding: 2px 6px; border-radius: 5px; font-size: 0.8rem; color: #a7c4ff; word-break: break-all; }
  pre { margin: 0; background: #10141d; border: 1px solid var(--border); border-radius: 8px; padding: 10px; font-size: 0.77rem; color: #b7c4db; max-height: 170px; overflow: auto; }
  #toast { min-height: 20px; font-size: 0.84rem; color: var(--warn); }
  .usb-item { display: flex; justify-content: space-between; align-items: center; padding: 8px; background: #121620; border-radius: 8px; font-size: 0.82rem; gap: 8px; }
  label.chk { display: flex; align-items: center; gap: 6px; font-size: 0.82rem; color: var(--muted); cursor: pointer; }
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div>
      <h1>OnePC — Windows Primary + macOS</h1>
      <div class="kv" id="hostMeta">Loading...</div>
    </div>
    <div class="row">
      <span class="pill" id="battPill">Battery: --</span>
      <span class="pill" id="awakePill">Awake Guard: off</span>
      <span class="pill" id="peerPill">macOS: offline</span>
      <button class="sec" id="btnRefresh">Refresh</button>
    </div>
  </div>
  <div id="toast"></div>

  <div class="grid">
    <div class="card">
      <h2>1. macOS Mic &amp; USB &rarr; Device Manager <span class="pill" id="micPill">off</span></h2>
      <div class="row">
        <select id="micBackend">
          <option value="longcable">Longcable + usbip-win2 (Native USB Mic)</option>
          <option value="micbridge">MicBridge + Virtual Audio Cable (Fallback)</option>
        </select>
      </div>
      <div class="row">
        <button id="btnMicConnect">Connect Mic</button>
        <button class="sec" id="btnMicReconnect">Reconnect (Fix Silence)</button>
        <button class="danger" id="btnMicDisconnect">Disconnect</button>
      </div>
      <label class="chk">
        <input type="checkbox" id="keepAwake">
        Keep Mac awake (caffeinate) while Mic or Extended Screen is active
      </label>
      <div class="kv" id="micTools"></div>
      <div id="usbList"></div>
    </div>

    <div class="card">
      <h2>2. Mouse/Keyboard &amp; Display Mode <span class="pill" id="modePill">standalone</span></h2>
      <div class="kv">
        <span><strong>Mouse &amp; Keyboard &rarr; Mac (KVM):</strong> Slide your Windows cursor &amp; keyboard onto macOS over an encrypted SSH tunnel.</span>
        <span><strong>Extend Windows Screen:</strong> Streams a virtual Windows monitor onto the Mac via Apollo + Moonlight.</span>
      </div>
      <div class="row">
        <button id="btnKvm">Mouse &amp; Keyboard &rarr; Mac (KVM)</button>
        <button id="btnExtend">Extend Windows Screen</button>
        <button id="btnStandalone" class="sec">Stop</button>
      </div>
      <div class="row">
        <label class="kv">Mac physical side:
          <select id="macEdge">
            <option value="left">Left of Windows</option>
            <option value="right">Right of Windows</option>
            <option value="top">Above Windows</option>
            <option value="bottom">Below Windows</option>
          </select>
        </label>
      </div>
      <div class="row">
        <input id="sshUser" placeholder="macOS SSH user (for KVM tunnel)" style="width:220px">
        <button class="sec" id="btnSaveSsh">Save SSH User</button>
      </div>
      <label class="chk">
        <input type="checkbox" id="audioOnMac">
        Route Windows audio to Mac speakers/AirPods when screen is extended
      </label>
      <div class="kv" id="displayTools"></div>
    </div>

    <div class="card">
      <h2>3. Encrypted Clipboard &amp; LAN File Drop <span class="pill" id="clipPill">ONEPC_V2</span></h2>
      <div class="row">
        <button class="sec" id="btnClipPush">Windows &rarr; Mac Clipboard</button>
        <button class="sec" id="btnClipPull">Mac &rarr; Windows Clipboard</button>
      </div>
      <label class="chk">
        <input type="checkbox" id="clipAuto">
        Auto-sync text clipboard every 4s (encrypted)
      </label>
      <div class="row">
        <input type="file" id="fileDrop" style="max-width:215px">
        <button id="btnSendFile">Send &rarr; Mac Inbox</button>
      </div>
      <div class="kv">Encrypted transfer into ~/Downloads/OnePC-Inbox (15 MiB limit).</div>
    </div>

    <div class="card">
      <h2>4. Local LAN Link Benchmark <span class="pill" id="lanPill">idle</span></h2>
      <div class="kv">Authenticated peer-to-peer LAN RTT, jitter &amp; throughput test (ignores ISP speed).</div>
      <div class="row">
        <button id="btnBench">Run LAN Benchmark</button>
        <input id="peerIp" placeholder="macOS IP (auto)" style="width:155px">
        <button class="sec" id="btnSetIp">Set IP</button>
      </div>
      <div class="kv" id="benchOut">Click Run LAN Benchmark once macOS satellite is online.</div>
      <div class="kv" id="pairHint"></div>
    </div>
  </div>

  <div class="card">
    <h2>Live Log</h2>
    <pre id="logs">Waiting...</pre>
  </div>
</div>

<script>
const CSRF = document.querySelector('meta[name="onepc-csrf"]').getAttribute('content');

async function api(url, method='GET', body=null) {
  const opts = {
    method,
    headers: { 'Content-Type': 'application/json', 'X-OnePC-CSRF': CSRF },
    credentials: 'same-origin'
  };
  if (body !== null) opts.body = JSON.stringify(body);
  const res = await fetch(url, opts);
  const data = await res.json();
  if (!res.ok || data.error) throw new Error(data.error || res.statusText);
  return data;
}
function toast(msg, isErr=false) {
  const el = document.getElementById('toast');
  el.style.color = isErr ? '#f06464' : '#3ad29f';
  el.textContent = msg;
}
async function post(url, body={}) {
  try {
    toast('Working...');
    const r = await api(url, 'POST', body);
    toast('Done: ' + JSON.stringify(r).slice(0, 140));
    await refresh();
  } catch (e) { toast(e.message, true); }
}
async function saveCfg(patch) {
  try {
    await api('/api/config', 'POST', patch);
    toast('Saved settings');
    await refresh();
  } catch (e) { toast(e.message, true); }
}
async function runBench() {
  try {
    toast('Running authenticated LAN ping + 16 MB throughput test...');
    await api('/api/bench', 'POST', {});
    toast('LAN benchmark complete');
    await refresh();
  } catch (e) { toast(e.message, true); }
}
async function sendFile() {
  const input = document.getElementById('fileDrop');
  if (!input.files || !input.files.length) return toast('Pick a file first', true);
  const file = input.files[0];
  if (file.size > 15 * 1024 * 1024) return toast('Limit is 15 MiB via web picker', true);
  const reader = new FileReader();
  reader.onload = async () => {
    const b64 = String(reader.result).split(',')[1] || '';
    await post('/api/file/send', { filename: file.name, content_b64: b64 });
  };
  reader.readAsDataURL(file);
}
function renderUsbList(devices) {
  const usbEl = document.getElementById('usbList');
  usbEl.replaceChildren();
  if (!devices || !devices.length) {
    const empty = document.createElement('div');
    empty.className = 'kv';
    empty.textContent = 'No remote USB/IP devices exported yet (toggle Mic ON in Mac Longcable menu bar).';
    usbEl.appendChild(empty);
    return;
  }
  for (const d of devices) {
    const row = document.createElement('div');
    row.className = 'usb-item';
    const label = document.createElement('span');
    const strong = document.createElement('strong');
    strong.textContent = String(d.busid || '');
    label.appendChild(strong);
    label.appendChild(document.createTextNode(' — ' + String(d.description || '')));
    row.appendChild(label);

    const btn = document.createElement('button');
    if (d.attached_port !== null && d.attached_port !== undefined) {
      btn.className = 'danger';
      btn.textContent = 'Detach P' + String(d.attached_port);
      btn.addEventListener('click', () => post('/api/usb/detach', { port: d.attached_port }));
    } else {
      btn.className = 'sec';
      btn.textContent = 'Attach';
      btn.addEventListener('click', () => post('/api/usb/attach', { busid: String(d.busid) }));
    }
    row.appendChild(btn);
    usbEl.appendChild(row);
  }
}
function render(s) {
  document.getElementById('hostMeta').textContent =
    `Primary Host: ${s.host.node_name} (${s.host.ip}) · Pair Token: ${s.host.pair_token_hint}`;

  const pp = document.getElementById('peerPill');
  pp.textContent = s.peer.online ? `macOS: ${s.peer.node_name} (${s.peer.ip})` : 'macOS: offline';
  pp.className = 'pill ' + (s.peer.online ? 'ok' : 'warn');

  const sat = s.peer.satellite_info || {};
  const batt = sat.battery || {};
  const bp = document.getElementById('battPill');
  bp.textContent = batt.percent != null ? `Mac Battery: ${batt.percent}%${batt.ac_power ? ' (AC)' : ''}` : 'Mac Battery: --';
  bp.className = 'pill ' + (batt.percent != null ? 'ok' : '');

  const ap = document.getElementById('awakePill');
  const awakeOn = Boolean((sat.running || {}).awake_guard);
  ap.textContent = `Awake Guard: ${awakeOn ? 'ON' : 'off'}`;
  ap.className = 'pill ' + (awakeOn ? 'ok' : '');

  const mp = document.getElementById('micPill');
  mp.textContent = s.modules.mic_active ? `active (${s.modules.mic_backend})` : 'off';
  mp.className = 'pill ' + (s.modules.mic_active ? 'ok' : '');

  const mode = s.modules.workspace_mode || 'standalone';
  const modePill = document.getElementById('modePill');
  modePill.textContent = mode;
  modePill.className = 'pill ' + (mode !== 'standalone' ? 'ok' : '');
  document.getElementById('btnExtend').className = mode === 'extend' ? 'active' : '';
  document.getElementById('btnKvm').className = mode === 'kvm' ? 'active' : '';
  document.getElementById('btnStandalone').className = mode === 'standalone' ? 'active' : 'sec';

  document.getElementById('micBackend').value = s.config.mic_backend;
  document.getElementById('macEdge').value = s.config.mac_screen_edge;
  document.getElementById('keepAwake').checked = Boolean(s.config.keep_mac_awake);
  document.getElementById('audioOnMac').checked = Boolean(s.config.moonlight_audio_on_mac);
  document.getElementById('clipAuto').checked = Boolean(s.config.clipboard_auto_sync);
  if (!document.getElementById('peerIp').value && s.config.peer_ip) {
    document.getElementById('peerIp').value = s.config.peer_ip;
  }
  if (!document.getElementById('sshUser').value && s.config.mac_ssh_user) {
    document.getElementById('sshUser').value = s.config.mac_ssh_user;
  }

  document.getElementById('micTools').textContent =
    `Windows: usbip-win2 ${s.host.tools.usbip ? 'READY' : 'missing'} | ` +
    `Mac: Longcable ${(sat.tools || {}).longcable ? 'READY' : 'install needed'}`;

  renderUsbList(s.modules.usb_devices);

  const apolloState = s.host.tools.apollo.installed ? (s.host.tools.apollo.running ? 'RUNNING' : 'installed') : 'missing';
  document.getElementById('displayTools').textContent =
    `Windows: Apollo ${apolloState} · Deskflow ${s.host.tools.deskflow ? 'READY' : 'missing'} | ` +
    `Mac: Moonlight ${(sat.tools || {}).moonlight ? 'READY' : 'missing'} · Deskflow ${(sat.tools || {}).deskflow ? 'READY' : 'missing'}`;

  document.getElementById('pairHint').textContent =
    `Token stored locally in ~/.onepc/config.json (${s.host.pair_token_hint} — never exposed over HTTP).`;

  if (s.benchmark) {
    const b = s.benchmark;
    document.getElementById('lanPill').textContent = `${b.rtt_avg_ms} ms / ${b.throughput_mbps} Mbps`;
    document.getElementById('lanPill').className = 'pill ok';
    document.getElementById('benchOut').textContent =
      `RTT: ${b.rtt_avg_ms} ms (min ${b.rtt_min_ms}, max ${b.rtt_max_ms}, jitter ${b.jitter_ms} ms) · ` +
      `${b.throughput_mbps} Mbps | Mic: ${b.verdict_mic} | KVM: ${b.verdict_kvm} | Display: ${b.verdict_display}`;
  }
  document.getElementById('logs').textContent = (s.logs || []).join('\\n') || 'No log entries yet.';
}
async function refresh() {
  try { render(await api('/api/status')); } catch (e) { toast(e.message, true); }
}

document.getElementById('btnRefresh').addEventListener('click', refresh);
document.getElementById('micBackend').addEventListener('change', (e) => saveCfg({ mic_backend: e.target.value }));
document.getElementById('btnMicConnect').addEventListener('click', () => post('/api/mic/connect'));
document.getElementById('btnMicReconnect').addEventListener('click', () => post('/api/mic/reconnect'));
document.getElementById('btnMicDisconnect').addEventListener('click', () => post('/api/mic/disconnect'));
document.getElementById('keepAwake').addEventListener('change', (e) => saveCfg({ keep_mac_awake: e.target.checked }));
document.getElementById('btnKvm').addEventListener('click', () => post('/api/mode', { mode: 'kvm' }));
document.getElementById('btnExtend').addEventListener('click', () => post('/api/mode', { mode: 'extend' }));
document.getElementById('btnStandalone').addEventListener('click', () => post('/api/mode', { mode: 'standalone' }));
document.getElementById('macEdge').addEventListener('change', (e) => saveCfg({ mac_screen_edge: e.target.value }));
document.getElementById('btnSaveSsh').addEventListener('click', () => saveCfg({ mac_ssh_user: document.getElementById('sshUser').value.trim() }));
document.getElementById('audioOnMac').addEventListener('change', (e) => saveCfg({ moonlight_audio_on_mac: e.target.checked }));
document.getElementById('btnClipPush').addEventListener('click', () => post('/api/clipboard/push'));
document.getElementById('btnClipPull').addEventListener('click', () => post('/api/clipboard/pull'));
document.getElementById('clipAuto').addEventListener('change', (e) => saveCfg({ clipboard_auto_sync: e.target.checked }));
document.getElementById('btnSendFile').addEventListener('click', sendFile);
document.getElementById('btnBench').addEventListener('click', runBench);
document.getElementById('btnSetIp').addEventListener('click', () => saveCfg({ peer_ip: document.getElementById('peerIp').value.trim() }));

refresh();
setInterval(refresh, 4000);
</script>
</body>
</html>
"""


class DashboardServer:
    """Loopback-only HTTP server with CSRF, Host allowlist, Origin check, and strict CSP."""

    def __init__(self, host: OnePCHost, port: int) -> None:
        self.host = host
        self.port = port
        self.csrf_token = secrets.token_hex(32)
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> int:
        host_ref = self.host
        csrf_ref = self.csrf_token
        server_ref = self

        class Handler(BaseHTTPRequestHandler):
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
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
                )

            def _send_json(self, payload: dict[str, Any], status: int = 200) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self._send_security_headers()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _check_host_and_origin(self, require_csrf: bool) -> bool:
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
                if self.path == "/" or self.path.startswith("/index.html"):
                    if not self._check_host_and_origin(require_csrf=False):
                        return
                    body = DASHBOARD_HTML_TEMPLATE.replace("__CSRF_TOKEN__", csrf_ref).encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self._send_security_headers()
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/api/status":
                    if not self._check_host_and_origin(require_csrf=True):
                        return
                    self._send_json(host_ref.get_status())
                    return
                self._send_json({"error": "Not found"}, status=404)

            def do_POST(self) -> None:  # noqa: N802
                if not self._check_host_and_origin(require_csrf=True):
                    return
                try:
                    body = self._read_json()
                    if self.path == "/api/mic/connect":
                        self._send_json(host_ref.connect_mic())
                    elif self.path == "/api/mic/reconnect":
                        self._send_json(host_ref.reconnect_mic())
                    elif self.path == "/api/mic/disconnect":
                        self._send_json(host_ref.disconnect_mic())
                    elif self.path == "/api/usb/attach":
                        self._send_json(host_ref.attach_usb_device(str(body["busid"])))
                    elif self.path == "/api/usb/detach":
                        self._send_json(host_ref.detach_usb_port(int(body["port"])))
                    elif self.path == "/api/mode":
                        self._send_json(host_ref.set_workspace_mode(str(body["mode"])))
                    elif self.path == "/api/screen/start":
                        self._send_json(host_ref.start_extended_screen())
                    elif self.path == "/api/screen/stop":
                        self._send_json(host_ref.stop_extended_screen())
                    elif self.path == "/api/kvm/start":
                        self._send_json(host_ref.start_kvm())
                    elif self.path == "/api/kvm/stop":
                        self._send_json(host_ref.stop_kvm())
                    elif self.path == "/api/clipboard/push":
                        self._send_json(host_ref.push_clipboard_to_mac(body.get("text")))
                    elif self.path == "/api/clipboard/pull":
                        self._send_json(host_ref.pull_clipboard_from_mac())
                    elif self.path == "/api/file/send":
                        self._send_json(
                            host_ref.send_file_to_mac(str(body["filename"]), str(body["content_b64"]))
                        )
                    elif self.path == "/api/bench":
                        self._send_json(host_ref.run_benchmark())
                    elif self.path == "/api/config":
                        self._send_json(host_ref.update_config(body))
                    else:
                        self._send_json({"error": "Not found"}, status=404)
                except Exception as exc:  # noqa: BLE001
                    self._send_json({"error": str(exc)}, status=400)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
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
