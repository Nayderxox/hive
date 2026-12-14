"use strict";

const CSRF = document.querySelector('meta[name="hive-csrf"]').getAttribute("content");
let lastStatus = null;
let pollInFlight = false;
let pendingRefresh = false;
let daemonStopped = false;
let pollTimer = null;

function isPrivate() {
  return Boolean(document.getElementById("privacyMode").checked);
}

function maskVal(val, fallback) {
  if (!val) return fallback || "--";
  return isPrivate() ? "[hidden]" : String(val);
}

async function api(url, method = "GET", body = null) {
  const opts = {
    method,
    headers: {
      "Content-Type": "application/json",
      "X-Hive-CSRF": CSRF,
    },
    credentials: "same-origin",
  };
  if (body !== null) opts.body = JSON.stringify(body);
  const res = await fetch(url, opts);
  const text = await res.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  if (!res.ok || (data && data.error)) {
    const msg = (data && data.error) || (text && text.slice(0, 140)) || res.statusText || ("HTTP " + res.status);
    throw new Error(msg);
  }
  return data || {};
}

function toast(msg, isErr = false) {
  const el = document.getElementById("toast");
  el.className = isErr ? "err" : "ok";
  el.textContent = msg;
}

async function post(url, body = {}) {
  try {
    toast("Working...");
    const r = await api(url, "POST", body);
    toast("Done: " + JSON.stringify(r).slice(0, 140));
    if (!daemonStopped) {
      await refresh(true);
    }
  } catch (e) {
    toast(e.message, true);
  }
}

async function saveCfg(patch) {
  try {
    await api("/api/config", "POST", patch);
    toast("Saved settings");
    await refresh(true);
  } catch (e) {
    toast(e.message, true);
  }
}

async function saveProtectedField(fieldKey, inputId, configuredFlag) {
  const val = document.getElementById(inputId).value.trim();
  const isConfigured = Boolean(lastStatus && lastStatus.config && lastStatus.config[configuredFlag]);
  if (!val && isPrivate() && (!lastStatus || isConfigured)) {
    toast("Privacy Mode is hiding this field. Enter a new value or disable Privacy Mode to clear it.", true);
    return;
  }
  await saveCfg({ [fieldKey]: val });
}

async function runBench() {
  try {
    toast("Running authenticated LAN ping + 16 MB throughput test...");
    await api("/api/bench", "POST", {});
    toast("LAN benchmark complete");
    await refresh(true);
  } catch (e) {
    toast(e.message, true);
  }
}

async function sendFile() {
  const input = document.getElementById("fileDrop");
  if (!input.files || !input.files.length) return toast("Pick a file first", true);
  const file = input.files[0];
  if (file.size > 15 * 1024 * 1024) return toast("Limit is 15 MiB via web picker", true);
  const reader = new FileReader();
  reader.onerror = () => {
    toast("Failed to read selected file", true);
  };
  reader.onload = async () => {
    const result = typeof reader.result === "string" ? reader.result : "";
    const commaIdx = result.indexOf(",");
    const b64 = commaIdx >= 0 ? result.slice(commaIdx + 1) : "";
    await post("/api/file/send", { filename: file.name, content_b64: b64 });
  };
  reader.readAsDataURL(file);
}

function syncInputMasking(shouldRefresh = true) {
  const inputType = isPrivate() ? "password" : "text";
  const peerInput = document.getElementById("peerIp");
  const sshInput = document.getElementById("sshUser");
  peerInput.type = inputType;
  sshInput.type = inputType;
  if (isPrivate()) {
    peerInput.value = "";
    sshInput.value = "";
  }
  if (shouldRefresh) {
    refresh(true);
  }
}

function renderUsbList(devices) {
  const usbEl = document.getElementById("usbList");
  usbEl.replaceChildren();
  if (!devices || !devices.length) {
    const empty = document.createElement("div");
    empty.className = "kv";
    empty.textContent = "No remote USB/IP devices exported yet (toggle Mic ON in Mac Longcable menu bar).";
    usbEl.appendChild(empty);
    return;
  }
  for (const d of devices) {
    const row = document.createElement("div");
    row.className = "usb-item";
    const label = document.createElement("span");
    const strong = document.createElement("strong");
    strong.textContent = String(d.busid || "");
    label.appendChild(strong);
    label.appendChild(document.createTextNode(" — " + String(d.description || "")));
    row.appendChild(label);

    const btn = document.createElement("button");
    if (d.attached_port !== null && d.attached_port !== undefined) {
      btn.className = "danger";
      btn.textContent = "Detach P" + String(d.attached_port);
      btn.addEventListener("click", () => post("/api/usb/detach", { port: d.attached_port }));
    } else {
      btn.className = "sec";
      btn.textContent = "Attach";
      btn.addEventListener("click", () => post("/api/usb/attach", { busid: String(d.busid) }));
    }
    row.appendChild(btn);
    usbEl.appendChild(row);
  }
}

function render(s) {
  lastStatus = s;
  const hostIp = maskVal(s.host.ip, "--");
  const tokenHint = maskVal(s.host.pair_token_hint, "****");
  document.getElementById("hostMeta").textContent =
    `Primary Host: ${s.host.node_name} (${hostIp}) · Pair Token: ${tokenHint}`;

  const pp = document.getElementById("peerPill");
  const peerIp = maskVal(s.peer.ip, "unpaired");
  pp.textContent = s.peer.online ? `macOS: ${s.peer.node_name} (${peerIp})` : "macOS: offline";
  pp.className = "pill " + (s.peer.online ? "ok" : "warn");

  const sat = s.peer.satellite_info || {};
  const batt = sat.battery || {};
  const bp = document.getElementById("battPill");
  bp.textContent = batt.percent != null ? `Mac Battery: ${batt.percent}%${batt.ac_power ? " (AC)" : ""}` : "Mac Battery: --";
  bp.className = "pill " + (batt.percent != null ? "ok" : "");

  const ap = document.getElementById("awakePill");
  const awakeOn = Boolean((sat.running || {}).awake_guard);
  ap.textContent = `Awake Guard: ${awakeOn ? "ON" : "off"}`;
  ap.className = "pill " + (awakeOn ? "ok" : "");

  const mp = document.getElementById("micPill");
  mp.textContent = s.modules.mic_active ? `active (${s.modules.mic_backend})` : "off";
  mp.className = "pill " + (s.modules.mic_active ? "ok" : "");

  const mode = s.modules.workspace_mode || "standalone";
  const modePill = document.getElementById("modePill");
  modePill.textContent = mode;
  modePill.className = "pill " + (mode !== "standalone" ? "ok" : "");
  document.getElementById("btnExtend").className = mode === "extend" ? "active" : "";
  document.getElementById("btnKvm").className = mode === "kvm" ? "active" : "";
  document.getElementById("btnStandalone").className = mode === "standalone" ? "active" : "sec";

  document.getElementById("micBackend").value = s.config.mic_backend;
  document.getElementById("macEdge").value = s.config.mac_screen_edge;
  document.getElementById("keepAwake").checked = Boolean(s.config.keep_mac_awake);
  document.getElementById("audioOnMac").checked = Boolean(s.config.moonlight_audio_on_mac);
  document.getElementById("clipAuto").checked = Boolean(s.config.clipboard_auto_sync);
  document.getElementById("trustedAutoBoot").checked = Boolean(s.config.trusted_auto_boot);
  document.getElementById("trustedAutoMic").checked = Boolean(s.config.trusted_auto_connect_mic);
  document.getElementById("trustedAutoKvm").checked = Boolean(s.config.trusted_auto_connect_kvm);
  document.getElementById("peerIp").placeholder = s.config.peer_ip_configured ? "macOS LAN IP (saved)" : "macOS LAN IP (auto)";
  document.getElementById("sshUser").placeholder = s.config.mac_ssh_user_configured ? "macOS SSH user (saved)" : "macOS SSH user (for KVM tunnel)";
  if (!isPrivate()) {
    const peerInput = document.getElementById("peerIp");
    const sshInput = document.getElementById("sshUser");
    if (document.activeElement !== peerInput && !peerInput.value && s.config.peer_ip) {
      peerInput.value = s.config.peer_ip;
    }
    if (document.activeElement !== sshInput && !sshInput.value && s.config.mac_ssh_user) {
      sshInput.value = s.config.mac_ssh_user;
    }
  }

  document.getElementById("micTools").textContent =
    `Windows: usbip-win2 ${s.host.tools.usbip ? "READY" : "missing"} | ` +
    `Mac: Longcable ${(sat.tools || {}).longcable ? "READY" : "install needed"}`;

  renderUsbList(s.modules.usb_devices);

  const apolloState = s.host.tools.apollo.installed ? (s.host.tools.apollo.running ? "RUNNING" : "installed") : "missing";
  document.getElementById("displayTools").textContent =
    `Windows: Apollo ${apolloState} · Deskflow ${s.host.tools.deskflow ? "READY" : "missing"} | ` +
    `Mac: Moonlight ${(sat.tools || {}).moonlight ? "READY" : "missing"} · Deskflow ${(sat.tools || {}).deskflow ? "READY" : "missing"}`;

  document.getElementById("pairHint").textContent =
    `Pair secret lives locally in ~/.hive/config.json (${tokenHint} — never sent over HTTP).`;

  if (s.benchmark) {
    const b = s.benchmark;
    document.getElementById("lanPill").textContent = `${b.rtt_avg_ms} ms / ${b.throughput_mbps} Mbps`;
    document.getElementById("lanPill").className = "pill ok";
    document.getElementById("benchOut").textContent =
      `RTT: ${b.rtt_avg_ms} ms (min ${b.rtt_min_ms}, max ${b.rtt_max_ms}, jitter ${b.jitter_ms} ms) · ` +
      `${b.throughput_mbps} Mbps | Mic: ${b.verdict_mic} | KVM: ${b.verdict_kvm} | Display: ${b.verdict_display}`;
  }
  document.getElementById("logs").textContent = (s.logs || []).join("\n") || "No log entries yet.";
}

async function refresh(force = false) {
  if (daemonStopped) {
    return;
  }
  if (pollInFlight) {
    if (force) {
      pendingRefresh = true;
    }
    return;
  }
  pollInFlight = true;
  try {
    const url = isPrivate() ? "/api/status" : "/api/status?reveal=1";
    const status = await api(url);
    if (!daemonStopped) {
      render(status);
    }
  } catch (e) {
    if (!daemonStopped) {
      toast(e.message, true);
    }
  } finally {
    pollInFlight = false;
    if (pendingRefresh && !daemonStopped) {
      pendingRefresh = false;
      refresh(false);
    }
  }
}

function scheduleNextPoll() {
  if (daemonStopped) {
    return;
  }
  pollTimer = setTimeout(async () => {
    await refresh();
    scheduleNextPoll();
  }, 4000);
}

document.getElementById("privacyMode").addEventListener("change", () => syncInputMasking(true));
document.getElementById("btnBootPeer").addEventListener("click", () => post("/api/peer/boot"));
document.getElementById("btnQuitDaemon").addEventListener("click", async () => {
  daemonStopped = true;
  if (pollTimer !== null) {
    clearTimeout(pollTimer);
    pollTimer = null;
  }
  try {
    toast("Stopping Hive daemon...");
    await api("/api/daemon/shutdown", "POST", {});
    toast("Hive daemon stopped. You can close this window.");
  } catch (e) {
    daemonStopped = false;
    toast(e.message, true);
    scheduleNextPoll();
  }
});
document.getElementById("btnRefresh").addEventListener("click", () => refresh(true));
document.getElementById("trustedAutoBoot").addEventListener("change", (e) => saveCfg({ trusted_auto_boot: e.target.checked }));
document.getElementById("trustedAutoMic").addEventListener("change", (e) => saveCfg({ trusted_auto_connect_mic: e.target.checked }));
document.getElementById("trustedAutoKvm").addEventListener("change", (e) => saveCfg({ trusted_auto_connect_kvm: e.target.checked }));
document.getElementById("micBackend").addEventListener("change", (e) => saveCfg({ mic_backend: e.target.value }));
document.getElementById("btnMicConnect").addEventListener("click", () => post("/api/mic/connect"));
document.getElementById("btnMicReconnect").addEventListener("click", () => post("/api/mic/reconnect"));
document.getElementById("btnMicDisconnect").addEventListener("click", () => post("/api/mic/disconnect"));
document.getElementById("keepAwake").addEventListener("change", (e) => saveCfg({ keep_mac_awake: e.target.checked }));
document.getElementById("btnKvm").addEventListener("click", () => post("/api/mode", { mode: "kvm" }));
document.getElementById("btnExtend").addEventListener("click", () => post("/api/mode", { mode: "extend" }));
document.getElementById("btnStandalone").addEventListener("click", () => post("/api/mode", { mode: "standalone" }));
document.getElementById("macEdge").addEventListener("change", (e) => saveCfg({ mac_screen_edge: e.target.value }));
document.getElementById("btnSaveSsh").addEventListener("click", () => saveProtectedField("mac_ssh_user", "sshUser", "mac_ssh_user_configured"));
document.getElementById("audioOnMac").addEventListener("change", (e) => saveCfg({ moonlight_audio_on_mac: e.target.checked }));
document.getElementById("btnClipPush").addEventListener("click", () => post("/api/clipboard/push"));
document.getElementById("btnClipPull").addEventListener("click", () => post("/api/clipboard/pull"));
document.getElementById("clipAuto").addEventListener("change", (e) => saveCfg({ clipboard_auto_sync: e.target.checked }));
document.getElementById("btnSendFile").addEventListener("click", sendFile);
document.getElementById("btnBench").addEventListener("click", runBench);
document.getElementById("btnSetIp").addEventListener("click", () => saveProtectedField("peer_ip", "peerIp", "peer_ip_configured"));

syncInputMasking(false);
refresh().then(scheduleNextPoll);
