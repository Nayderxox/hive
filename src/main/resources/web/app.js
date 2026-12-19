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
  const micStatus = s.modules.mic_status || {};
  const micState = s.modules.mic_state || (s.modules.mic_active ? "active" : "disconnected");
  if (micState === "active") {
    mp.textContent = `active (${s.modules.mic_backend})`;
    mp.className = "pill ok";
  } else if (micState === "failed") {
    mp.textContent = "failed";
    mp.className = "pill err";
  } else if (micState === "disconnected") {
    mp.textContent = "off";
    mp.className = "pill";
  } else {
    mp.textContent = micState.replaceAll("_", " ");
    mp.className = "pill warn";
  }

  const mode = s.modules.workspace_mode || "standalone";
  const wsTrans = s.modules.workspace_transition_state || (mode === "standalone" ? "idle" : "operational");
  const modePill = document.getElementById("modePill");
  if (wsTrans === "failed") {
    modePill.textContent = "failed (standalone)";
    modePill.className = "pill err";
  } else if (wsTrans === "transitioning" || wsTrans === "recovering") {
    modePill.textContent = wsTrans;
    modePill.className = "pill warn";
  } else {
    modePill.textContent = mode;
    modePill.className = "pill " + (mode !== "standalone" ? "ok" : "");
  }
  document.getElementById("btnExtend").className = (mode === "extend" && wsTrans === "operational") ? "active" : "";
  document.getElementById("btnKvm").className = (mode === "kvm" && wsTrans === "operational") ? "active" : "";
  document.getElementById("btnStandalone").className = mode === "standalone" ? "active" : "sec";

  const clipAutoOn = Boolean(s.config.clipboard_auto_sync);
  const clipPaused = Boolean(s.modules.clipboard_paused);
  const clipSyncState = s.modules.clipboard_sync_state || (clipAutoOn ? (clipPaused ? "paused" : "active") : "disabled");
  const chp = document.getElementById("clipHeaderPill");
  const cp = document.getElementById("clipPill");
  if (clipSyncState === "active") {
    chp.textContent = "Clipboard Sync: ON";
    chp.className = "pill ok";
    cp.textContent = "Auto-sync: ON";
    cp.className = "pill ok";
  } else if (clipSyncState === "paused") {
    chp.textContent = "Clipboard Sync: PAUSED";
    chp.className = "pill warn";
    cp.textContent = "Auto-sync: PAUSED";
    cp.className = "pill warn";
  } else if (clipSyncState === "waiting_for_peer") {
    chp.textContent = "Clipboard Sync: waiting";
    chp.className = "pill warn";
    cp.textContent = "Auto-sync: waiting";
    cp.className = "pill warn";
  } else {
    chp.textContent = "Clipboard Sync: off";
    chp.className = "pill";
    cp.textContent = "Auto-sync: off";
    cp.className = "pill";
  }
  const btnClipPauseResume = document.getElementById("btnClipPauseResume");
  btnClipPauseResume.textContent = clipPaused ? "Resume Sync" : "Pause Sync";
  btnClipPauseResume.className = clipPaused ? "active" : "sec";

  const skippedCount = Number(s.modules.clipboard_skipped_sensitive_count || 0);
  const lastReason = s.modules.clipboard_last_skipped_reason || "";
  const filterStatus = s.modules.clipboard_sensitive_filter !== false ? "ON" : "off";
  let clipMsg = `Sync: ${clipSyncState} · Sensitive filter: ${filterStatus}`;
  if (skippedCount > 0) {
    clipMsg += ` · Blocked sensitive items: ${skippedCount}${lastReason ? " (last: " + lastReason + ")" : ""}`;
  }
  document.getElementById("clipStatus").textContent = clipMsg;

  document.getElementById("micBackend").value = s.config.mic_backend;
  document.getElementById("macEdge").value = s.config.mac_screen_edge;
  document.getElementById("keepAwake").checked = Boolean(s.config.keep_mac_awake);
  document.getElementById("audioOnMac").checked = Boolean(s.config.moonlight_audio_on_mac);
  document.getElementById("clipAuto").checked = Boolean(s.config.clipboard_auto_sync);
  document.getElementById("trustedAutoBoot").checked = Boolean(s.config.trusted_auto_boot);
  document.getElementById("trustedAutoMic").checked = Boolean(s.config.trusted_auto_connect_mic);
  document.getElementById("trustedAutoKvm").checked = Boolean(s.config.trusted_auto_connect_kvm);
  const kvmSel = document.getElementById("kvmTransport");
  if (kvmSel && s.config.kvm_transport) {
    kvmSel.value = s.config.kvm_transport;
  }
  const kvmPill = document.getElementById("kvmTransportPill");
  if (kvmPill) {
    const activeTr = (s.modules && s.modules.kvm_transport) || "none";
    const rtt = s.peer && s.peer.rtt_ms != null ? ` | ${s.peer.rtt_ms}ms` : "";
    kvmPill.textContent = `${activeTr}${rtt}`;
  }
  const tilerChk = document.getElementById("tilerEnabled");
  if (tilerChk && s.modules) {
    tilerChk.checked = Boolean(s.modules.tiler_enabled);
  }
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

  let micDetailText = "";
  if (s.modules.mic_backend === "longcable") {
    micDetailText =
      `Longcable: ${micStatus.longcable_installed ? "installed" : "missing"} · ` +
      `Sharing: ${micStatus.mic_sharing_enabled ? "enabled" : "off/waiting"} · ` +
      `USB Device: ${micStatus.usb_device_available ? "exported" : "not seen"} · ` +
      `Attached: ${micStatus.usb_device_attached ? "yes" : "no"}`;
  } else {
    micDetailText = `MicBridge state: ${micState}`;
  }
  if (s.modules.mic_error) {
    micDetailText += ` · Error: ${s.modules.mic_error}`;
  }
  document.getElementById("micDetails").textContent = micDetailText;

  renderUsbList(s.modules.usb_devices);

  const apolloState = s.host.tools.apollo.installed ? (s.host.tools.apollo.running ? "RUNNING" : "installed") : "missing";
  document.getElementById("displayTools").textContent =
    `Windows: Apollo ${apolloState} · Deskflow ${s.host.tools.deskflow ? "READY" : "missing"} | ` +
    `Mac: Moonlight ${(sat.tools || {}).moonlight ? "READY" : "missing"} · Deskflow ${(sat.tools || {}).deskflow ? "READY" : "missing"}`;

  document.getElementById("modeDetails").textContent = s.modules.workspace_error
    ? `Last transition error: ${s.modules.workspace_error} (recoverable via Stop or retry)`
    : `Transition state: ${wsTrans}`;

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
    await refreshTopology();
    await refreshTilerState();
    await refreshNotifications();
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
const kvmTransportEl = document.getElementById("kvmTransport");
if (kvmTransportEl) {
  kvmTransportEl.addEventListener("change", (e) => saveCfg({ kvm_transport: e.target.value }));
}
const tilerEnabledEl = document.getElementById("tilerEnabled");
if (tilerEnabledEl) {
  tilerEnabledEl.addEventListener("change", async (e) => {
    try {
      await api("/api/layout/enable", "POST", { enabled: e.target.checked });
      toast(`Live tiler ${e.target.checked ? "enabled" : "disabled"}`);
      await refreshTilerState();
    } catch (err) {
      toast(err.message, true);
    }
  });
}
const btnLoadHiveConf = document.getElementById("btnLoadHiveConf");
if (btnLoadHiveConf) {
  btnLoadHiveConf.addEventListener("click", async () => {
    try {
      const res = await api("/api/layout/config");
      const ed = document.getElementById("hiveConfEditor");
      if (ed) ed.value = res.config || "";
      toast("Loaded hive.conf");
    } catch (err) {
      toast(err.message, true);
    }
  });
}
const btnSaveHiveConf = document.getElementById("btnSaveHiveConf");
if (btnSaveHiveConf) {
  btnSaveHiveConf.addEventListener("click", async () => {
    try {
      const ed = document.getElementById("hiveConfEditor");
      await api("/api/layout/config", "POST", { config: ed ? ed.value : "" });
      toast("Saved & applied hive.conf");
      await refreshTilerState();
    } catch (err) {
      toast(err.message, true);
    }
  });
}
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
document.getElementById("btnClipPauseResume").addEventListener("click", () => {
  const paused = Boolean(lastStatus && lastStatus.modules && lastStatus.modules.clipboard_paused);
  post(paused ? "/api/clipboard/resume" : "/api/clipboard/pause");
});
document.getElementById("clipAuto").addEventListener("change", (e) => saveCfg({ clipboard_auto_sync: e.target.checked }));
document.getElementById("btnSendFile").addEventListener("click", sendFile);
document.getElementById("btnBench").addEventListener("click", runBench);
document.getElementById("btnSetIp").addEventListener("click", () => saveProtectedField("peer_ip", "peerIp", "peer_ip_configured"));
document.getElementById("btnTopoRefresh").addEventListener("click", () => refreshTopology());
document.getElementById("btnTopoSave").addEventListener("click", () => saveTopologyLayout());
document.getElementById("btnSinkToggle").addEventListener("click", () => toggleSinkMode());
document.getElementById("btnWs1").addEventListener("click", () => dispatchTiler("workspace", "1"));
document.getElementById("btnWs2").addEventListener("click", () => dispatchTiler("workspace", "2"));
document.getElementById("btnWs3").addEventListener("click", () => dispatchTiler("workspace", "3"));
document.getElementById("btnWs4").addEventListener("click", () => dispatchTiler("workspace", "4"));
document.getElementById("btnFocusLeft").addEventListener("click", () => dispatchTiler("movefocus", "l"));
document.getElementById("btnFocusRight").addEventListener("click", () => dispatchTiler("movefocus", "r"));
document.getElementById("btnToggleFloat").addEventListener("click", () => dispatchTiler("togglefloating", ""));
document.getElementById("btnTilerSync").addEventListener("click", () => syncTilerMonitors());

let topoRects = [];
let topoRouter = {};
let topoDragging = false;

function snapCoordMm(val, size, others, isX) {
  const SNAP_MM = 15;
  let best = val;
  let bestDist = SNAP_MM + 1;
  for (const o of others) {
    const oStart = isX ? o.origin_x_mm : o.origin_y_mm;
    const oSize = isX ? o.physical_width_mm : o.physical_height_mm;
    const oEnd = oStart + oSize;
    const candidates = [
      { target: oStart, cur: val },
      { target: oEnd, cur: val },
      { target: oStart - size, cur: val },
      { target: oEnd - size, cur: val }
    ];
    for (const c of candidates) {
      const d = Math.abs(c.cur - c.target);
      if (d <= SNAP_MM && d < bestDist) {
        bestDist = d;
        best = c.target;
      }
    }
  }
  return best;
}

async function saveTopologyLayout() {
  if (!topoRects.length) {
    return;
  }
  const byNode = {};
  for (const r of topoRects) {
    if (!byNode[r.node_id]) {
      byNode[r.node_id] = [];
    }
    byNode[r.node_id].push(r);
  }
  try {
    for (const nodeId of Object.keys(byNode)) {
      await api("/api/topology/monitors", "POST", {
        node_id: nodeId,
        monitors: byNode[nodeId]
      });
    }
    toast("Topology layout saved", false, true);
    await refreshTopology();
    await refreshTilerState();
  } catch (e) {
    toast(e.message, true);
  }
}

async function toggleSinkMode() {
  const currentMode = topoRouter.local_mode || "idle";
  const nextMode = currentMode === "sink" ? "idle" : "sink";
  const localId = topoRouter.local_node_id || "";
  const remoteRect = topoRects.find((r) => r.node_id && r.node_id !== localId);
  const peerNodeId = remoteRect ? remoteRect.node_id : localId;
  const displayId = topoRouter.active_display_id || "display-1";
  try {
    await api("/api/topology/sink-toggle", "POST", {
      mode: nextMode,
      peer_node_id: peerNodeId,
      display_id: displayId
    });
    toast(`Input router set to ${nextMode}`, false, true);
    await refreshTopology();
    await refreshTilerState();
  } catch (e) {
    toast(e.message, true);
  }
}

async function refreshTilerState() {
  const pill = document.getElementById("tilerStatePill");
  const summary = document.getElementById("tilerSummary");
  const listEl = document.getElementById("tilerWindowList");
  if (!pill || !summary) {
    return;
  }
  try {
    const st = await api("/api/layout/state");
    pill.textContent = st.ready ? "ready" : "standby";
    const ws = st.active_workspace || 1;
    const placements = Array.isArray(st.placements)
      ? st.placements
      : (Array.isArray(st.windows) ? st.windows : []);
    summary.textContent = `Workspace: ${ws} | Tracked windows: ${placements.length}`;
    if (listEl) {
      listEl.innerHTML = "";
      for (const p of placements) {
        const wid = p.window_id || "";
        if (!wid) continue;
        const row = document.createElement("div");
        row.className = "row";
        row.style.marginTop = "4px";
        const label = document.createElement("span");
        label.textContent = `${wid} (${p.title || p.app_class || "window"}) `;
        const btnTp = document.createElement("button");
        btnTp.className = "sec";
        btnTp.textContent = "Teleport to Peer";
        btnTp.onclick = () => teleportWindowAction(wid);
        const btnRet = document.createElement("button");
        btnRet.className = "sec";
        btnRet.textContent = "Return Window";
        btnRet.onclick = () => returnWindowAction(wid);
        row.appendChild(label);
        row.appendChild(btnTp);
        row.appendChild(btnRet);
        listEl.appendChild(row);
      }
    }
  } catch (e) {
    pill.textContent = "offline";
    summary.textContent = e.message;
  }
}

async function teleportWindowAction(windowId) {
  try {
    await api("/api/teleport/window", "POST", { window_id: windowId });
    toast(`Teleported ${windowId} to peer`);
  } catch (e) {
    toast(e.message, true);
  }
}

async function returnWindowAction(windowId) {
  try {
    await api("/api/teleport/return", "POST", { window_id: windowId });
    toast(`Returned ${windowId}`);
  } catch (e) {
    toast(e.message, true);
  }
}

async function dispatchTiler(dispatcher, arg) {
  try {
    await api("/api/layout/dispatch", "POST", { dispatcher, arg: arg || "" });
    await refreshTilerState();
  } catch (e) {
    toast(e.message, true);
  }
}

async function syncTilerMonitors() {
  try {
    await api("/api/layout/sync", "POST", {});
    await refreshTilerState();
  } catch (e) {
    toast(e.message, true);
  }
}

async function refreshTopology() {
  if (topoDragging) {
    return;
  }
  const canvas = document.getElementById("topoCanvas");
  const summary = document.getElementById("topoSummary");
  const modePill = document.getElementById("topoModePill");
  if (!canvas || !summary || !modePill) {
    return;
  }
  try {
    const topo = await api("/api/topology");
    const router = topo.input_router || {};
    const graph = topo.scene_graph || {};
    const nodes = graph.nodes || {};
    topoRouter = router;
    modePill.textContent = router.local_mode || "idle";

    const rects = [];
    for (const nodeId of Object.keys(nodes)) {
      const list = Array.isArray(nodes[nodeId]) ? nodes[nodeId] : [];
      for (const r of list) {
        rects.push(Object.assign({}, r));
      }
    }
    topoRects = rects;

    canvas.replaceChildren();
    if (!rects.length) {
      summary.textContent = "No displays registered in GlobalSceneGraph.";
      return;
    }

    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    for (const r of rects) {
      minX = Math.min(minX, r.origin_x_mm);
      minY = Math.min(minY, r.origin_y_mm);
      maxX = Math.max(maxX, r.origin_x_mm + r.physical_width_mm);
      maxY = Math.max(maxY, r.origin_y_mm + r.physical_height_mm);
    }
    const spanW = Math.max(1, maxX - minX);
    const spanH = Math.max(1, maxY - minY);
    const boxW = Math.max(240, canvas.clientWidth - 24);
    const boxH = Math.max(130, canvas.clientHeight - 24);
    const scale = Math.min(boxW / spanW, boxH / spanH);

    for (const r of rects) {
      const el = document.createElement("div");
      const isActive = router.active_node_id === r.node_id && router.active_display_id === r.display_id;
      el.className = isActive ? "topo-monitor active" : "topo-monitor";
      el.style.left = (12 + (r.origin_x_mm - minX) * scale) + "px";
      el.style.top = (12 + (r.origin_y_mm - minY) * scale) + "px";
      el.style.width = Math.max(40, r.physical_width_mm * scale) + "px";
      el.style.height = Math.max(30, r.physical_height_mm * scale) + "px";
      const label = (r.name || r.display_id) + " (" + Math.round(r.physical_width_mm) + "x" + Math.round(r.physical_height_mm) + "mm)";
      el.textContent = label;

      let dragStartX = 0;
      let dragStartY = 0;
      let origXMm = r.origin_x_mm;
      let origYMm = r.origin_y_mm;
      let activeDrag = false;

      el.addEventListener("pointerdown", (e) => {
        activeDrag = true;
        topoDragging = true;
        dragStartX = e.clientX;
        dragStartY = e.clientY;
        origXMm = r.origin_x_mm;
        origYMm = r.origin_y_mm;
        el.classList.add("dragging");
        if (el.setPointerCapture) {
          el.setPointerCapture(e.pointerId);
        }
      });

      el.addEventListener("pointermove", (e) => {
        if (!activeDrag) {
          return;
        }
        const dxMm = (e.clientX - dragStartX) / scale;
        const dyMm = (e.clientY - dragStartY) / scale;
        const others = topoRects.filter((o) => o !== r);
        const snappedX = snapCoordMm(origXMm + dxMm, r.physical_width_mm, others, true);
        const snappedY = snapCoordMm(origYMm + dyMm, r.physical_height_mm, others, false);
        r.origin_x_mm = Math.round(snappedX * 10) / 10;
        r.origin_y_mm = Math.round(snappedY * 10) / 10;
        el.style.left = (12 + (r.origin_x_mm - minX) * scale) + "px";
        el.style.top = (12 + (r.origin_y_mm - minY) * scale) + "px";
      });

      const endDrag = (e) => {
        if (!activeDrag) {
          return;
        }
        activeDrag = false;
        topoDragging = false;
        el.classList.remove("dragging");
        const moved = Math.abs(e.clientX - dragStartX) > 2 || Math.abs(e.clientY - dragStartY) > 2;
        if (moved) {
          saveTopologyLayout();
        }
      };

      el.addEventListener("pointerup", endDrag);
      el.addEventListener("pointercancel", endDrag);
      canvas.appendChild(el);
    }

    summary.textContent = "Rev " + (graph.revision || 0)
      + " | Active: " + (router.active_node_id || "--") + "/" + (router.active_display_id || "--")
      + " | Transitions: " + (router.transition_count || 0);
  } catch (e) {
    summary.textContent = "Topology unavailable: " + e.message;
  }
}

let launcherHits = [];
let launcherSelectedIdx = 0;

function closeLauncherModal() {
  const modal = document.getElementById("launcherModal");
  if (modal) {
    modal.classList.add("hidden");
  }
}

function renderLauncherResults() {
  const container = document.getElementById("launcherResults");
  if (!container) {
    return;
  }
  container.replaceChildren();
  if (!launcherHits.length) {
    const empty = document.createElement("div");
    empty.className = "kv";
    empty.textContent = "No matching allowlisted apps.";
    container.appendChild(empty);
    return;
  }
  launcherHits.forEach((hit, idx) => {
    const app = hit.app || {};
    const item = document.createElement("div");
    item.className = idx === launcherSelectedIdx ? "launcher-item selected" : "launcher-item";

    const left = document.createElement("div");
    const title = document.createElement("div");
    title.className = "notif-title";
    title.textContent = app.display_name || app.app_id || "App";
    const meta = document.createElement("div");
    meta.className = "launcher-meta";
    meta.textContent = (app.os_name || "OS") + " • " + (app.node_id || "local") + " • " + (app.category || "app");
    left.appendChild(title);
    left.appendChild(meta);

    const badge = document.createElement("span");
    badge.className = hit.local_to_cursor ? "pill ok" : "pill";
    badge.textContent = hit.local_to_cursor ? "native" : "proxy";

    item.appendChild(left);
    item.appendChild(badge);
    item.addEventListener("click", () => launchSelectedApp(idx));
    container.appendChild(item);
  });
}

async function queryLauncher(q) {
  try {
    const cursorNode = topoRouter && topoRouter.active_node_id ? topoRouter.active_node_id : "";
    const url = "/api/launcher/search?q=" + encodeURIComponent(q || "")
      + "&cursor_node=" + encodeURIComponent(cursorNode)
      + "&limit=12";
    const resp = await api(url);
    launcherHits = Array.isArray(resp.hits) ? resp.hits : [];
    launcherSelectedIdx = 0;
    renderLauncherResults();
  } catch (e) {
    toast("Launcher search failed: " + e.message, true);
  }
}

async function openLauncherModal() {
  const modal = document.getElementById("launcherModal");
  const input = document.getElementById("launcherInput");
  if (!modal || !input) {
    return;
  }
  modal.classList.remove("hidden");
  input.value = "";
  input.focus();
  await queryLauncher("");
}

async function launchSelectedApp(idx) {
  const hit = launcherHits[idx];
  if (!hit || !hit.app) {
    return;
  }
  const app = hit.app;
  const cursorNode = topoRouter && topoRouter.active_node_id ? topoRouter.active_node_id : "";
  const cursorDisplay = topoRouter && topoRouter.active_display_id ? topoRouter.active_display_id : "display-1";
  try {
    const resp = await api("/api/launcher/launch", "POST", {
      app_id: app.app_id,
      cursor_node_id: cursorNode,
      cursor_display_id: cursorDisplay,
      dry_run: false
    });
    closeLauncherModal();
    if (resp.toast_message) {
      toast(resp.toast_message, false);
    } else {
      toast("Launched " + (app.display_name || app.app_id) + " (" + (resp.route || "ok") + ")");
    }
  } catch (e) {
    toast("Launch failed: " + e.message, true);
  }
}

async function refreshNotifications() {
  const listEl = document.getElementById("notifList");
  const pill = document.getElementById("notifCountPill");
  if (!listEl || !pill) {
    return;
  }
  try {
    const data = await api("/api/notifications");
    const items = Array.isArray(data.notifications) ? data.notifications : [];
    pill.textContent = items.length + " active";
    listEl.replaceChildren();
    if (!items.length) {
      const empty = document.createElement("div");
      empty.className = "kv";
      empty.textContent = "No active mirrored notifications.";
      listEl.appendChild(empty);
      return;
    }
    for (const n of items) {
      const row = document.createElement("div");
      row.className = "notif-item";

      const main = document.createElement("div");
      main.className = "notif-main";
      const title = document.createElement("div");
      title.className = "notif-title";
      title.textContent = "[" + (n.app_name || "Hive") + "] " + (n.title || "Notification");
      const body = document.createElement("div");
      body.className = "notif-body";
      body.textContent = (n.body || "") + (n.redacted ? " (redacted)" : "");
      main.appendChild(title);
      main.appendChild(body);

      const dismissBtn = document.createElement("button");
      dismissBtn.className = "sec";
      dismissBtn.textContent = "Dismiss";
      dismissBtn.addEventListener("click", async () => {
        try {
          await api("/api/notifications/dismiss", "POST", { notification_id: n.notification_id });
          await refreshNotifications();
        } catch (e) {
          toast("Dismiss failed: " + e.message, true);
        }
      });

      row.appendChild(main);
      row.appendChild(dismissBtn);
      listEl.appendChild(row);
    }
  } catch (e) {
    pill.textContent = "error";
  }
}

const btnQuickLaunch = document.getElementById("btnQuickLaunch");
if (btnQuickLaunch) {
  btnQuickLaunch.addEventListener("click", openLauncherModal);
}
const btnCloseLauncher = document.getElementById("btnCloseLauncher");
if (btnCloseLauncher) {
  btnCloseLauncher.addEventListener("click", closeLauncherModal);
}
const launcherInput = document.getElementById("launcherInput");
if (launcherInput) {
  launcherInput.addEventListener("input", (e) => queryLauncher(e.target.value));
  launcherInput.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      closeLauncherModal();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      if (launcherHits.length) {
        launcherSelectedIdx = (launcherSelectedIdx + 1) % launcherHits.length;
        renderLauncherResults();
      }
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      if (launcherHits.length) {
        launcherSelectedIdx = (launcherSelectedIdx - 1 + launcherHits.length) % launcherHits.length;
        renderLauncherResults();
      }
    } else if (e.key === "Enter") {
      e.preventDefault();
      launchSelectedApp(launcherSelectedIdx);
    }
  });
}
document.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    openLauncherModal();
  } else if (e.key === "Escape") {
    closeLauncherModal();
  }
});

syncInputMasking(false);
refresh().then(scheduleNextPoll);
