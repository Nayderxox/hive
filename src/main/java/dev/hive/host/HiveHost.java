package dev.hive.host;

import dev.hive.config.HiveConfig;
import dev.hive.drivers.Drivers;
import dev.hive.drivers.UsbIpDevice;
import dev.hive.launcher.Launcher;
import dev.hive.protocol.BenchServer;
import dev.hive.protocol.DiscoveryBeacon;
import dev.hive.protocol.LanBenchmarkResult;
import dev.hive.protocol.Protocol;
import dev.hive.protocol.RpcServer;
import dev.hive.security.Security;
import dev.hive.util.Json;
import java.awt.GraphicsEnvironment;
import java.awt.Toolkit;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.StringSelection;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.Supplier;

/** Windows 11 primary host daemon for Hive (hardened & fail-closed). */
public final class HiveHost {
    @FunctionalInterface
    public interface RpcCaller {
        Map<String, Object> call(String method, Map<String, Object> params, double timeoutSeconds) throws IOException;
    }

    private static final DateTimeFormatter LOG_TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss");
    private static final Set<String> BOOL_CONFIG_FIELDS = Set.of(
        "auto_attach_mic",
        "keep_mac_awake",
        "moonlight_audio_on_mac",
        "deskflow_crypto",
        "deskflow_ssh_tunnel",
        "clipboard_auto_sync",
        "enable_udp_discovery",
        "trusted_auto_boot",
        "trusted_auto_connect_mic",
        "trusted_auto_connect_kvm"
    );

    public final HiveConfig config;
    public final Path configPath;
    public final PeerState peer;

    private final ReentrantLock lock = new ReentrantLock();
    private final CountDownLatch stopLatch = new CountDownLatch(1);
    private volatile boolean stopped = false;

    private Process micbridgeProc;
    private Process deskflowProc;
    private Process kvmTunnelProc;
    private String workspaceMode = "standalone";
    private volatile boolean micActive = false;
    private Map<String, Object> lastBenchmark;
    private String lastWinClipSha = "";
    private String lastMacClipSha = "";
    private boolean trustedConnectedOnce = false;
    private volatile Runnable shutdownCallback;
    private final List<String> logs = new ArrayList<>();

    private DiscoveryBeacon beacon;
    private RpcServer rpcServer;
    private BenchServer benchServer;

    private Supplier<String> clipboardReader = HiveHost::readWindowsClipboard;
    private Consumer<String> clipboardWriter = HiveHost::writeWindowsClipboard;
    private RpcCaller rpcCallerOverride;

    public HiveHost(HiveConfig config, Path configPath) {
        this.config = config;
        this.config.role = "host";
        this.configPath = configPath != null ? configPath : HiveConfig.defaultConfigPath();
        this.peer = new PeerState(config.peerIp);
    }

    public void setShutdownCallback(Runnable callback) {
        this.shutdownCallback = callback;
    }

    public void triggerShutdown() {
        Runnable cb = this.shutdownCallback;
        if (cb != null) {
            Thread.ofVirtual().name("hive-host-shutdown").start(cb);
        }
    }

    public void setTestHooks(Supplier<String> reader, Consumer<String> writer, RpcCaller caller) {
        if (reader != null) {
            this.clipboardReader = reader;
        }
        if (writer != null) {
            this.clipboardWriter = writer;
        }
        this.rpcCallerOverride = caller;
    }

    public void setTestServers(BenchServer bench, RpcServer rpc) {
        this.benchServer = bench;
        this.rpcServer = rpc;
    }

    public List<String> getLogsSnapshot() {
        lock.lock();
        try {
            return new ArrayList<>(logs);
        } finally {
            lock.unlock();
        }
    }

    public void log(String message) {
        String stamp = LocalTime.now().format(LOG_TIME_FMT);
        String line = "[" + stamp + "] " + message;
        lock.lock();
        try {
            logs.add(line);
            if (logs.size() > 80) {
                logs.subList(0, logs.size() - 80).clear();
            }
        } finally {
            lock.unlock();
        }
    }

    private Path prepareChildLog(String name) throws IOException {
        return Security.prepareBoundedLog(configPath.getParent().resolve("logs"), name, Security.MAX_LOG_BYTES);
    }

    public void start() throws IOException {
        stopped = false;
        benchServer = new BenchServer("0.0.0.0", config.benchPort, config.pairToken);
        benchServer.start();

        rpcServer = new RpcServer("0.0.0.0", config.rpcPort, config.pairToken, this::handleRpc);
        rpcServer.start();

        if (config.enableUdpDiscovery) {
            beacon = new DiscoveryBeacon(
                config.discoveryPort,
                "host",
                config.nodeName,
                config.pairToken,
                config.rpcPort,
                config.benchPort,
                this::onPeerDiscovered
            );
            beacon.start();
        }

        Thread.ofPlatform().daemon(true).name("hive-supervisor").start(this::supervisorLoop);
        log("Host started (HIVE_V3 ChaCha20-Poly1305 RPC:" + config.rpcPort + ")");
        if (config.trustedAutoBoot && config.peerIp != null && !config.peerIp.isBlank()
            && config.macSshUser != null && !config.macSshUser.isBlank()) {
            Thread.ofPlatform().daemon(true).name("hive-autoboot").start(this::autoBootPeerAsync);
        }
    }

    private void autoBootPeerAsync() {
        pollSatelliteInfo();
        if (!peer.isOnline()) {
            try {
                bootPairedPeer();
            } catch (IOException | RuntimeException e) {
                log("Auto-boot notice: " + e.getMessage());
            }
        }
    }

    public Map<String, Object> bootPairedPeer() throws IOException {
        String targetIp = targetPeerIp();
        if (config.macSshUser == null || config.macSshUser.trim().isEmpty()) {
            throw new IllegalStateException("Set your macOS SSH username first to enable trusted remote boot.");
        }
        Map<String, Object> res = Launcher.remoteBootMacSatellite(targetIp, config.macSshUser, config.macRepoDir);
        log("Triggered paired macOS satellite boot via SSH");
        for (int i = 0; i < 10; i++) {
            pollSatelliteInfo();
            if (peer.isOnline()) {
                runTrustedAutoConnect();
                break;
            }
            try {
                Thread.sleep(500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>(res);
        out.put("peer_online", peer.isOnline());
        return out;
    }

    private void runTrustedAutoConnect() {
        lock.lock();
        try {
            if (trustedConnectedOnce || !peer.isOnline()) {
                return;
            }
            trustedConnectedOnce = true;
        } finally {
            lock.unlock();
        }

        if (config.trustedAutoConnectMic && !micActive) {
            try {
                connectMic();
            } catch (IOException | RuntimeException e) {
                log("Trusted auto-connect mic notice: " + e.getMessage());
            }
        }
        if (config.trustedAutoConnectKvm && !"kvm".equals(workspaceMode)) {
            try {
                setWorkspaceMode("kvm");
            } catch (IOException | RuntimeException e) {
                log("Trusted auto-connect KVM notice: " + e.getMessage());
            }
        }
    }

    public void stop() {
        stopped = true;
        stopLatch.countDown();
        try {
            disconnectMic();
        } catch (IOException | RuntimeException ignored) {
        }
        try {
            setWorkspaceMode("standalone");
        } catch (IOException | RuntimeException ignored) {
        }
        if (beacon != null) {
            beacon.stop();
        }
        if (rpcServer != null) {
            rpcServer.stop();
        }
        if (benchServer != null) {
            benchServer.stop();
        }
    }

    private void onPeerDiscovered(Map<String, Object> msg, String sourceIp) {
        if (!"satellite".equals(msg.get("role"))) {
            return;
        }
        String safeIp;
        try {
            safeIp = Security.validateIpAddress(sourceIp, false, true);
        } catch (IllegalArgumentException e) {
            return;
        }
        String safeName = Security.sanitizeNodeName(Json.asString(msg.get("node_name"), "MacBook"), "MacBook");
        boolean isNew;
        lock.lock();
        try {
            isNew = !safeIp.equals(peer.ip) || !peer.isOnline();
            peer.ip = safeIp;
            peer.nodeName = safeName;
            int rpcP = Json.asInt(msg.get("rpc_port"), config.rpcPort);
            int benchP = Json.asInt(msg.get("bench_port"), config.benchPort);
            peer.rpcPort = rpcP > 0 ? rpcP : config.rpcPort;
            peer.benchPort = benchP > 0 ? benchP : config.benchPort;
            peer.lastSeen = System.currentTimeMillis() / 1000.0;
        } finally {
            lock.unlock();
        }
        if (isNew) {
            log("Authenticated satellite '" + peer.nodeName + "' discovered");
            pollSatelliteInfo();
            Thread.ofVirtual().name("hive-auto-conn").start(this::runTrustedAutoConnect);
        }
    }

    public Map<String, Object> handleRpc(String method, Map<String, Object> params, String peerIp) throws IOException {
        if ("hello".equals(method)) {
            String safeIp = Security.validateIpAddress(peerIp, false, true);
            String fallbackName = !peer.nodeName.isEmpty() ? peer.nodeName : "MacBook";
            String safeName = Security.sanitizeNodeName(Json.asString(params.get("node_name"), fallbackName), "MacBook");
            boolean wasOffline;
            lock.lock();
            try {
                wasOffline = !peer.isOnline();
                peer.ip = safeIp;
                peer.nodeName = safeName;
                int rpcP = Json.asInt(params.get("rpc_port"), config.rpcPort);
                int benchP = Json.asInt(params.get("bench_port"), config.benchPort);
                peer.rpcPort = rpcP > 0 ? rpcP : config.rpcPort;
                peer.benchPort = benchP > 0 ? benchP : config.benchPort;
                peer.lastSeen = System.currentTimeMillis() / 1000.0;
                if (params.get("info") instanceof Map<?, ?>) {
                    peer.satelliteInfo = Json.asMap(params.get("info"));
                }
            } finally {
                lock.unlock();
            }
            if (wasOffline) {
                log("Authenticated handshake from '" + safeName + "'");
                Thread.ofVirtual().name("hive-auto-conn").start(this::runTrustedAutoConnect);
            }
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("role", "host");
            out.put("node_name", config.nodeName);
            return out;
        }
        if ("status".equals(method)) {
            return getStatus(false);
        }
        if ("file_receive".equals(method)) {
            return receiveFileFromPeer(params);
        }
        throw new IllegalArgumentException("Unknown host RPC method: " + method);
    }

    private String targetPeerIp() {
        String raw = (peer.ip != null && !peer.ip.isEmpty()) ? peer.ip : config.peerIp;
        if (raw == null || raw.isEmpty()) {
            throw new IllegalStateException("macOS satellite not discovered yet. Start satellite on macOS or set Peer IP.");
        }
        return Security.validateIpAddress(raw, false, true);
    }

    private Map<String, Object> callSatellite(String method, Map<String, Object> params, double timeoutSeconds)
        throws IOException {
        if (rpcCallerOverride != null) {
            return rpcCallerOverride.call(method, params != null ? params : Map.of(), timeoutSeconds);
        }
        String targetIp = targetPeerIp();
        byte[] senderId = rpcServer != null ? rpcServer.getInstanceId() : null;
        Map<String, Object> resp = Protocol.rpcCall(
            targetIp,
            peer.rpcPort,
            config.pairToken,
            method,
            params != null ? params : Map.of(),
            timeoutSeconds,
            senderId
        );
        if (!Json.asBoolean(resp.get("ok"), false)) {
            throw new IllegalStateException(Json.asString(resp.get("error"), "Satellite RPC failed"));
        }
        Object res = resp.get("result");
        return res != null ? Json.asMap(res) : Map.of();
    }

    private void pollSatelliteInfo() {
        try {
            Map<String, Object> info = callSatellite("status", Map.of(), 3.0);
            lock.lock();
            try {
                peer.satelliteInfo = info;
                String name = Json.asString(info.get("node_name"), "");
                if (!name.isEmpty()) {
                    peer.nodeName = Security.sanitizeNodeName(name, "MacBook");
                }
                peer.lastSeen = System.currentTimeMillis() / 1000.0;
            } finally {
                lock.unlock();
            }
        } catch (IOException | RuntimeException ignored) {
        }
    }

    private void syncAwakeGuard() {
        String anyIp = (peer.ip != null && !peer.ip.isEmpty()) ? peer.ip : config.peerIp;
        if (!config.keepMacAwake || anyIp == null || anyIp.isEmpty()) {
            return;
        }
        boolean shouldStayAwake = micActive || "extend".equals(workspaceMode);
        try {
            callSatellite("awake_set", Map.of("enabled", shouldStayAwake), 3.0);
        } catch (IOException | RuntimeException ignored) {
        }
    }

    private void supervisorLoop() {
        while (!stopped) {
            String anyIp = (peer.ip != null && !peer.ip.isEmpty()) ? peer.ip : config.peerIp;
            if (anyIp != null && !anyIp.isEmpty()) {
                boolean wasOnline = peer.isOnline();
                pollSatelliteInfo();
                if (!wasOnline && peer.isOnline()) {
                    lock.lock();
                    try {
                        trustedConnectedOnce = false;
                    } finally {
                        lock.unlock();
                    }
                    runTrustedAutoConnect();
                } else if (!peer.isOnline()) {
                    lock.lock();
                    try {
                        trustedConnectedOnce = false;
                    } finally {
                        lock.unlock();
                    }
                }
                if (config.autoAttachMic && micActive && "longcable".equals(config.micBackend)) {
                    try {
                        ensureLongcableMicAttached();
                    } catch (IOException | RuntimeException ignored) {
                    }
                }
                if (config.clipboardAutoSync && peer.isOnline()) {
                    tickClipboardSync();
                }
            }
            try {
                if (stopLatch.await(4000, TimeUnit.MILLISECONDS)) {
                    break;
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    // --- Module 1: Mic & USB Peripherals ---

    public List<UsbIpDevice> listRemoteUsbDevices() throws IOException {
        String usbip = Drivers.findUsbipExe();
        String rawIp = (peer.ip != null && !peer.ip.isEmpty()) ? peer.ip : config.peerIp;
        if (usbip == null || rawIp == null || rawIp.isEmpty()) {
            return List.of();
        }
        String targetIp = Security.validateIpAddress(rawIp, false, true);
        try {
            Drivers.CommandResult listProc = Drivers.runCommandCapture(List.of(usbip, "list", "-r", targetIp), null, 5);
            List<UsbIpDevice> devices = Drivers.parseUsbipList(listProc.stdout() + "\n" + listProc.stderr());
            Drivers.CommandResult portProc = Drivers.runCommandCapture(List.of(usbip, "port"), null, 5);
            Map<String, Integer> attached = Drivers.parseUsbipPorts(portProc.stdout());
            for (UsbIpDevice dev : devices) {
                dev.attachedPort = attached.get(dev.busid);
            }
            return devices;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return List.of();
        }
    }

    public Map<String, Object> attachUsbDevice(String busid) throws IOException {
        String safeBusid = Security.validateBusId(busid);
        String usbip = Drivers.findUsbipExe();
        if (usbip == null) {
            throw new IllegalStateException("usbip.exe not found. Run scripts/setup_windows.ps1 -MicOnly first.");
        }
        String targetIp = targetPeerIp();
        try {
            Drivers.CommandResult proc = Drivers.runCommandCapture(
                List.of(usbip, "attach", "-r", targetIp, "-b", safeBusid),
                null,
                8
            );
            if (proc.exitCode() != 0) {
                String err = !proc.stderr().isBlank() ? proc.stderr().trim() : proc.stdout().trim();
                throw new IllegalStateException("usbip attach failed: " + err);
            }
            log("Attached remote USB device " + safeBusid);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("attached", safeBusid);
            out.put("output", proc.stdout().trim());
            return out;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("usbip attach interrupted", e);
        }
    }

    public Map<String, Object> detachUsbPort(int port) throws IOException {
        int safePort = Security.validateUsbPort(port);
        String usbip = Drivers.findUsbipExe();
        if (usbip == null) {
            throw new IllegalStateException("usbip.exe not found.");
        }
        try {
            Drivers.CommandResult proc = Drivers.runCommandCapture(
                List.of(usbip, "detach", "-p", Integer.toString(safePort)),
                null,
                5
            );
            if (proc.exitCode() != 0) {
                String err = !proc.stderr().isBlank() ? proc.stderr().trim() : proc.stdout().trim();
                throw new IllegalStateException(!err.isEmpty() ? err : "usbip detach failed");
            }
            log("Detached USB/IP port " + safePort);
            return Map.of("detached_port", safePort);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("usbip detach interrupted", e);
        }
    }

    private Map<String, Object> ensureLongcableMicAttached() throws IOException {
        List<UsbIpDevice> devices = listRemoteUsbDevices();
        UsbIpDevice mic = Drivers.pickMicDevice(devices, config.micMatchKeywords);
        if (mic == null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("status", "waiting_for_longcable_mic");
            out.put("devices_found", devices.size());
            return out;
        }
        if (mic.attachedPort != null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("status", "already_attached");
            out.put("busid", mic.busid);
            out.put("port", mic.attachedPort);
            return out;
        }
        return attachUsbDevice(mic.busid);
    }

    public Map<String, Object> connectMic() throws IOException {
        String backend = config.micBackend;
        if ("longcable".equals(backend)) {
            try {
                callSatellite("mic_start", Map.of("backend", "longcable"), 8.0);
            } catch (IOException | RuntimeException e) {
                log("Satellite mic_start notice: " + e.getMessage());
            }
            try {
                Thread.sleep(500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            Map<String, Object> res = ensureLongcableMicAttached();
            micActive = true;
            syncAwakeGuard();
            String state = Json.asString(res.get("status"), Json.asString(res.get("attached"), "connected"));
            log("Mic connect (longcable): " + state);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("backend", "longcable");
            out.putAll(res);
            return out;
        }

        if ("micbridge".equals(backend)) {
            String exe = Drivers.findMicbridgeExe();
            if (exe == null) {
                throw new IllegalStateException("micbridge.exe not found. Install dieterpl/micbridge or use longcable.");
            }
            String winDev = Security.validateCliLabel(config.micbridgeWinDevice, "micbridge_win_device", false);
            String macDev = Security.validateCliLabel(config.micbridgeMacDevice, "micbridge_mac_device", true);
            disconnectMic();
            Path logPath = prepareChildLog("micbridge-host");
            micbridgeProc = new ProcessBuilder(exe, "recv", "--device", winDev)
                .redirectOutput(ProcessBuilder.Redirect.appendTo(logPath.toFile()))
                .redirectErrorStream(true)
                .start();
            Map<String, Object> satRes = callSatellite(
                "mic_start",
                Map.of("backend", "micbridge", "device", macDev),
                8.0
            );
            micActive = true;
            syncAwakeGuard();
            log("Mic connect (micbridge -> " + winDev + ")");
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("backend", "micbridge");
            out.put("satellite", satRes);
            return out;
        }

        throw new IllegalArgumentException("Unsupported mic_backend: " + backend);
    }

    public Map<String, Object> reconnectMic() throws IOException {
        log("Reconnecting macOS mic...");
        disconnectMic();
        try {
            Thread.sleep(600);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return connectMic();
    }

    public Map<String, Object> disconnectMic() throws IOException {
        micActive = false;
        terminateProcess(micbridgeProc);
        micbridgeProc = null;

        if ("longcable".equals(config.micBackend)) {
            for (UsbIpDevice dev : listRemoteUsbDevices()) {
                if (dev.attachedPort != null && Drivers.pickMicDevice(List.of(dev), config.micMatchKeywords) != null) {
                    try {
                        detachUsbPort(dev.attachedPort);
                    } catch (IOException | RuntimeException ignored) {
                    }
                }
            }
        }
        String anyIp = (peer.ip != null && !peer.ip.isEmpty()) ? peer.ip : config.peerIp;
        if (anyIp != null && !anyIp.isEmpty()) {
            try {
                callSatellite("mic_stop", Map.of(), 3.0);
            } catch (IOException | RuntimeException ignored) {
            }
        }
        syncAwakeGuard();
        log("Mic bridge disconnected");
        return Map.of("disconnected", true);
    }

    // --- Unified Workspace Mode Switcher ---

    public Map<String, Object> setWorkspaceMode(String rawMode) throws IOException {
        String mode = rawMode == null ? "" : rawMode.toLowerCase(Locale.ROOT).trim();
        if (!"standalone".equals(mode) && !"extend".equals(mode) && !"kvm".equals(mode)) {
            throw new IllegalArgumentException("Invalid workspace mode: " + mode);
        }

        if ("standalone".equals(mode)) {
            stopExtendedScreenRaw();
            stopKvmRaw();
            workspaceMode = "standalone";
            syncAwakeGuard();
            log("Workspace mode -> Standalone");
            return Map.of("mode", "standalone");
        }

        if ("extend".equals(mode)) {
            stopKvmRaw();
            Map<String, Object> res = startExtendedScreenRaw();
            workspaceMode = "extend";
            syncAwakeGuard();
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("mode", "extend");
            out.putAll(res);
            return out;
        }

        stopExtendedScreenRaw();
        Map<String, Object> res = startKvmRaw();
        workspaceMode = "kvm";
        syncAwakeGuard();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("mode", "kvm");
        out.putAll(res);
        return out;
    }

    private Map<String, Object> startExtendedScreenRaw() throws IOException {
        Map<String, Object> apollo = Drivers.checkWindowsService(List.of("Apollo", "ApolloService", "SunshineService"));
        if (!Json.asBoolean(apollo.get("installed"), false)) {
            throw new IllegalStateException("Apollo service not installed on Windows. Run scripts/setup_windows.ps1 -Full.");
        }
        String svcName = Json.asString(apollo.get("service_name"), "");
        if (!Json.asBoolean(apollo.get("running"), false) && !svcName.isEmpty()) {
            try {
                Drivers.runCommandCapture(List.of("sc", "start", svcName), null, 5);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        String appName = Security.validateCliLabel(config.moonlightAppName, "moonlight_app_name", false);
        Map<String, Object> params = new LinkedHashMap<>();
        params.put("app_name", appName);
        params.put("fps", Math.max(15, Math.min(config.moonlightFps, 240)));
        params.put("bitrate_kbps", Math.max(1000, Math.min(config.moonlightBitrateKbps, 150000)));
        params.put("display_mode", config.moonlightDisplayMode);
        params.put("audio_on_mac", config.moonlightAudioOnMac);

        Map<String, Object> res = callSatellite("screen_start", params, 8.0);
        log("Workspace mode -> Extended Display (audio on " + (config.moonlightAudioOnMac ? "Mac" : "Windows") + ")");
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("apollo", apollo);
        out.put("satellite", res);
        return out;
    }

    private void stopExtendedScreenRaw() {
        String anyIp = (peer.ip != null && !peer.ip.isEmpty()) ? peer.ip : config.peerIp;
        if (anyIp != null && !anyIp.isEmpty()) {
            try {
                callSatellite("screen_stop", Map.of(), 3.0);
            } catch (IOException | RuntimeException ignored) {
            }
        }
    }

    public Map<String, Object> startKvmRaw() throws IOException {
        String exe = Drivers.findDeskflowCore();
        if (exe == null) {
            throw new IllegalStateException("Deskflow not found on Windows. Run scripts/setup_windows.ps1 -Full.");
        }
        stopKvmRaw();

        String targetIp = targetPeerIp();
        String rawMacName = !peer.nodeName.isEmpty()
            ? peer.nodeName
            : Json.asString(peer.satelliteInfo.get("node_name"), "MacBook");
        String macName = Security.sanitizeNodeName(rawMacName, "MacBook");
        String hostName = Security.sanitizeNodeName(config.nodeName, "Windows-PC");

        boolean useSsh = config.deskflowSshTunnel;
        String sshUser;
        String bindIface;
        boolean tlsEnabled;
        if (useSsh) {
            if (config.macSshUser == null || config.macSshUser.trim().isEmpty()) {
                throw new IllegalStateException(
                    "Fail-closed: set your macOS SSH username before starting SSH-tunneled KVM "
                        + "(prevents silent downgrade to unencrypted LAN)."
                );
            }
            sshUser = Security.validateSshUser(config.macSshUser, false);
            bindIface = "127.0.0.1";
            tlsEnabled = false;
        } else {
            if (!config.deskflowCrypto) {
                throw new IllegalStateException(
                    "Fail-closed: refusing plaintext KVM on LAN. Enable deskflow_ssh_tunnel or deskflow_crypto."
                );
            }
            sshUser = "";
            bindIface = "0.0.0.0";
            tlsEnabled = true;
        }

        Path parentDir = configPath.getParent();
        Files.createDirectories(parentDir);
        Path layoutPath = parentDir.resolve("deskflow-layout.conf");
        Path settingsPath = parentDir.resolve("deskflow-host-settings.conf");
        Files.writeString(
            layoutPath,
            Drivers.generateDeskflowConf(hostName, macName, config.macScreenEdge),
            StandardCharsets.UTF_8
        );
        Files.writeString(
            settingsPath,
            Drivers.generateDeskflowServerSettings(hostName, macName, layoutPath.toString(), 24800, tlsEnabled, bindIface),
            StandardCharsets.UTF_8
        );

        String exeName = Path.of(exe).getFileName().toString().toLowerCase(Locale.ROOT);
        boolean isCore = exeName.equals("deskflow-core") || exeName.equals("deskflow-core.exe");
        List<String> cmd = isCore
            ? List.of(exe, "server", "--new-instance", "-s", settingsPath.toString())
            : List.of(exe, "-f", "-c", layoutPath.toString());

        Path serverLog = prepareChildLog("deskflow-server");
        deskflowProc = new ProcessBuilder(cmd)
            .redirectOutput(ProcessBuilder.Redirect.appendTo(serverLog.toFile()))
            .redirectErrorStream(true)
            .start();

        try {
            Thread.sleep(700);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }

        String satTarget;
        if (useSsh) {
            Path tunnelLog = prepareChildLog("deskflow-tunnel");
            kvmTunnelProc = new ProcessBuilder(
                "ssh",
                "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=yes",
                "-o", "IdentitiesOnly=yes",
                "-o", "ServerAliveInterval=15",
                "-o", "ExitOnForwardFailure=yes",
                "-N",
                "-R", "127.0.0.1:24800:127.0.0.1:24800",
                "--",
                sshUser + "@" + targetIp
            )
                .redirectOutput(ProcessBuilder.Redirect.appendTo(tunnelLog.toFile()))
                .redirectErrorStream(true)
                .start();

            try {
                Thread.sleep(1000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            if (!kvmTunnelProc.isAlive()) {
                stopKvmRaw();
                throw new IllegalStateException(
                    "SSH tunnel for KVM failed to start (check mac_ssh_user, SSH key auth, and known_hosts)."
                );
            }
            satTarget = "127.0.0.1";
        } else {
            satTarget = "";
        }

        Map<String, Object> satRes = callSatellite(
            "kvm_start",
            Map.of("use_loopback", useSsh, "mac_name", macName, "crypto", tlsEnabled),
            8.0
        );
        log(
            "Workspace mode -> Mouse & Keyboard KVM ('" + macName + "' on " + config.macScreenEdge
                + ", " + (useSsh ? "SSH tunnel 127.0.0.1" : "TLS LAN") + ")"
        );
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("transport", useSsh ? "ssh-tunnel" : "tls-lan");
        out.put("bind_interface", bindIface);
        out.put("sat_target", !satTarget.isEmpty() ? satTarget : "peer_ip");
        out.put("satellite", satRes);
        return out;
    }

    private void stopKvmRaw() {
        terminateProcess(kvmTunnelProc);
        kvmTunnelProc = null;
        terminateProcess(deskflowProc);
        deskflowProc = null;
        String anyIp = (peer.ip != null && !peer.ip.isEmpty()) ? peer.ip : config.peerIp;
        if (anyIp != null && !anyIp.isEmpty()) {
            try {
                callSatellite("kvm_stop", Map.of(), 3.0);
            } catch (IOException | RuntimeException ignored) {
            }
        }
    }

    public Map<String, Object> startExtendedScreen() throws IOException {
        return setWorkspaceMode("extend");
    }

    public Map<String, Object> stopExtendedScreen() throws IOException {
        return setWorkspaceMode("standalone");
    }

    public Map<String, Object> startKvm() throws IOException {
        return setWorkspaceMode("kvm");
    }

    public Map<String, Object> stopKvm() throws IOException {
        return setWorkspaceMode("standalone");
    }

    // --- Internal Bridges: Encrypted Clipboard Sync & LAN File Drop ---

    public Map<String, Object> pushClipboardToMac(String text) throws IOException {
        String payload = text == null ? clipboardReader.get() : text;
        byte[] raw = payload.getBytes(StandardCharsets.UTF_8);
        if (raw.length > Security.MAX_CLIPBOARD_BYTES) {
            throw new IllegalArgumentException(
                "Clipboard payload exceeds " + (Security.MAX_CLIPBOARD_BYTES / (1024 * 1024)) + " MiB limit"
            );
        }
        String digest = raw.length > 0 ? Security.sha256Hex(raw) : "";
        Map<String, Object> res = callSatellite("clipboard_set", Map.of("text", payload, "strict", true), 8.0);
        lastWinClipSha = digest;
        lastMacClipSha = digest;
        log("Pushed encrypted clipboard to macOS (" + payload.length() + " chars)");
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("pushed_chars", payload.length());
        out.put("satellite", res);
        return out;
    }

    public Map<String, Object> pullClipboardFromMac() throws IOException {
        Map<String, Object> res = callSatellite("clipboard_get", Map.of(), 8.0);
        if (Json.asBoolean(res.get("skipped"), false)) {
            throw new IllegalArgumentException(Json.asString(res.get("reason"), "Clipboard payload exceeds 2 MiB limit"));
        }
        String text = Json.asString(res.get("text"), "");
        byte[] raw = text.getBytes(StandardCharsets.UTF_8);
        if (raw.length > Security.MAX_CLIPBOARD_BYTES) {
            throw new IllegalArgumentException(
                "Clipboard payload exceeds " + (Security.MAX_CLIPBOARD_BYTES / (1024 * 1024)) + " MiB limit"
            );
        }
        String digest = Json.asString(res.get("sha256"), raw.length > 0 ? Security.sha256Hex(raw) : "");
        clipboardWriter.accept(text);
        lastWinClipSha = digest;
        lastMacClipSha = digest;
        log("Pulled encrypted clipboard from macOS (" + text.length() + " chars)");
        return Map.of("pulled_chars", text.length());
    }

    public void tickClipboardSync() {
        try {
            String winNow = clipboardReader.get();
            if (winNow == null) {
                winNow = "";
            }
            byte[] winRaw = !winNow.isEmpty() ? winNow.getBytes(StandardCharsets.UTF_8) : new byte[0];
            String winSha = winRaw.length > 0 ? Security.sha256Hex(winRaw) : "";
            if (!winNow.isEmpty() && !winSha.equals(lastWinClipSha)) {
                if (winRaw.length > Security.MAX_CLIPBOARD_BYTES) {
                    lastWinClipSha = winSha;
                    log(
                        "Skipped clipboard auto-sync (" + (winRaw.length / 1024) + " KiB exceeds "
                            + (Security.MAX_CLIPBOARD_BYTES / (1024 * 1024)) + " MiB limit)"
                    );
                    return;
                }
                callSatellite("clipboard_set", Map.of("text", winNow), 2.0);
                lastWinClipSha = winSha;
                lastMacClipSha = winSha;
                return;
            }

            Map<String, Object> res = callSatellite("clipboard_get", Map.of("known_sha256", lastMacClipSha), 2.0);
            if (Json.asBoolean(res.get("unchanged"), false) || Json.asBoolean(res.get("skipped"), false)) {
                String resSha = Json.asString(res.get("sha256"), "");
                if (!resSha.isEmpty()) {
                    lastMacClipSha = resSha;
                }
                return;
            }
            String macNow = Json.asString(res.get("text"), "");
            if (macNow.isEmpty()) {
                return;
            }
            byte[] macRaw = macNow.getBytes(StandardCharsets.UTF_8);
            String macSha = Json.asString(res.get("sha256"), Security.sha256Hex(macRaw));
            if (macRaw.length > Security.MAX_CLIPBOARD_BYTES) {
                lastMacClipSha = macSha;
                return;
            }
            if (!macSha.equals(lastMacClipSha)) {
                clipboardWriter.accept(macNow);
                lastMacClipSha = macSha;
                lastWinClipSha = macSha;
            }
        } catch (IOException | RuntimeException ignored) {
        }
    }

    public Map<String, Object> sendFileToMac(String filename, String contentB64) throws IOException {
        if (contentB64 == null || contentB64.length() > Security.MAX_FILE_B64_CHARS) {
            throw new IllegalArgumentException(
                "File exceeds " + (Security.MAX_FILE_BYTES / (1024 * 1024)) + " MiB limit"
            );
        }
        byte[] raw = Base64.getDecoder().decode(contentB64);
        if (raw.length > Security.MAX_FILE_BYTES) {
            throw new IllegalArgumentException(
                "File exceeds " + (Security.MAX_FILE_BYTES / (1024 * 1024)) + " MiB limit"
            );
        }
        String rawName = filename == null ? "" : filename;
        int sep = Math.max(rawName.lastIndexOf('/'), rawName.lastIndexOf('\\'));
        String safeName = (sep >= 0 ? rawName.substring(sep + 1) : rawName).trim();
        if (safeName.isEmpty()) {
            throw new IllegalArgumentException("Invalid filename");
        }
        Map<String, Object> res = callSatellite(
            "file_receive",
            Map.of("filename", safeName, "content_b64", contentB64),
            20.0
        );
        log("Sent encrypted file '" + safeName + "' (" + raw.length + " bytes) to macOS Hive-Inbox");
        return res;
    }

    private Map<String, Object> receiveFileFromPeer(Map<String, Object> params) throws IOException {
        String b64 = Json.asString(params.get("content_b64"), "");
        if (b64.length() > Security.MAX_FILE_B64_CHARS) {
            throw new IllegalArgumentException(
                "File exceeds " + (Security.MAX_FILE_BYTES / (1024 * 1024)) + " MiB limit"
            );
        }
        byte[] raw = Base64.getDecoder().decode(b64);
        if (raw.length > Security.MAX_FILE_BYTES) {
            throw new IllegalArgumentException(
                "File exceeds " + (Security.MAX_FILE_BYTES / (1024 * 1024)) + " MiB limit"
            );
        }
        Path inbox = Path.of(System.getProperty("user.home"), "Downloads", "Hive-Inbox");
        Path dst = Security.safeInboxPath(inbox, Json.asString(params.get("filename"), ""));
        Files.write(dst, raw);
        log("Received encrypted file '" + dst.getFileName() + "' (" + raw.length + " bytes)");
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("saved_to", dst.toString());
        out.put("bytes", raw.length);
        return out;
    }

    // --- Authenticated LAN Speed & Latency Benchmark ---

    public Map<String, Object> runBenchmark() throws IOException {
        String targetIp = targetPeerIp();
        LanBenchmarkResult res = Protocol.runLanBenchmark(
            targetIp,
            peer.benchPort,
            config.pairToken,
            12,
            16,
            8.0
        );
        Map<String, Object> resultMap = res.toMap();
        lock.lock();
        try {
            this.lastBenchmark = resultMap;
        } finally {
            lock.unlock();
        }
        log(
            "LAN Bench: " + resultMap.get("rtt_avg_ms") + " ms avg "
                + "(jitter " + resultMap.get("jitter_ms") + " ms), "
                + resultMap.get("throughput_mbps") + " Mbps"
        );
        return resultMap;
    }

    public Map<String, Object> updateConfig(Map<String, Object> updates) throws IOException {
        if (updates == null) {
            throw new IllegalArgumentException("Config patch must be a JSON object");
        }
        lock.lock();
        try {
            if (updates.containsKey("peer_ip")) {
                String val = Security.validateIpAddress(Json.asString(updates.get("peer_ip"), ""), true, true);
                config.peerIp = val;
                if (!val.isEmpty()) {
                    peer.ip = val;
                }
            }
            if (updates.containsKey("mic_backend")) {
                String val = Json.asString(updates.get("mic_backend"), "").trim();
                if (!"longcable".equals(val) && !"micbridge".equals(val)) {
                    throw new IllegalArgumentException("mic_backend must be 'longcable' or 'micbridge'");
                }
                config.micBackend = val;
            }
            if (updates.containsKey("mac_screen_edge")) {
                String val = Json.asString(updates.get("mac_screen_edge"), "").trim().toLowerCase(Locale.ROOT);
                if (!Set.of("left", "right", "top", "bottom", "up", "down").contains(val)) {
                    throw new IllegalArgumentException("Invalid mac_screen_edge");
                }
                config.macScreenEdge = val;
            }
            if (updates.containsKey("mac_ssh_user")) {
                config.macSshUser = Security.validateSshUser(Json.asString(updates.get("mac_ssh_user"), ""), true);
            }
            if (updates.containsKey("micbridge_win_device")) {
                config.micbridgeWinDevice = Security.validateCliLabel(
                    Json.asString(updates.get("micbridge_win_device"), ""),
                    "micbridge_win_device",
                    false
                );
            }
            if (updates.containsKey("micbridge_mac_device")) {
                config.micbridgeMacDevice = Security.validateCliLabel(
                    Json.asString(updates.get("micbridge_mac_device"), ""),
                    "micbridge_mac_device",
                    true
                );
            }
            if (updates.containsKey("moonlight_app_name")) {
                config.moonlightAppName = Security.validateCliLabel(
                    Json.asString(updates.get("moonlight_app_name"), ""),
                    "moonlight_app_name",
                    false
                );
            }
            if (updates.containsKey("moonlight_fps")) {
                config.moonlightFps = Math.max(15, Math.min(Json.asInt(updates.get("moonlight_fps"), 60), 240));
            }
            if (updates.containsKey("moonlight_bitrate_kbps")) {
                config.moonlightBitrateKbps = Math.max(
                    1000,
                    Math.min(Json.asInt(updates.get("moonlight_bitrate_kbps"), 25000), 150000)
                );
            }
            for (String boolField : BOOL_CONFIG_FIELDS) {
                if (updates.containsKey(boolField)) {
                    applyBoolField(boolField, Json.asBoolean(updates.get(boolField), false));
                }
            }
            config.save(configPath);
        } finally {
            lock.unlock();
        }
        syncAwakeGuard();
        List<String> keys = new ArrayList<>(updates.keySet());
        Collections.sort(keys);
        log("Config updated: " + String.join(", ", keys));
        return getStatus(false);
    }

    private void applyBoolField(String name, boolean value) {
        switch (name) {
            case "auto_attach_mic" -> config.autoAttachMic = value;
            case "keep_mac_awake" -> config.keepMacAwake = value;
            case "moonlight_audio_on_mac" -> config.moonlightAudioOnMac = value;
            case "deskflow_crypto" -> config.deskflowCrypto = value;
            case "deskflow_ssh_tunnel" -> config.deskflowSshTunnel = value;
            case "clipboard_auto_sync" -> config.clipboardAutoSync = value;
            case "enable_udp_discovery" -> config.enableUdpDiscovery = value;
            case "trusted_auto_boot" -> config.trustedAutoBoot = value;
            case "trusted_auto_connect_mic" -> config.trustedAutoConnectMic = value;
            case "trusted_auto_connect_kvm" -> config.trustedAutoConnectKvm = value;
            default -> {
            }
        }
    }

    public Map<String, Object> getStatus(boolean revealSensitive) {
        lock.lock();
        try {
            List<Map<String, Object>> usbDevices = new ArrayList<>();
            if (peer.isOnline() && Drivers.findUsbipExe() != null) {
                try {
                    for (UsbIpDevice dev : listRemoteUsbDevices()) {
                        usbDevices.add(dev.toMap());
                    }
                } catch (IOException | RuntimeException ignored) {
                }
            }

            String hostIp = revealSensitive ? Protocol.getPrimaryLanIp() : "[hidden]";
            String peerIpRaw = (peer.ip != null && !peer.ip.isEmpty()) ? peer.ip : config.peerIp;
            String peerIp = revealSensitive ? peerIpRaw : (!peerIpRaw.isEmpty() ? "[hidden]" : "");
            String cfgPeerIp = revealSensitive ? config.peerIp : "";
            String cfgSshUser = revealSensitive ? config.macSshUser : "";
            String tokenHint = revealSensitive ? maskToken(config.pairToken) : "[hidden]";
            Map<String, Object> bench = lastBenchmark != null ? new LinkedHashMap<>(lastBenchmark) : null;
            if (bench != null && !revealSensitive) {
                bench.put("target_ip", "[hidden]");
            }

            Map<String, Object> tools = new LinkedHashMap<>();
            tools.put("usbip", Drivers.findUsbipExe() != null);
            tools.put("micbridge", Drivers.findMicbridgeExe() != null);
            tools.put("deskflow", Drivers.findDeskflowCore() != null);
            tools.put("apollo", Drivers.checkWindowsService(List.of("Apollo", "ApolloService", "SunshineService")));

            Map<String, Object> hostObj = new LinkedHashMap<>();
            hostObj.put("node_name", config.nodeName);
            hostObj.put("ip", hostIp);
            hostObj.put("pair_token_hint", tokenHint);
            hostObj.put("tools", tools);

            Map<String, Object> peerObj = new LinkedHashMap<>();
            peerObj.put("online", peer.isOnline());
            peerObj.put("node_name", !peer.nodeName.isEmpty() ? peer.nodeName : "(waiting for macOS...)");
            peerObj.put("ip", peerIp);
            Double ago = peer.lastSeen > 0.0
                ? Math.round(((System.currentTimeMillis() / 1000.0) - peer.lastSeen) * 10.0) / 10.0
                : null;
            peerObj.put("last_seen_ago_s", ago);
            peerObj.put("satellite_info", peer.satelliteInfo);

            Map<String, Object> modules = new LinkedHashMap<>();
            modules.put("workspace_mode", workspaceMode);
            modules.put("mic_active", micActive);
            modules.put("mic_backend", config.micBackend);
            modules.put("micbridge_running", micbridgeProc != null && micbridgeProc.isAlive());
            modules.put("screen_active", "extend".equals(workspaceMode));
            modules.put("kvm_running", deskflowProc != null && deskflowProc.isAlive());
            modules.put("kvm_ssh_tunnel_running", kvmTunnelProc != null && kvmTunnelProc.isAlive());
            modules.put("usb_devices", usbDevices);

            Map<String, Object> cfgObj = new LinkedHashMap<>();
            cfgObj.put("peer_ip", cfgPeerIp);
            cfgObj.put("peer_ip_configured", config.peerIp != null && !config.peerIp.isEmpty());
            cfgObj.put("mac_ssh_user", cfgSshUser);
            cfgObj.put("mac_ssh_user_configured", config.macSshUser != null && !config.macSshUser.isEmpty());
            cfgObj.put("mic_backend", config.micBackend);
            cfgObj.put("auto_attach_mic", config.autoAttachMic);
            cfgObj.put("keep_mac_awake", config.keepMacAwake);
            cfgObj.put("micbridge_win_device", config.micbridgeWinDevice);
            cfgObj.put("mac_screen_edge", config.macScreenEdge);
            cfgObj.put("moonlight_app_name", config.moonlightAppName);
            cfgObj.put("moonlight_fps", config.moonlightFps);
            cfgObj.put("moonlight_audio_on_mac", config.moonlightAudioOnMac);
            cfgObj.put("deskflow_ssh_tunnel", config.deskflowSshTunnel);
            cfgObj.put("clipboard_auto_sync", config.clipboardAutoSync);
            cfgObj.put("trusted_auto_boot", config.trustedAutoBoot);
            cfgObj.put("trusted_auto_connect_mic", config.trustedAutoConnectMic);
            cfgObj.put("trusted_auto_connect_kvm", config.trustedAutoConnectKvm);

            int logFrom = Math.max(0, logs.size() - 30);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("privacy_masked", !revealSensitive);
            out.put("host", hostObj);
            out.put("peer", peerObj);
            out.put("modules", modules);
            out.put("config", cfgObj);
            out.put("benchmark", bench);
            out.put("logs", new ArrayList<>(logs.subList(logFrom, logs.size())));
            return out;
        } finally {
            lock.unlock();
        }
    }

    private static String maskToken(String token) {
        if (token == null || token.length() <= 8) {
            return "****";
        }
        return token.substring(0, 4) + "..." + token.substring(token.length() - 4);
    }

    private static void terminateProcess(Process proc) {
        if (proc != null && proc.isAlive()) {
            proc.destroy();
            try {
                if (!proc.waitFor(3, TimeUnit.SECONDS)) {
                    proc.destroyForcibly();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                proc.destroyForcibly();
            }
        }
    }

    public static String readWindowsClipboard() {
        if (!Security.isWindows()) {
            return "";
        }
        if (!GraphicsEnvironment.isHeadless()) {
            try {
                Object data = Toolkit.getDefaultToolkit().getSystemClipboard().getData(DataFlavor.stringFlavor);
                if (data instanceof String s) {
                    return s;
                }
            } catch (Exception ignored) {
            }
        }
        try {
            Drivers.CommandResult proc = Drivers.runCommandCapture(
                List.of("powershell", "-NoProfile", "-Command", "Get-Clipboard -Raw"),
                null,
                3
            );
            return proc.exitCode() == 0 ? proc.stdout() : "";
        } catch (IOException | InterruptedException e) {
            return "";
        }
    }

    public static void writeWindowsClipboard(String text) {
        if (!Security.isWindows()) {
            return;
        }
        String payload = text != null ? text : "";
        if (!GraphicsEnvironment.isHeadless()) {
            try {
                Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(payload), null);
                return;
            } catch (Exception ignored) {
            }
        }
        try {
            Drivers.runCommandCapture(
                List.of("powershell", "-NoProfile", "-Command", "Set-Clipboard -Value ([Console]::In.ReadToEnd())"),
                payload,
                3
            );
        } catch (IOException | InterruptedException ignored) {
        }
    }
}
