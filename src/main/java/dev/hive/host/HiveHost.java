package dev.hive.host;

import dev.hive.config.DisplayMode;
import dev.hive.config.HiveConfig;
import dev.hive.config.KvmTransport;
import dev.hive.config.MicBackend;
import dev.hive.config.NodeRole;
import dev.hive.config.ScreenEdge;
import dev.hive.config.WorkspaceMode;
import dev.hive.drivers.Drivers;
import dev.hive.drivers.UsbIpDevice;
import dev.hive.launcher.CrossOsAppIndex;
import dev.hive.launcher.Launcher;
import dev.hive.launcher.MirroredNotification;
import dev.hive.launcher.NotificationMirrorService;
import dev.hive.launcher.UnifiedLauncherService;
import dev.hive.mesh.BidirectionalInputRouter;
import dev.hive.mesh.GlobalSceneGraph;
import dev.hive.mesh.HyprlandBridge;
import dev.hive.mesh.MonitorDiscovery;
import dev.hive.mesh.NativeFabricRuntime;
import dev.hive.mobile.AndroidAppLaunchSpec;
import dev.hive.mobile.AndroidNodeBridge;
import dev.hive.mobile.AndroidSafeAreaViewport;
import dev.hive.mobile.AppleDeviceSpec;
import dev.hive.mobile.UniversalDisplayHub;
import dev.hive.mobile.WebCodecsDisplaySpec;
import dev.hive.mesh.MonitorRect;
import dev.hive.protocol.BenchServer;
import dev.hive.protocol.DiscoveryBeacon;
import dev.hive.protocol.HiveCrypto;
import dev.hive.protocol.LanBenchmarkResult;
import dev.hive.protocol.Protocol;
import dev.hive.protocol.RpcServer;
import dev.hive.security.FileInbox;
import dev.hive.security.SecureFiles;
import dev.hive.security.Security;
import dev.hive.transfer.FileTransferService;
import dev.hive.transfer.LazyFileBroker;
import dev.hive.util.Json;
import dev.hive.util.ProcessUtil;
import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Windows 11 primary host daemon and RPC facade for Hive (HIVE_V4).
 * Delegates mic/USB, workspace KVM/display, clipboard sync, file inbox, and lock-free status
 * assembly to cohesive controllers injected via constructors.
 */
public final class HiveHost implements AutoCloseable {
    @FunctionalInterface
    public interface RpcCaller {
        Map<String, Object> call(String method, Map<String, Object> params, double timeoutSeconds) throws IOException;
    }

    private static final DateTimeFormatter LOG_TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss");
    private static final Set<String> BOOL_CONFIG_FIELDS = Set.of(
        "auto_attach_mic",
        "keep_mac_awake",
        "moonlight_audio_on_mac",
        "clipboard_auto_sync",
        "enable_udp_discovery",
        "trusted_auto_boot",
        "trusted_auto_connect_mic",
        "trusted_auto_connect_kvm",
        "deskflow_clipboard_sync",
        "tiler_enabled"
    );
    private static final Set<String> ALLOWED_CONFIG_KEYS = Set.of(
        "peer_ip",
        "bind_address",
        "mic_backend",
        "mac_screen_edge",
        "mac_ssh_user",
        "win_ssh_user",
        "mac_repo_dir",
        "micbridge_win_device",
        "micbridge_mac_device",
        "moonlight_app_name",
        "moonlight_fps",
        "moonlight_bitrate_kbps",
        "moonlight_display_mode",
        "auto_attach_mic",
        "keep_mac_awake",
        "moonlight_audio_on_mac",
        "clipboard_auto_sync",
        "enable_udp_discovery",
        "trusted_auto_boot",
        "trusted_auto_connect_mic",
        "trusted_auto_connect_kvm",
        "kvm_transport",
        "deskflow_clipboard_sync",
        "deskflow_switch_delay_ms",
        "tiler_enabled"
    );

    private final Path configPath;
    private final Path configDir;
    private final PeerState peer;
    private final NativeFabricRuntime nativeFabric;
    private final boolean allowLoopbackPeers;
    private final boolean enableNativeEngine;

    private final ReentrantLock configLock = new ReentrantLock();
    private final Object logLock = new Object();
    private final Object lifecycleLock = new Object();
    private final CountDownLatch stopLatch = new CountDownLatch(1);
    private final AtomicBoolean trustedConnectedOnce = new AtomicBoolean(false);

    private volatile HiveConfig config;
    private volatile HiveCrypto.KeyRing keyRing;
    private volatile boolean started;
    private volatile boolean stopped;
    private volatile Map<String, Object> lastBenchmark;
    private volatile Runnable shutdownCallback;

    private final List<String> logs = new ArrayList<>();
    private final RpcCaller rpcCallerOverride;
    private final FileTransferService fileTransfer;
    private final MicUsbController micController;
    private final WorkspaceController workspaceController;
    private final ClipboardSyncController clipboardController;
    private final HostStatusService statusService;
    private final GlobalSceneGraph sceneGraph = new GlobalSceneGraph();
    private final BidirectionalInputRouter inputRouter;
    private final AtomicReference<CrossOsAppIndex> appIndexRef = new AtomicReference<>(new CrossOsAppIndex());
    private final CrossOsAppIndex appIndex = appIndexRef.get();
    private final NotificationMirrorService notificationService = new NotificationMirrorService();
    private final AndroidNodeBridge androidNodeBridge = new AndroidNodeBridge(null);
    private final UniversalDisplayHub universalDisplayHub = new UniversalDisplayHub(null);
    private final UnifiedLauncherService launcherService;
    private final AtomicReference<LazyFileBroker> lazyFileBrokerRef = new AtomicReference<>();
    private final LazyFileBroker lazyFileBroker;

    private DiscoveryBeacon beacon;
    private RpcServer rpcServer;
    private BenchServer benchServer;

    public HiveHost(HiveConfig config, Path configPath) {
        this(
            config,
            configPath,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            false,
            700L,
            1000L,
            500L,
            600L,
            200L,
            5,
            400L,
            true
        );
    }

    /** Package-private dependency-injection constructor for deterministic unit and integration testing. */
    HiveHost(
        HiveConfig config,
        Path configPath,
        Supplier<String> clipboardReader,
        Consumer<String> clipboardWriter,
        RpcCaller rpcCallerOverride,
        FileTransferService fileTransfer,
        HostStatusService statusService,
        ProcessUtil.ProcessRunner processRunner,
        MicUsbController.ProcessStarter processStarter,
        Supplier<String> deskflowFinder,
        Function<List<String>, Map<String, Object>> serviceChecker,
        Supplier<String> usbipFinder,
        Supplier<String> micbridgeFinder,
        boolean allowLoopbackPeers,
        long deskflowStartDelayMs,
        long tunnelStartDelayMs
    ) {
        this(
            config,
            configPath,
            clipboardReader,
            clipboardWriter,
            rpcCallerOverride,
            fileTransfer,
            statusService,
            processRunner,
            processStarter,
            deskflowFinder,
            serviceChecker,
            usbipFinder,
            micbridgeFinder,
            allowLoopbackPeers,
            deskflowStartDelayMs,
            tunnelStartDelayMs,
            deskflowStartDelayMs > 0L ? 500L : 0L,
            deskflowStartDelayMs > 0L ? 600L : 0L,
            deskflowStartDelayMs > 0L ? 200L : 0L,
            deskflowStartDelayMs > 0L ? 5 : 3,
            deskflowStartDelayMs > 0L ? 400L : 0L,
            false
        );
    }

    /** Package-private full DI constructor allowing explicit timing configuration in tests. */
    HiveHost(
        HiveConfig config,
        Path configPath,
        Supplier<String> clipboardReader,
        Consumer<String> clipboardWriter,
        RpcCaller rpcCallerOverride,
        FileTransferService fileTransfer,
        HostStatusService statusService,
        ProcessUtil.ProcessRunner processRunner,
        MicUsbController.ProcessStarter processStarter,
        Supplier<String> deskflowFinder,
        Function<List<String>, Map<String, Object>> serviceChecker,
        Supplier<String> usbipFinder,
        Supplier<String> micbridgeFinder,
        boolean allowLoopbackPeers,
        long deskflowStartDelayMs,
        long tunnelStartDelayMs,
        long longcableStartDelayMs,
        long micReconnectDelayMs,
        long micbridgeStartDelayMs,
        int apolloVerifyAttempts,
        long apolloVerifyDelayMs,
        boolean enableNativeEngine
    ) {
        this.enableNativeEngine = enableNativeEngine;
        Objects.requireNonNull(config, "config");
        HiveConfig initial = config.copy();
        initial.setRole(NodeRole.HOST);
        initial.validate(allowLoopbackPeers);
        this.config = initial;
        this.keyRing = HiveCrypto.KeyRing.forToken(initial.getPairToken());
        this.configPath = configPath != null ? configPath : HiveConfig.defaultConfigPath();
        this.configDir = SecureFiles.resolveParentDir(this.configPath);
        String localId = initial.getNodeId();
        this.sceneGraph.updateNodeMonitors(
            localId,
            List.of(new MonitorRect(
                localId,
                "display-1",
                initial.getNodeName(),
                0,
                0,
                1920,
                1080,
                0.0,
                0.0,
                597.0,
                336.0,
                1.0,
                60,
                true,
                false
            ))
        );
        this.inputRouter = new BidirectionalInputRouter(localId, this.sceneGraph, false);
        this.nativeFabric = new NativeFabricRuntime(
            localId,
            initial.getNodeName(),
            initial.getPairToken(),
            this.keyRing,
            this.sceneGraph,
            this.inputRouter,
            allowLoopbackPeers,
            this.configDir,
            this::log
        );
        this.launcherService = new UnifiedLauncherService(localId, this.appIndex, this.sceneGraph, null);
        this.lazyFileBroker = new LazyFileBroker(localId, this.configDir.resolve("vfs-cache"), null, false);
        this.lazyFileBrokerRef.set(this.lazyFileBroker);
        this.allowLoopbackPeers = allowLoopbackPeers;
        this.peer = new PeerState(initial.getPeerIp(), initial.getRpcPort(), initial.getBenchPort(), System::nanoTime);
        this.rpcCallerOverride = rpcCallerOverride;
        this.fileTransfer = fileTransfer != null ? fileTransfer : new FileTransferService();

        ProcessUtil.ProcessRunner runner = processRunner != null ? processRunner : ProcessUtil::runCommandCapture;
        MicUsbController.ProcessStarter starter = processStarter != null ? processStarter : HiveHost::startLoggedProcess;
        Supplier<String> usbFinder = usbipFinder != null ? usbipFinder : Drivers::findUsbipExe;
        Supplier<String> mbFinder = micbridgeFinder != null ? micbridgeFinder : Drivers::findMicbridgeExe;
        Supplier<String> dfFinder = deskflowFinder != null ? deskflowFinder : Drivers::findDeskflowCore;
        Function<List<String>, Map<String, Object>> svcChecker = serviceChecker != null
            ? serviceChecker
            : names -> Drivers.checkWindowsService(names, runner);

        this.micController = new MicUsbController(
            this::currentConfig,
            peer::snapshot,
            this::callSatellite,
            this::syncAwakeGuard,
            this::log,
            this.configDir,
            runner,
            starter,
            usbFinder,
            mbFinder,
            allowLoopbackPeers,
            longcableStartDelayMs,
            micReconnectDelayMs,
            micbridgeStartDelayMs
        );
        this.workspaceController = new WorkspaceController(
            this::currentConfig,
            peer::snapshot,
            this::callSatellite,
            this::syncAwakeGuard,
            this::log,
            this.configDir,
            runner,
            starter,
            dfFinder,
            svcChecker,
            allowLoopbackPeers,
            deskflowStartDelayMs,
            tunnelStartDelayMs,
            apolloVerifyAttempts,
            apolloVerifyDelayMs
        );
        this.clipboardController = new ClipboardSyncController(
            clipboardReader != null ? clipboardReader : ClipboardSyncController::readWindowsClipboard,
            clipboardWriter != null ? clipboardWriter : ClipboardSyncController::writeWindowsClipboard,
            this::callSatellite,
            this::log
        );
        this.statusService = statusService != null
            ? statusService
            : new HostStatusService(
                usbFinder,
                mbFinder,
                dfFinder,
                () -> svcChecker.apply(List.of("Apollo", "ApolloService", "SunshineService")),
                micController::listRemoteUsbDevices
            );
        this.workspaceController.setNativeKvmBridge(new WorkspaceController.NativeKvmBridge() {
            @Override
            public boolean isReady() {
                return nativeFabric.isNativeReady();
            }

            @Override
            public Map<String, Object> startUdpKvm(String peerIp, int peerRpcPort, String peerNodeId)
                throws IOException {
                var keys = nativeFabric.initiateNativeUdpKvm(
                    peerIp,
                    peerRpcPort,
                    peerNodeId,
                    currentConfig().getMacScreenEdge()
                );
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("transport", "native_udp");
                out.put("udp_port", NativeFabricRuntime.DEFAULT_INPUT_UDP_PORT);
                out.put("session_id", keys.sessionIdHex());
                out.put("peer_node_id", peerNodeId);
                return out;
            }

            @Override
            public void disengageUdpKvm() {
                nativeFabric.disengageNativeUdpKvm();
            }
        });
        this.statusService.setNativeTelemetrySuppliers(
            this.nativeFabric::getStatusSnapshot,
            this.nativeFabric::getInputStats,
            () -> {
                try {
                    Map<String, Object> layoutSnap = this.nativeFabric.getLayoutState();
                    Object placementsObj = layoutSnap.get("placements");
                    if (placementsObj instanceof List<?> list) {
                        return list.size();
                    }
                    Object winsObj = layoutSnap.get("windows");
                    if (winsObj instanceof List<?> list) {
                        return list.size();
                    }
                } catch (IOException | RuntimeException ignored) {
                    return 0;
                }
                return 0;
            }
        );
        this.statusService.setActiveKvmTransportSupplier(this.workspaceController::getActiveKvmTransport);
    }

    public HiveConfig getConfigSnapshot() {
        return config.copy();
    }

    public Path getConfigPath() {
        return configPath;
    }

    public PeerState.PeerSnapshot getPeerSnapshot() {
        return peer.snapshot();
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

    public List<String> getLogsSnapshot() {
        synchronized (logLock) {
            return new ArrayList<>(logs);
        }
    }

    public void log(String message) {
        String safeMsg = Security.sanitizeLogMessage(message);
        String stamp = LocalTime.now().format(LOG_TIME_FMT);
        String line = "[" + stamp + "] " + safeMsg;
        synchronized (logLock) {
            logs.add(line);
            if (logs.size() > 80) {
                logs.subList(0, logs.size() - 80).clear();
            }
        }
    }

    public void start() throws IOException {
        HiveConfig cfg = currentConfig();
        String bindHost = cfg.effectiveBindAddress();
        boolean allowLoopbackRpc = allowLoopbackPeers
            || Security.parseLiteralBindAddress(bindHost, true).isLoopbackAddress();
        synchronized (lifecycleLock) {
            stopped = false;
            try {
                benchServer = new BenchServer(
                    bindHost,
                    cfg.getBenchPort(),
                    cfg.getPairToken(),
                    4,
                    BenchServer.DEFAULT_CLIENT_DEADLINE_MS,
                    allowLoopbackRpc
                );
                benchServer.start();

                rpcServer = new RpcServer(
                    bindHost,
                    cfg.getRpcPort(),
                    cfg.getPairToken(),
                    this::handleRpc,
                    16,
                    6,
                    allowLoopbackRpc
                );
                rpcServer.start();

                if (cfg.isEnableUdpDiscovery()) {
                    startBeaconLocked(cfg);
                }
                started = true;
            } catch (IOException | RuntimeException e) {
                stopNetworkServersLocked();
                throw e;
            }
        }
        Thread.ofPlatform().daemon(true).name("hive-supervisor").start(this::supervisorLoop);
        sceneGraph.updateNodeMonitors(
            cfg.getNodeId(),
            MonitorDiscovery.discoverLocalMonitors(cfg.getNodeId(), cfg.getNodeName())
        );
        if (enableNativeEngine) {
            nativeFabric.setTilerEnabled(cfg.isTilerEnabled());
            nativeFabric.startIfBinaryPresent();
        }
        String bindNote = ("0.0.0.0".equals(bindHost) || "::".equals(bindHost))
            ? "bind:" + bindHost + " (LAN-filtered; use --bind or firewall on shared Wi-Fi)"
            : "bind:" + bindHost;
        log("Host started (" + HiveCrypto.MAGIC + " ChaCha20-Poly1305 RPC:" + cfg.getRpcPort() + ", " + bindNote + ")");
        if (cfg.isTrustedAutoBoot() && !cfg.getPeerIp().isEmpty() && !cfg.getMacSshUser().isEmpty()) {
            Thread.ofPlatform().daemon(true).name("hive-autoboot").start(this::autoBootPeerAsync);
        }
    }

    /** Package-private helper for starting loopback servers on ephemeral ports in integration tests. */
    int[] startLoopbackServers() throws IOException {
        HiveConfig cfg = currentConfig();
        synchronized (lifecycleLock) {
            stopped = false;
            try {
                benchServer = new BenchServer("127.0.0.1", 0, cfg.getPairToken());
                int benchPort = benchServer.start();
                rpcServer = new RpcServer("127.0.0.1", 0, cfg.getPairToken(), this::handleRpc);
                int rpcPort = rpcServer.start();
                started = true;
                return new int[] { rpcPort, benchPort };
            } catch (IOException | RuntimeException e) {
                stopNetworkServersLocked();
                throw e;
            }
        }
    }

    private void stopNetworkServersLocked() {
        started = false;
        stopBeaconLocked();
        if (rpcServer != null) {
            rpcServer.stop();
            rpcServer = null;
        }
        if (benchServer != null) {
            benchServer.stop();
            benchServer = null;
        }
    }

    private void startBeaconLocked(HiveConfig cfg) throws IOException {
        if (beacon != null) {
            return;
        }
        DiscoveryBeacon created = new DiscoveryBeacon(
            cfg.getDiscoveryPort(),
            NodeRole.HOST.wireValue(),
            cfg.getNodeName(),
            cfg.getPairToken(),
            cfg.getRpcPort(),
            cfg.getBenchPort(),
            this::onPeerDiscovered
        );
        created.start();
        beacon = created;
    }

    private void stopBeaconLocked() {
        if (beacon != null) {
            beacon.stop();
            beacon = null;
        }
    }

    boolean isDiscoveryBeaconRunning() {
        synchronized (lifecycleLock) {
            return beacon != null;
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
        HiveConfig cfg = currentConfig();
        String targetIp = targetPeerIp();
        if (cfg.getMacSshUser().isEmpty()) {
            throw new IllegalStateException("Set your macOS SSH username first to enable trusted remote boot.");
        }
        Map<String, Object> res = Launcher.remoteBootMacSatellite(targetIp, cfg.getMacSshUser(), cfg.getMacRepoDir());
        log("Triggered paired macOS satellite boot via SSH");
        for (int i = 0; i < 10; i++) {
            pollSatelliteInfo();
            if (peer.isOnline()) {
                runTrustedAutoConnect();
                break;
            }
            try {
                Thread.sleep(500L);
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
        if (!peer.isOnline() || !trustedConnectedOnce.compareAndSet(false, true)) {
            return;
        }
        HiveConfig cfg = currentConfig();
        if (cfg.isTrustedAutoConnectMic() && !micController.isMicActive()) {
            try {
                connectMic();
            } catch (IOException | RuntimeException e) {
                log("Trusted auto-connect mic notice: " + e.getMessage());
            }
        }
        if (cfg.isTrustedAutoConnectKvm() && workspaceController.getMode() != WorkspaceMode.KVM) {
            try {
                setWorkspaceMode(WorkspaceMode.KVM.wireValue());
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
            // Best-effort cleanup on shutdown
        }
        try {
            setWorkspaceMode(WorkspaceMode.STANDALONE.wireValue());
        } catch (IOException | RuntimeException ignored) {
            // Best-effort cleanup on shutdown
        }
        synchronized (lifecycleLock) {
            stopNetworkServersLocked();
        }
        nativeFabric.close();
    }

    @Override
    public void close() {
        stop();
    }

    void onPeerDiscovered(Map<String, Object> msg, String sourceIp) {
        if (!NodeRole.SATELLITE.wireValue().equals(msg.get("role"))) {
            return;
        }
        String safeIp;
        int rpcP;
        int benchP;
        try {
            safeIp = Security.validateIpAddress(sourceIp, false, true, allowLoopbackPeers);
            HiveConfig cfg = currentConfig();
            rpcP = Security.validateTcpPort(Json.asInt(msg.get("rpc_port"), cfg.getRpcPort()));
            benchP = Security.validateTcpPort(Json.asInt(msg.get("bench_port"), cfg.getBenchPort()));
        } catch (IllegalArgumentException e) {
            return;
        }
        String safeName = Security.sanitizeNodeName(Json.asString(msg.get("node_name"), "MacBook"), "MacBook");
        boolean isNew = peer.recordPeerContact(safeIp, safeName, rpcP, benchP, null);
        if (isNew) {
            log("Authenticated satellite '" + safeName + "' discovered");
            pollSatelliteInfo();
            Thread.ofVirtual().name("hive-auto-conn").start(this::runTrustedAutoConnect);
        }
    }

    public Map<String, Object> handleRpc(String method, Map<String, Object> params, String peerIp) throws IOException {
        String safeIp = Security.validateIpAddress(peerIp, false, true, allowLoopbackPeers);
        if ("hello".equals(method)) {
            HiveConfig cfg = currentConfig();
            PeerState.PeerSnapshot existing = peer.snapshot();
            String fallbackName = !existing.nodeName().isEmpty() ? existing.nodeName() : "MacBook";
            String safeName = Security.sanitizeNodeName(Json.asString(params.get("node_name"), fallbackName), "MacBook");
            int rpcP = Security.validateTcpPort(Json.asInt(params.get("rpc_port"), cfg.getRpcPort()));
            int benchP = Security.validateTcpPort(Json.asInt(params.get("bench_port"), cfg.getBenchPort()));
            Map<String, Object> info = params.get("info") instanceof Map<?, ?> ? Json.asMap(params.get("info")) : null;

            boolean wasOffline = peer.recordPeerContact(safeIp, safeName, rpcP, benchP, info);
            if (wasOffline) {
                log("Authenticated handshake from '" + safeName + "'");
                Thread.ofVirtual().name("hive-auto-conn").start(this::runTrustedAutoConnect);
            }
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("role", NodeRole.HOST.wireValue());
            out.put("node_name", cfg.getNodeName());
            return out;
        }
        if ("status".equals(method)) {
            return getStatus(false);
        }
        if ("file_receive".equals(method)) {
            String filename = Json.asString(params.get("filename"), "");
            String b64 = Json.asString(params.get("content_b64"), "");
            FileTransferService.ReceivedFile received = fileTransfer.receiveFile(filename, b64);
            Path fn = received.savedTo().getFileName();
            log("Received encrypted file '" + (fn != null ? fn : "file") + "' (" + received.bytes() + " bytes)");
            return received.toMap();
        }
        if ("mesh_key_exchange".equals(method)) {
            return nativeFabric.handleMeshKeyExchange(params, safeIp);
        }
        if ("mesh_input_activate".equals(method)) {
            return nativeFabric.handleInputActivate(params);
        }
        if ("mesh_teleport_offer".equals(method)) {
            return nativeFabric.handleTeleportOffer(params, safeIp);
        }
        if ("mesh_teleport_complete".equals(method)) {
            return nativeFabric.handleTeleportComplete(params);
        }
        if ("mesh_proxy_input".equals(method)) {
            return nativeFabric.handleProxyInput(params);
        }
        throw new IllegalArgumentException("Unknown host RPC method: " + method);
    }

    private HiveConfig currentConfig() {
        return config;
    }

    private String targetPeerIp() {
        PeerState.PeerSnapshot snap = peer.snapshot();
        String raw = !snap.ip().isEmpty() ? snap.ip() : currentConfig().getPeerIp();
        if (raw == null || raw.isEmpty()) {
            throw new IllegalStateException(
                "macOS satellite not discovered yet. Start satellite on macOS or set Peer IP."
            );
        }
        return Security.validateIpAddress(raw, false, true, allowLoopbackPeers);
    }

    private Map<String, Object> callSatellite(String method, Map<String, Object> params, double timeoutSeconds)
        throws IOException {
        if (rpcCallerOverride != null) {
            return rpcCallerOverride.call(method, params != null ? params : Map.of(), timeoutSeconds);
        }
        String targetIp = targetPeerIp();
        PeerState.PeerSnapshot snap = peer.snapshot();
        RpcServer srv;
        synchronized (lifecycleLock) {
            srv = this.rpcServer;
        }
        byte[] senderId = srv != null ? srv.getInstanceId() : null;
        Map<String, Object> resp = Protocol.rpcCall(
            targetIp,
            snap.rpcPort(),
            keyRing,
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
            String rawName = Json.asString(info.get("node_name"), "");
            String sanitizedName = !rawName.isEmpty() ? Security.sanitizeNodeName(rawName, "MacBook") : "";
            peer.updateSatelliteInfo(info, sanitizedName);
        } catch (IOException | RuntimeException ignored) {
            // Peer offline or unreachable
        }
    }

    private void syncAwakeGuard() {
        HiveConfig cfg = currentConfig();
        PeerState.PeerSnapshot snap = peer.snapshot();
        String anyIp = !snap.ip().isEmpty() ? snap.ip() : cfg.getPeerIp();
        if (!cfg.isKeepMacAwake() || anyIp.isEmpty()) {
            return;
        }
        boolean shouldStayAwake = micController.isMicActive()
            || (workspaceController.getMode() == WorkspaceMode.EXTEND
                && workspaceController.getTransitionState() == WorkspaceTransitionState.OPERATIONAL);
        try {
            callSatellite("awake_set", Map.of("enabled", shouldStayAwake), 3.0);
        } catch (IOException | RuntimeException ignored) {
            // Best-effort caffeinate sync
        }
    }

    private void supervisorLoop() {
        while (!stopped) {
            HiveConfig cfg = currentConfig();
            PeerState.PeerSnapshot snap = peer.snapshot();
            String anyIp = !snap.ip().isEmpty() ? snap.ip() : cfg.getPeerIp();
            if (!anyIp.isEmpty()) {
                boolean wasOnline = snap.online();
                pollSatelliteInfo();
                boolean nowOnline = peer.isOnline();
                if (!wasOnline && nowOnline) {
                    trustedConnectedOnce.set(false);
                    runTrustedAutoConnect();
                } else if (!nowOnline) {
                    trustedConnectedOnce.set(false);
                }
                if (cfg.isAutoAttachMic()
                    && micController.shouldAutoAttachLongcable()
                    && cfg.getMicBackend() == MicBackend.LONGCABLE) {
                    try {
                        micController.ensureLongcableMicAttached();
                    } catch (IOException | RuntimeException ignored) {
                        // Retry on next supervisor tick
                    }
                }
                if (cfg.isClipboardAutoSync() && !clipboardController.isPaused() && nowOnline) {
                    tickClipboardSync();
                }
            }
            try {
                if (stopLatch.await(4000L, TimeUnit.MILLISECONDS)) {
                    break;
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    // --- Delegated Module Operations ---

    public List<UsbIpDevice> listRemoteUsbDevices() throws IOException {
        return micController.listRemoteUsbDevices();
    }

    public Map<String, Object> attachUsbDevice(String busid) throws IOException {
        return micController.attachUsbDevice(busid);
    }

    public Map<String, Object> detachUsbPort(int port) throws IOException {
        return micController.detachUsbPort(port);
    }

    public Map<String, Object> connectMic() throws IOException {
        return micController.connectMic();
    }

    public Map<String, Object> reconnectMic() throws IOException {
        return micController.reconnectMic();
    }

    public Map<String, Object> disconnectMic() throws IOException {
        return micController.disconnectMic();
    }

    public Map<String, Object> setWorkspaceMode(String rawMode) throws IOException {
        return workspaceController.setMode(WorkspaceMode.fromWire(rawMode));
    }

    public Map<String, Object> startKvmRaw() throws IOException {
        return workspaceController.startKvmRaw();
    }

    public Map<String, Object> startExtendedScreen() throws IOException {
        return workspaceController.setMode(WorkspaceMode.EXTEND);
    }

    public Map<String, Object> stopExtendedScreen() throws IOException {
        return workspaceController.setMode(WorkspaceMode.STANDALONE);
    }

    public Map<String, Object> startKvm() throws IOException {
        return workspaceController.setMode(WorkspaceMode.KVM);
    }

    public Map<String, Object> stopKvm() throws IOException {
        return workspaceController.setMode(WorkspaceMode.STANDALONE);
    }

    public Map<String, Object> recoverWorkspace() throws IOException {
        return workspaceController.recover();
    }

    public MicUsbController.MicStatusSnapshot getMicStatusSnapshot() {
        return micController.getStatusSnapshot();
    }

    public WorkspaceController.WorkspaceStatusSnapshot getWorkspaceStatusSnapshot() {
        return workspaceController.getStatusSnapshot();
    }

    public ClipboardSyncController.ClipboardStatusSnapshot getClipboardStatusSnapshot() {
        return clipboardController.getStatusSnapshot();
    }

    public Map<String, Object> pushClipboardToMac(String text) throws IOException {
        return clipboardController.pushClipboardToMac(text);
    }

    public Map<String, Object> pullClipboardFromMac() throws IOException {
        return clipboardController.pullClipboardFromMac();
    }

    public Map<String, Object> pauseClipboardSync() {
        return clipboardController.pauseSync();
    }

    public Map<String, Object> resumeClipboardSync() {
        return clipboardController.resumeSync();
    }

    public boolean isClipboardSyncPaused() {
        return clipboardController.isPaused();
    }

    public void tickClipboardSync() {
        clipboardController.tickClipboardSync();
    }

    public Map<String, Object> sendFileToMac(String filename, String contentB64) throws IOException {
        byte[] raw = FileTransferService.decodeAndValidateBase64(contentB64);
        String safeName = FileInbox.sanitizeFilename(filename);
        Map<String, Object> res = callSatellite(
            "file_receive",
            Map.of("filename", safeName, "content_b64", contentB64),
            20.0
        );
        log("Sent encrypted file '" + safeName + "' (" + raw.length + " bytes) to macOS Hive-Inbox");
        return res;
    }

    public Map<String, Object> runBenchmark() throws IOException {
        String targetIp = targetPeerIp();
        PeerState.PeerSnapshot snap = peer.snapshot();
        LanBenchmarkResult res = Protocol.runLanBenchmark(
            targetIp,
            snap.benchPort(),
            keyRing,
            12,
            16,
            8.0
        );
        Map<String, Object> resultMap = Collections.unmodifiableMap(res.toMap());
        this.lastBenchmark = resultMap;
        log(
            "LAN Bench: " + resultMap.get("rtt_avg_ms") + " ms avg "
                + "(jitter " + resultMap.get("jitter_ms") + " ms), "
                + resultMap.get("throughput_mbps") + " Mbps"
        );
        return new LinkedHashMap<>(resultMap);
    }

    /**
     * Atomically validates and applies configuration updates onto a draft copy before saving and committing.
     * Dynamically starts or stops {@link DiscoveryBeacon} if {@code enable_udp_discovery} changes at runtime.
     */
    public Map<String, Object> updateConfig(Map<String, Object> updates) throws IOException {
        if (updates == null) {
            throw new IllegalArgumentException("Config patch must be a JSON object");
        }
        for (String key : updates.keySet()) {
            if (!ALLOWED_CONFIG_KEYS.contains(key)) {
                throw new IllegalArgumentException("Unsupported config field: " + key);
            }
        }

        boolean udpChanged;
        boolean bindChanged;
        HiveConfig committed;
        configLock.lock();
        try {
            HiveConfig previous = this.config;
            HiveConfig draft = previous.copy();

            if (updates.containsKey("peer_ip")) {
                draft.setPeerIp(Json.asString(updates.get("peer_ip"), ""), allowLoopbackPeers);
            }
            if (updates.containsKey("bind_address")) {
                draft.setBindAddress(Json.asString(updates.get("bind_address"), ""), allowLoopbackPeers);
            }
            if (updates.containsKey("mic_backend")) {
                draft.setMicBackend(MicBackend.fromWire(Json.asString(updates.get("mic_backend"), "")));
            }
            if (updates.containsKey("mac_screen_edge")) {
                draft.setMacScreenEdge(ScreenEdge.fromWire(Json.asString(updates.get("mac_screen_edge"), "")));
            }
            if (updates.containsKey("mac_ssh_user")) {
                draft.setMacSshUser(Json.asString(updates.get("mac_ssh_user"), ""));
            }
            if (updates.containsKey("win_ssh_user")) {
                draft.setWinSshUser(Json.asString(updates.get("win_ssh_user"), ""));
            }
            if (updates.containsKey("mac_repo_dir")) {
                draft.setMacRepoDir(Json.asString(updates.get("mac_repo_dir"), ""));
            }
            if (updates.containsKey("micbridge_win_device")) {
                draft.setMicbridgeWinDevice(Json.asString(updates.get("micbridge_win_device"), ""));
            }
            if (updates.containsKey("micbridge_mac_device")) {
                draft.setMicbridgeMacDevice(Json.asString(updates.get("micbridge_mac_device"), ""));
            }
            if (updates.containsKey("moonlight_app_name")) {
                draft.setMoonlightAppName(Json.asString(updates.get("moonlight_app_name"), ""));
            }
            if (updates.containsKey("moonlight_fps")) {
                draft.setMoonlightFps(Json.asInt(updates.get("moonlight_fps"), draft.getMoonlightFps()));
            }
            if (updates.containsKey("moonlight_bitrate_kbps")) {
                draft.setMoonlightBitrateKbps(
                    Json.asInt(updates.get("moonlight_bitrate_kbps"), draft.getMoonlightBitrateKbps())
                );
            }
            if (updates.containsKey("moonlight_display_mode")) {
                draft.setMoonlightDisplayMode(
                    DisplayMode.fromWire(Json.asString(updates.get("moonlight_display_mode"), ""))
                );
            }
            if (updates.containsKey("kvm_transport")) {
                draft.setKvmTransport(KvmTransport.fromWire(Json.asString(updates.get("kvm_transport"), "auto")));
            }
            if (updates.containsKey("deskflow_switch_delay_ms")) {
                draft.setDeskflowSwitchDelayMs(
                    Json.asInt(updates.get("deskflow_switch_delay_ms"), draft.getDeskflowSwitchDelayMs())
                );
            }
            for (String boolField : BOOL_CONFIG_FIELDS) {
                if (updates.containsKey(boolField)) {
                    applyBoolField(draft, boolField, Json.asBoolean(updates.get(boolField), false));
                }
            }

            draft.validate(allowLoopbackPeers);
            draft.save(configPath, allowLoopbackPeers);
            this.config = draft;
            committed = draft;
            udpChanged = previous.isEnableUdpDiscovery() != draft.isEnableUdpDiscovery();
            bindChanged = !previous.getBindAddress().equals(draft.getBindAddress());
            if (updates.containsKey("peer_ip")) {
                peer.updateConfiguredIp(draft.getPeerIp());
            }
        } finally {
            configLock.unlock();
        }

        if (udpChanged) {
            synchronized (lifecycleLock) {
                if (started && !stopped) {
                    if (committed.isEnableUdpDiscovery()) {
                        startBeaconLocked(committed);
                    } else {
                        stopBeaconLocked();
                    }
                }
            }
        }

        syncAwakeGuard();
        List<String> keys = new ArrayList<>(updates.keySet());
        Collections.sort(keys);
        log("Config updated: " + String.join(", ", keys));
        if (bindChanged) {
            log("bind_address updated to " + committed.effectiveBindAddress() + "; restart Hive host daemon to rebind sockets");
        }
        return getStatus(false);
    }

    private static void applyBoolField(HiveConfig draft, String name, boolean value) {
        switch (name) {
            case "auto_attach_mic" -> draft.setAutoAttachMic(value);
            case "keep_mac_awake" -> draft.setKeepMacAwake(value);
            case "moonlight_audio_on_mac" -> draft.setMoonlightAudioOnMac(value);
            case "clipboard_auto_sync" -> draft.setClipboardAutoSync(value);
            case "enable_udp_discovery" -> draft.setEnableUdpDiscovery(value);
            case "trusted_auto_boot" -> draft.setTrustedAutoBoot(value);
            case "trusted_auto_connect_mic" -> draft.setTrustedAutoConnectMic(value);
            case "trusted_auto_connect_kvm" -> draft.setTrustedAutoConnectKvm(value);
            case "deskflow_clipboard_sync" -> draft.setDeskflowClipboardSync(value);
            case "tiler_enabled" -> draft.setTilerEnabled(value);
            default -> throw new IllegalArgumentException("Unknown boolean config field: " + name);
        }
    }

    /** Assembles status completely off {@code configLock} so slow probes never block mutations or RPCs. */
    public Map<String, Object> getTopologySnapshot() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scene_graph", sceneGraph.toMap());
        out.put("input_router", inputRouter.getStateSnapshot());
        return out;
    }

    public Map<String, Object> getLayoutStateSnapshot() throws IOException {
        return nativeFabric.getLayoutState();
    }

    public Map<String, Object> loadLayoutConfig(String confText) throws IOException {
        return nativeFabric.loadLayoutConfig(confText);
    }

    public Map<String, Object> dispatchLayoutAction(String dispatcher, String arg) throws IOException {
        return nativeFabric.dispatchLayout(dispatcher, arg);
    }

    public Map<String, Object> syncLayoutMonitors() throws IOException {
        return nativeFabric.syncLayoutMonitors();
    }

    public Map<String, Object> setTilerEnabled(boolean enabled) throws IOException {
        configLock.lock();
        try {
            HiveConfig draft = config.copy();
            draft.setTilerEnabled(enabled);
            draft.save(configPath, allowLoopbackPeers);
            this.config = draft;
        } finally {
            configLock.unlock();
        }
        return nativeFabric.setTilerEnabled(enabled);
    }

    public Map<String, Object> getLayoutConfig() throws IOException {
        return Map.of("config", nativeFabric.getLayoutConfigText());
    }

    public Map<String, Object> teleportWindow(String windowId, String targetHint) throws IOException {
        return nativeFabric.teleportWindowToPeer(windowId, targetHint);
    }

    public Map<String, Object> returnTeleportedWindow(String windowId) throws IOException {
        return nativeFabric.returnTeleportedWindow(windowId);
    }

    public Map<String, Object> getTeleportState() throws IOException {
        return nativeFabric.getTeleportState();
    }

    public Map<String, Object> updateTopologyMonitors(String nodeId, List<MonitorRect> monitors) {
        sceneGraph.updateNodeMonitors(nodeId, monitors);
        return getTopologySnapshot();
    }

    public Map<String, Object> setInputRouterMode(String mode, String peerNodeId, String displayId)
        throws IOException {
        if ("idle".equals(mode)) {
            inputRouter.setIdle(null);
        } else if ("sink".equals(mode)) {
            String targetPeer = (peerNodeId == null || peerNodeId.isBlank())
                ? String.valueOf(inputRouter.getStateSnapshot().get("local_node_id"))
                : peerNodeId.trim();
            String targetDisplay = (displayId == null || displayId.isBlank())
                ? "display-1"
                : displayId.trim();
            inputRouter.activateSink(targetPeer, targetDisplay, null);
        } else {
            throw new IllegalArgumentException("mode must be 'idle' or 'sink'");
        }
        return getTopologySnapshot();
    }

    public Map<String, Object> testTopologyEdgeCrossing(
        String srcNodeId,
        String srcDisplayId,
        ScreenEdge edge,
        double normPos
    ) throws IOException {
        Optional<GlobalSceneGraph.EdgeCrossingResult> hit = inputRouter.handleEdgeHit(
            srcNodeId,
            srcDisplayId,
            edge,
            normPos
        );
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("matched", hit.isPresent());
        if (hit.isPresent()) {
            GlobalSceneGraph.EdgeCrossingResult target = hit.get();
            out.put("target_node_id", target.targetNodeId());
            out.put("target_display_id", target.targetDisplayId());
            out.put("target_x_px", target.targetXPx());
            out.put("target_y_px", target.targetYPx());
            out.put("target_physical_mm", target.targetPhysicalMm());
        }
        out.put("topology", getTopologySnapshot());
        return out;
    }

    public CrossOsAppIndex getAppIndex() {
        return appIndexRef.get();
    }

    public NotificationMirrorService getNotificationService() {
        return notificationService;
    }

    public LazyFileBroker getLazyFileBroker() {
        return lazyFileBrokerRef.get();
    }

    public Map<String, Object> getVfsStubsSnapshot() {
        return lazyFileBroker.snapshot();
    }

    public Map<String, Object> getLinuxPlatformSnapshot() {
        return HyprlandBridge.buildLocalPlatformSnapshot(null);
    }

    public Map<String, Object> getAndroidBridgeSnapshot() {
        return androidNodeBridge.snapshot();
    }

    public Map<String, Object> registerAndroidSinkViewport(Map<String, Object> body) throws IOException {
        AndroidSafeAreaViewport viewport = AndroidSafeAreaViewport.fromMap(body);
        String displayName = body == null ? "" : Json.asString(body.get("display_name"), "");
        double originXMm = body == null ? 0.0 : Json.asDouble(body.get("origin_x_mm"), 0.0);
        double originYMm = body == null ? 0.0 : Json.asDouble(body.get("origin_y_mm"), 0.0);
        return androidNodeBridge.registerSinkViewport(viewport, displayName, originXMm, originYMm, sceneGraph);
    }

    public Map<String, Object> launchAndroidVirtualApp(Map<String, Object> body) throws IOException {
        AndroidAppLaunchSpec spec = AndroidAppLaunchSpec.fromMap(body);
        return androidNodeBridge.launchAppOnVirtualDisplay(spec);
    }

    public Map<String, Object> getUniversalDisplaySnapshot() {
        return universalDisplayHub.snapshot();
    }

    public Map<String, Object> registerAppleDisplay(Map<String, Object> body) throws IOException {
        AppleDeviceSpec spec = AppleDeviceSpec.fromMap(body);
        double originXMm = body == null ? 0.0 : Json.asDouble(body.get("origin_x_mm"), 0.0);
        double originYMm = body == null ? 0.0 : Json.asDouble(body.get("origin_y_mm"), 0.0);
        return universalDisplayHub.registerAppleDevice(spec, originXMm, originYMm, sceneGraph);
    }

    public Map<String, Object> registerWebDisplayClient(Map<String, Object> body) throws IOException {
        WebCodecsDisplaySpec spec = WebCodecsDisplaySpec.fromMap(body);
        double originXMm = body == null ? 0.0 : Json.asDouble(body.get("origin_x_mm"), 0.0);
        double originYMm = body == null ? 0.0 : Json.asDouble(body.get("origin_y_mm"), 0.0);
        return universalDisplayHub.registerWebClient(spec, originXMm, originYMm, sceneGraph);
    }

    public Map<String, Object> unregisterWebDisplayClient(String clientId) {
        return universalDisplayHub.removeWebClient(clientId, sceneGraph);
    }

    public Map<String, Object> removeVfsStub(String stubId) throws IOException {
        boolean removed = lazyFileBroker.removeStub(stubId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("stub_id", stubId);
        out.put("removed", removed);
        return out;
    }

    public Map<String, Object> searchLauncherApps(String query, String cursorNodeId, int limit) {
        List<CrossOsAppIndex.SearchHit> hits = appIndex.search(query, cursorNodeId, limit);
        List<Map<String, Object>> hitMaps = new ArrayList<>(hits.size());
        for (CrossOsAppIndex.SearchHit hit : hits) {
            hitMaps.add(hit.toMap());
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("revision", appIndex.getRevision());
        out.put("hits", hitMaps);
        return out;
    }

    public Map<String, Object> launchLauncherApp(
        String appId,
        String cursorNodeId,
        String cursorDisplayId,
        boolean dryRun
    ) throws IOException {
        return launcherService.launch(appId, cursorNodeId, cursorDisplayId, dryRun);
    }

    public Map<String, Object> getNotificationsSnapshot(boolean includeDismissed) {
        if (!includeDismissed) {
            return notificationService.snapshot();
        }
        List<MirroredNotification> list = notificationService.listActive(true);
        List<Map<String, Object>> maps = new ArrayList<>(list.size());
        for (MirroredNotification item : list) {
            maps.add(item.toMap());
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total_count", list.size());
        out.put("active_count", notificationService.listActive(false).size());
        out.put("notifications", maps);
        return out;
    }

    public Map<String, Object> sendMirroredNotification(
        String appName,
        String title,
        String body,
        String urgency,
        boolean dryRun
    ) throws IOException {
        HiveConfig cfgSnap = currentConfig();
        String notifId = "notif-" + UUID.randomUUID().toString().substring(0, 8);
        MirroredNotification notif = new MirroredNotification(
            notifId,
            cfgSnap.getNodeId(),
            cfgSnap.getNodeName(),
            (appName == null || appName.isBlank()) ? "Hive" : appName,
            title,
            body == null ? "" : body,
            (urgency == null || urgency.isBlank()) ? "normal" : urgency,
            System.currentTimeMillis(),
            false,
            false,
            false
        );
        return notificationService.ingest(notif, dryRun).toMap();
    }

    public Map<String, Object> dismissMirroredNotification(String notificationId) {
        if (notificationId == null || notificationId.isBlank()) {
            throw new IllegalArgumentException("notification_id cannot be blank");
        }
        boolean dismissed = notificationService.dismiss(notificationId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("notification_id", notificationId.trim());
        out.put("dismissed", dismissed);
        return out;
    }

    public Map<String, Object> getStatus(boolean revealSensitive) {
        HiveConfig cfgSnap = currentConfig();
        PeerState.PeerSnapshot peerSnap = peer.snapshot();
        WorkspaceController.WorkspaceStatusSnapshot wsSnap = workspaceController.getStatusSnapshot();
        MicUsbController.MicStatusSnapshot micSnap = micController.getStatusSnapshot();
        ClipboardSyncController.ClipboardStatusSnapshot clipSnap = clipboardController.getStatusSnapshot();
        boolean micbridgeSnap = micController.isMicbridgeRunning();
        boolean kvmSnap = workspaceController.isKvmRunning();
        boolean tunnelSnap = workspaceController.isKvmTunnelRunning();
        Map<String, Object> benchSnap = lastBenchmark;
        List<String> logSnap = getLogsSnapshot();

        return statusService.buildStatus(
            cfgSnap,
            peerSnap,
            wsSnap,
            micSnap,
            clipSnap,
            micbridgeSnap,
            kvmSnap,
            tunnelSnap,
            benchSnap,
            logSnap,
            revealSensitive
        );
    }

    private static Process startLoggedProcess(List<String> cmd, Path logPath) throws IOException {
        return new ProcessBuilder(cmd)
            .redirectInput(ProcessUtil.nullInputRedirect())
            .redirectOutput(ProcessBuilder.Redirect.appendTo(logPath.toFile()))
            .redirectErrorStream(true)
            .start();
    }
}
