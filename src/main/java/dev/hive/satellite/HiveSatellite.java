package dev.hive.satellite;

import dev.hive.config.DisplayMode;
import dev.hive.config.HiveConfig;
import dev.hive.config.MicBackend;
import dev.hive.config.NodeRole;
import dev.hive.mesh.BidirectionalInputRouter;
import dev.hive.mesh.GlobalSceneGraph;
import dev.hive.mesh.MonitorDiscovery;
import dev.hive.mesh.NativeFabricRuntime;
import dev.hive.protocol.BenchServer;
import dev.hive.protocol.DiscoveryBeacon;
import dev.hive.protocol.HiveCrypto;
import dev.hive.protocol.Protocol;
import dev.hive.protocol.RpcServer;
import dev.hive.security.Security;
import dev.hive.transfer.FileTransferService;
import dev.hive.util.Json;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

/**
 * macOS satellite daemon and SSRF-locked HIVE_V4 RPC facade.
 * Delegates telemetry, synchronized child process control, and file inbox writes to cohesive services.
 */
public final class HiveSatellite implements AutoCloseable {
    private final HiveConfig config;
    private final HiveCrypto.KeyRing keyRing;
    private final MacOsTelemetry telemetry;
    private final SatelliteMediaController mediaController;
    private final FileTransferService fileTransfer;
    private final boolean allowLoopbackPeers;
    private final GlobalSceneGraph sceneGraph = new GlobalSceneGraph();
    private final BidirectionalInputRouter inputRouter;
    private final NativeFabricRuntime nativeFabric;

    private final ReentrantLock endpointLock = new ReentrantLock();
    private final Object lifecycleLock = new Object();
    private final CountDownLatch stopLatch = new CountDownLatch(1);
    private volatile boolean stopped;

    private String hostIp;
    private String hostName = "";
    private int hostRpcPort;
    private String lastHelloErr = "";

    private DiscoveryBeacon beacon;
    private RpcServer rpcServer;
    private BenchServer benchServer;

    public HiveSatellite(HiveConfig config) {
        this(config, null, null, null, false);
    }

    /** Package-private dependency-injection constructor for unit and integration testing. */
    HiveSatellite(
        HiveConfig config,
        MacOsTelemetry telemetry,
        SatelliteMediaController mediaController,
        FileTransferService fileTransfer,
        boolean allowLoopbackPeers
    ) {
        Objects.requireNonNull(config, "config");
        HiveConfig copy = config.copy();
        copy.setRole(NodeRole.SATELLITE);
        copy.validate(allowLoopbackPeers);
        this.config = copy;
        this.keyRing = HiveCrypto.KeyRing.forToken(copy.getPairToken());
        this.telemetry = telemetry != null ? telemetry : new MacOsTelemetry();
        this.mediaController = mediaController != null ? mediaController : new SatelliteMediaController();
        this.fileTransfer = fileTransfer != null ? fileTransfer : new FileTransferService();
        this.allowLoopbackPeers = allowLoopbackPeers;
        this.sceneGraph.updateNodeMonitors(
            copy.getNodeId(),
            MonitorDiscovery.discoverLocalMonitors(copy.getNodeId(), copy.getNodeName())
        );
        this.inputRouter = new BidirectionalInputRouter(copy.getNodeId(), this.sceneGraph, false);
        this.nativeFabric = new NativeFabricRuntime(
            copy.getNodeId(),
            copy.getNodeName(),
            copy.getPairToken(),
            this.keyRing,
            this.sceneGraph,
            this.inputRouter,
            allowLoopbackPeers,
            msg -> System.out.println("[Hive Satellite] " + msg)
        );
        this.hostIp = copy.getPeerIp();
        this.hostRpcPort = copy.getRpcPort();
    }

    public HiveConfig getConfigSnapshot() {
        return config.copy();
    }

    public String getHostIp() {
        endpointLock.lock();
        try {
            return hostIp;
        } finally {
            endpointLock.unlock();
        }
    }

    public String getHostName() {
        endpointLock.lock();
        try {
            return hostName;
        } finally {
            endpointLock.unlock();
        }
    }

    public int getHostRpcPort() {
        endpointLock.lock();
        try {
            return hostRpcPort;
        } finally {
            endpointLock.unlock();
        }
    }

    /** Package-private helper for integration tests connecting to a local host endpoint. */
    void setHostEndpoint(String ip, int rpcPort) {
        String safeIp = Security.validateIpAddress(ip, false, true, allowLoopbackPeers);
        int safePort = Security.validateTcpPort(rpcPort);
        endpointLock.lock();
        try {
            this.hostIp = safeIp;
            this.hostRpcPort = safePort;
        } finally {
            endpointLock.unlock();
        }
    }

    /** Package-private helper for starting loopback servers on ephemeral ports in integration tests. */
    int[] startLoopbackServers() throws IOException {
        synchronized (lifecycleLock) {
            stopped = false;
            try {
                benchServer = new BenchServer("127.0.0.1", 0, config.getPairToken());
                int bPort = benchServer.start();
                rpcServer = new RpcServer("127.0.0.1", 0, config.getPairToken(), this::handleRpc);
                int rPort = rpcServer.start();
                config.setRpcPort(rPort);
                config.setBenchPort(bPort);
                return new int[] { rPort, bPort };
            } catch (IOException | RuntimeException e) {
                stopNetworkServersLocked();
                throw e;
            }
        }
    }

    public void start() throws IOException {
        String bindHost = config.effectiveBindAddress();
        boolean allowLoopbackRpc = allowLoopbackPeers
            || Security.parseLiteralBindAddress(bindHost, true).isLoopbackAddress();
        synchronized (lifecycleLock) {
            stopped = false;
            try {
                benchServer = new BenchServer(
                    bindHost,
                    config.getBenchPort(),
                    config.getPairToken(),
                    4,
                    BenchServer.DEFAULT_CLIENT_DEADLINE_MS,
                    allowLoopbackRpc
                );
                benchServer.start();

                rpcServer = new RpcServer(
                    bindHost,
                    config.getRpcPort(),
                    config.getPairToken(),
                    this::handleRpc,
                    16,
                    6,
                    allowLoopbackRpc
                );
                rpcServer.start();

                if (config.isEnableUdpDiscovery()) {
                    beacon = new DiscoveryBeacon(
                        config.getDiscoveryPort(),
                        NodeRole.SATELLITE.wireValue(),
                        config.getNodeName(),
                        config.getPairToken(),
                        config.getRpcPort(),
                        config.getBenchPort(),
                        this::onHostDiscovered
                    );
                    beacon.start();
                }
            } catch (IOException | RuntimeException e) {
                stopNetworkServersLocked();
                throw e;
            }
        }

        nativeFabric.startIfBinaryPresent();
        Thread.ofPlatform().daemon(true).name("hive-sat-hb").start(this::heartbeatLoop);
        String bindNote = ("0.0.0.0".equals(bindHost) || "::".equals(bindHost))
            ? "bind:" + bindHost + " (LAN-filtered; use --bind or macOS firewall on shared Wi-Fi)"
            : "bind:" + bindHost;
        System.out.println(
            "[Hive Satellite] Online on " + Protocol.getPrimaryLanIp()
                + " (" + HiveCrypto.MAGIC + " ChaCha20-Poly1305 RPC:" + config.getRpcPort()
                + ", Auth Bench:" + config.getBenchPort() + ", " + bindNote + ")"
        );
    }

    public void stop() {
        stopped = true;
        stopLatch.countDown();
        mediaController.stopAll();
        synchronized (lifecycleLock) {
            stopNetworkServersLocked();
        }
        nativeFabric.close();
    }

    private void stopNetworkServersLocked() {
        if (beacon != null) {
            beacon.stop();
            beacon = null;
        }
        if (rpcServer != null) {
            rpcServer.stop();
            rpcServer = null;
        }
        if (benchServer != null) {
            benchServer.stop();
            benchServer = null;
        }
    }

    @Override
    public void close() {
        stop();
    }

    void onHostDiscovered(Map<String, Object> msg, String sourceIp) {
        if (!NodeRole.HOST.wireValue().equals(msg.get("role"))) {
            return;
        }
        String safeIp;
        int port;
        try {
            safeIp = Security.validateIpAddress(sourceIp, false, true, allowLoopbackPeers);
            port = Security.validateTcpPort(Json.asInt(msg.get("rpc_port"), config.getRpcPort()));
        } catch (IllegalArgumentException e) {
            return;
        }
        String safeName = Security.sanitizeNodeName(Json.asString(msg.get("node_name"), "Windows-Host"), "Windows-Host");
        boolean changed;
        endpointLock.lock();
        try {
            changed = !safeIp.equals(hostIp);
            hostIp = safeIp;
            hostName = safeName;
            hostRpcPort = port;
        } finally {
            endpointLock.unlock();
        }
        if (changed) {
            System.out.println("[Hive Satellite] Authenticated Windows host '" + safeName + "' connected");
            sendHello();
        }
    }

    public void sendHello() {
        String target;
        int targetPort;
        endpointLock.lock();
        try {
            target = (hostIp != null && !hostIp.isEmpty()) ? hostIp : config.getPeerIp();
            targetPort = hostRpcPort;
        } finally {
            endpointLock.unlock();
        }
        if (target == null || target.isEmpty()) {
            return;
        }
        try {
            String safeTarget = Security.validateIpAddress(target, false, true, allowLoopbackPeers);
            RpcServer srv;
            synchronized (lifecycleLock) {
                srv = this.rpcServer;
            }
            byte[] senderId = srv != null ? srv.getInstanceId() : null;
            Map<String, Object> params = new LinkedHashMap<>();
            params.put("node_name", config.getNodeName());
            params.put("rpc_port", config.getRpcPort());
            params.put("bench_port", config.getBenchPort());
            params.put("info", getStatus());
            Protocol.rpcCall(safeTarget, targetPort, keyRing, "hello", params, 3.0, senderId);
            endpointLock.lock();
            try {
                lastHelloErr = "";
            } finally {
                endpointLock.unlock();
            }
        } catch (IOException | RuntimeException e) {
            String err = Security.sanitizeLogMessage(
                e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName()
            );
            boolean shouldPrint;
            endpointLock.lock();
            try {
                shouldPrint = !err.equals(lastHelloErr);
                lastHelloErr = err;
            } finally {
                endpointLock.unlock();
            }
            if (shouldPrint) {
                System.out.println("[Hive Satellite] Hello to host failed: " + err);
            }
        }
    }

    private void heartbeatLoop() {
        while (!stopped) {
            String target = getHostIp();
            if ((target == null || target.isEmpty()) && !config.getPeerIp().isEmpty()) {
                target = config.getPeerIp();
            }
            if (target != null && !target.isEmpty()) {
                sendHello();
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

    public Map<String, Object> getStatus() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("node_name", config.getNodeName());
        out.put("os", Security.osDisplayName());
        out.put("battery", telemetry.readBattery());
        out.put("tools", mediaController.toolsStatus());
        out.put("audio_inputs", telemetry.listAudioInputs(false));
        out.put("running", mediaController.runningStatus());
        return out;
    }

    public Map<String, Object> handleRpc(String method, Map<String, Object> params, String peerIp) throws IOException {
        String safePeerIp = Security.validateIpAddress(peerIp, false, true, allowLoopbackPeers);
        Map<String, Object> safeParams = params != null ? params : Map.of();

        return switch (method) {
            case "status" -> getStatus();
            case "awake_set" -> mediaController.setAwake(Json.asBoolean(safeParams.get("enabled"), false));
            case "clipboard_get" -> handleClipboardGet(safeParams);
            case "clipboard_set" -> handleClipboardSet(safeParams);
            case "file_receive" -> fileTransfer.receiveFile(
                Json.asString(safeParams.get("filename"), ""),
                Json.asString(safeParams.get("content_b64"), "")
            ).toMap();
            case "mic_start" -> mediaController.startMic(
                MicBackend.fromWire(Json.asString(safeParams.get("backend"), MicBackend.LONGCABLE.wireValue())),
                safePeerIp,
                Json.asString(safeParams.get("device"), "")
            );
            case "mic_stop" -> mediaController.stopMic();
            case "screen_start" -> mediaController.startScreen(
                safePeerIp,
                Json.asString(safeParams.get("app_name"), "Desktop"),
                Json.asInt(safeParams.get("fps"), 60),
                Json.asInt(safeParams.get("bitrate_kbps"), 25000),
                DisplayMode.fromWire(Json.asString(safeParams.get("display_mode"), DisplayMode.FULLSCREEN.wireValue())),
                Json.asBoolean(safeParams.get("audio_on_mac"), false)
            );
            case "screen_stop" -> mediaController.stopScreen();
            case "kvm_start" -> mediaController.startKvm(
                Json.asBoolean(safeParams.get("use_loopback"), true),
                Json.asString(safeParams.get("mac_name"), config.getNodeName())
            );
            case "kvm_stop" -> mediaController.stopKvm();
            case "mesh_key_exchange" -> nativeFabric.handleMeshKeyExchange(safeParams, safePeerIp);
            case "mesh_input_activate" -> nativeFabric.handleInputActivate(safeParams);
            case "mesh_teleport_offer" -> nativeFabric.handleTeleportOffer(safeParams, safePeerIp);
            case "mesh_teleport_complete" -> nativeFabric.handleTeleportComplete(safeParams);
            case "mesh_proxy_input" -> nativeFabric.handleProxyInput(safeParams);
            default -> throw new IllegalArgumentException("Unknown satellite RPC method: " + method);
        };
    }

    private Map<String, Object> handleClipboardGet(Map<String, Object> params) {
        String text = telemetry.readClipboard();
        byte[] raw = text.getBytes(StandardCharsets.UTF_8);
        String digest = Security.sha256Hex(raw);
        if (raw.length > Security.MAX_CLIPBOARD_BYTES) {
            Map<String, Object> skipped = new LinkedHashMap<>();
            skipped.put("text", "");
            skipped.put("skipped", true);
            skipped.put("sha256", digest);
            skipped.put(
                "reason",
                "Clipboard payload exceeds " + (Security.MAX_CLIPBOARD_BYTES / (1024 * 1024)) + " MiB limit"
            );
            return skipped;
        }
        String knownSha = Json.asString(params.get("known_sha256"), "");
        if (!knownSha.isEmpty() && knownSha.equals(digest)) {
            Map<String, Object> unchanged = new LinkedHashMap<>();
            unchanged.put("unchanged", true);
            unchanged.put("sha256", digest);
            return unchanged;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("text", text);
        out.put("sha256", digest);
        return out;
    }

    private Map<String, Object> handleClipboardSet(Map<String, Object> params) {
        String text = Json.asString(params.get("text"), "");
        byte[] raw = text.getBytes(StandardCharsets.UTF_8);
        if (raw.length > Security.MAX_CLIPBOARD_BYTES) {
            if (Json.asBoolean(params.get("strict"), false)) {
                throw new IllegalArgumentException(
                    "Clipboard payload exceeds " + (Security.MAX_CLIPBOARD_BYTES / (1024 * 1024)) + " MiB limit"
                );
            }
            Map<String, Object> skipped = new LinkedHashMap<>();
            skipped.put("ok", false);
            skipped.put("skipped", true);
            skipped.put("chars", 0);
            skipped.put(
                "reason",
                "Clipboard payload exceeds " + (Security.MAX_CLIPBOARD_BYTES / (1024 * 1024)) + " MiB limit"
            );
            return skipped;
        }
        telemetry.writeClipboard(text);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("chars", text.length());
        out.put("sha256", Security.sha256Hex(raw));
        return out;
    }
}
