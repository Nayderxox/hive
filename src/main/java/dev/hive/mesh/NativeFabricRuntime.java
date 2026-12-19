package dev.hive.mesh;

import dev.hive.config.ScreenEdge;
import dev.hive.ipc.EngineState;
import dev.hive.ipc.InputEvent;
import dev.hive.ipc.IpcFrame;
import dev.hive.ipc.IpcMessageType;
import dev.hive.ipc.LayoutWindowSpec;
import dev.hive.ipc.NativeEngineLocator;
import dev.hive.ipc.NativeEngineSupervisor;
import dev.hive.ipc.ProxyWindowSpec;
import dev.hive.layout.HiveConfLoader;
import dev.hive.layout.LayoutCoordinator;
import dev.hive.protocol.HiveCrypto;
import dev.hive.protocol.Protocol;
import dev.hive.protocol.SessionKeyExchange;
import dev.hive.security.SecureFiles;
import dev.hive.security.Security;
import dev.hive.util.Json;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * Coordinates the live {@link NativeEngineSupervisor}, X25519 PFS key exchange,
 * UDP 47824 encrypted input negotiation, and async IPC event dispatch for a Hive node.
 */
public final class NativeFabricRuntime implements AutoCloseable {
    public static final int DEFAULT_INPUT_UDP_PORT = 47824;
    public static final int DEFAULT_MEDIA_UDP_PORT = 47825;

    private final String localNodeId;
    private final String localNodeName;
    private final String pairToken;
    private final HiveCrypto.KeyRing keyRing;
    private final GlobalSceneGraph sceneGraph;
    private final BidirectionalInputRouter inputRouter;
    private final boolean allowLoopbackPeers;
    private final Path configDir;
    private final Consumer<String> logger;
    private final ConcurrentHashMap<String, SessionKeyExchange.SessionKeys> peerSessions = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, PeerEndpoint> peerEndpoints = new ConcurrentHashMap<>();
    private final AtomicLong sessionEpoch = new AtomicLong(1L);
    private final Object lifecycleLock = new Object();

    private volatile NativeEngineSupervisor supervisor;
    private volatile LayoutCoordinator layoutCoordinator;
    private volatile WindowTeleportCoordinator teleportCoordinator;
    private volatile boolean tilerEnabled;
    private volatile boolean started;

    public record PeerEndpoint(String ip, int rpcPort) {}

    public NativeFabricRuntime(
        String localNodeId,
        String localNodeName,
        String pairToken,
        HiveCrypto.KeyRing keyRing,
        GlobalSceneGraph sceneGraph,
        BidirectionalInputRouter inputRouter,
        boolean allowLoopbackPeers,
        Consumer<String> logger
    ) {
        this(localNodeId, localNodeName, pairToken, keyRing, sceneGraph, inputRouter, allowLoopbackPeers, null, logger);
    }

    public NativeFabricRuntime(
        String localNodeId,
        String localNodeName,
        String pairToken,
        HiveCrypto.KeyRing keyRing,
        GlobalSceneGraph sceneGraph,
        BidirectionalInputRouter inputRouter,
        boolean allowLoopbackPeers,
        Path configDir,
        Consumer<String> logger
    ) {
        this.localNodeId = Security.validateNodeId(localNodeId);
        this.localNodeName = Security.sanitizeNodeName(localNodeName, "HiveNode");
        this.pairToken = Security.validatePairToken(pairToken);
        this.keyRing = Objects.requireNonNull(keyRing, "keyRing");
        this.sceneGraph = Objects.requireNonNull(sceneGraph, "sceneGraph");
        this.inputRouter = Objects.requireNonNull(inputRouter, "inputRouter");
        this.allowLoopbackPeers = allowLoopbackPeers;
        this.configDir = configDir;
        this.logger = logger != null ? logger : msg -> {};
    }

    public boolean startIfBinaryPresent() {
        synchronized (lifecycleLock) {
            if (started) {
                return supervisor != null && supervisor.getState() == EngineState.READY;
            }
            Optional<java.nio.file.Path> binary = NativeEngineLocator.find(null);
            if (binary.isEmpty()) {
                return false;
            }
            NativeEngineSupervisor sup = new NativeEngineSupervisor();
            sup.addEventListener(this::onIpcEvent);
            try {
                sup.start();
                this.supervisor = sup;
                WindowTeleportCoordinator wtc = new WindowTeleportCoordinator(sceneGraph, sup, false);
                this.teleportCoordinator = wtc;
                LayoutCoordinator lc = new LayoutCoordinator(sceneGraph, sup, wtc, !tilerEnabled);
                this.layoutCoordinator = lc;
                if (configDir != null) {
                    try {
                        lc.loadConfigFile(configDir.resolve("hive.conf"), true);
                    } catch (IOException e) {
                        logger.accept("hive.conf load notice: " + e.getMessage());
                    }
                }
                try {
                    lc.syncMonitorsFromSceneGraph();
                } catch (IOException e) {
                    logger.accept("Layout monitor sync notice: " + e.getMessage());
                }
                this.started = true;
                return true;
            } catch (IOException | RuntimeException e) {
                sup.close();
                logger.accept("Native hive-engine start skipped: " + e.getMessage());
                return false;
            }
        }
    }

    public SessionKeyExchange.SessionKeys getPeerSession(String peerNodeId) {
        return peerSessions.get(peerNodeId);
    }

    public boolean isNativeReady() {
        NativeEngineSupervisor sup = this.supervisor;
        return sup != null && sup.getState() == EngineState.READY;
    }

    public void registerPeerEndpoint(String peerNodeId, String ip, int rpcPort) {
        String validPeer = Security.validateNodeId(peerNodeId);
        String validIp = Security.validateIpAddress(ip, false, true, allowLoopbackPeers);
        int validPort = Security.validateTcpPort(rpcPort);
        peerEndpoints.put(validPeer, new PeerEndpoint(validIp, validPort));
    }

    public Map<String, Object> handleMeshKeyExchange(Map<String, Object> params, String peerIp) {
        String validPeerIp = Security.validateIpAddress(peerIp, false, true, allowLoopbackPeers);
        String peerNodeId = Security.validateNodeId(Json.asString(params.get("node_id"), ""));
        if (localNodeId.equals(peerNodeId)) {
            throw new IllegalArgumentException("Remote peer cannot share local node_id");
        }
        String remotePubB64 = Json.asString(params.get("eph_pub_b64"), "");
        if (remotePubB64.isEmpty()) {
            remotePubB64 = Json.asString(params.get("x25519_pub_b64"), "");
        }
        String remoteNonceB64 = Json.asString(params.get("nonce_b64"), "");
        byte[] remotePub = Base64.getDecoder().decode(remotePubB64);
        byte[] remoteNonce = Base64.getDecoder().decode(remoteNonceB64);
        if (remoteNonce.length != 16) {
            throw new IllegalArgumentException("Invalid nonce_b64 length");
        }

        SessionKeyExchange.EphemeralKeyPair localKp = SessionKeyExchange.generateEphemeralKeyPair();
        byte[] localNonce = Security.randomBytes(16);
        byte[] shared = SessionKeyExchange.computeSharedSecret(localKp.keyPair().getPrivate(), remotePub);
        SessionKeyExchange.SessionKeys derived = SessionKeyExchange.deriveSessionKeys(
            pairToken,
            shared,
            localKp.x509PublicKey(),
            remotePub,
            remoteNonce,
            localNonce,
            System.nanoTime(),
            SessionKeyExchange.DEFAULT_SESSION_TTL_NANOS
        );
        peerSessions.put(peerNodeId, derived);

        int peerUdpPort = Json.asInt(params.get("udp_input_port"), DEFAULT_INPUT_UDP_PORT);
        int peerRpcPort = Json.asInt(params.get("rpc_port"), 0);
        if (peerRpcPort > 0 && peerRpcPort <= 65535) {
            peerEndpoints.put(peerNodeId, new PeerEndpoint(validPeerIp, peerRpcPort));
        }

        boolean udpConfigured = configureNativeUdpForPeer(peerNodeId, derived, validPeerIp, peerUdpPort);

        ScreenEdge macEdge = parseEdgeOrDefault(params.get("mac_screen_edge"), ScreenEdge.RIGHT);
        List<MonitorRect> localMonitors = ensureLocalMonitors();
        List<MonitorRect> remoteMonitors = parseMonitorsList(params.get("monitors"), peerNodeId);
        if (!remoteMonitors.isEmpty()) {
            List<MonitorRect> positionedRemote = placeRemoteMonitorsAdjacentToLocal(
                localMonitors,
                remoteMonitors,
                macEdge.opposite()
            );
            sceneGraph.updateNodeMonitors(peerNodeId, positionedRemote);
            syncSceneGraphMonitorsIfReady();
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("node_id", localNodeId);
        out.put("eph_pub_b64", Base64.getEncoder().encodeToString(localKp.x509PublicKey()));
        out.put("nonce_b64", Base64.getEncoder().encodeToString(localNonce));
        out.put("session_id", derived.sessionIdHex());
        out.put("udp_input_port", DEFAULT_INPUT_UDP_PORT);
        out.put("udp_configured", udpConfigured);
        out.put("mac_screen_edge", macEdge.wireValue());
        out.put("monitors", serializeMonitorsList(localMonitors));
        return out;
    }

    public SessionKeyExchange.SessionKeys initiateNativeUdpKvm(
        String peerIp,
        int peerRpcPort,
        String peerNodeId
    ) throws IOException {
        return initiateNativeUdpKvm(peerIp, peerRpcPort, peerNodeId, ScreenEdge.RIGHT);
    }

    public SessionKeyExchange.SessionKeys initiateNativeUdpKvm(
        String peerIp,
        int peerRpcPort,
        String peerNodeId,
        ScreenEdge macScreenEdge
    ) throws IOException {
        String validIp = Security.validateIpAddress(peerIp, false, true, allowLoopbackPeers);
        int validPort = Security.validateTcpPort(peerRpcPort);
        String validPeerId = Security.validateNodeId(peerNodeId);
        ScreenEdge edge = macScreenEdge != null ? macScreenEdge : ScreenEdge.RIGHT;
        peerEndpoints.put(validPeerId, new PeerEndpoint(validIp, validPort));

        SessionKeyExchange.EphemeralKeyPair localKp = SessionKeyExchange.generateEphemeralKeyPair();
        byte[] localNonce = Security.randomBytes(16);
        List<MonitorRect> localMonitors = ensureLocalMonitors();

        Map<String, Object> params = new LinkedHashMap<>();
        params.put("node_id", localNodeId);
        params.put("eph_pub_b64", Base64.getEncoder().encodeToString(localKp.x509PublicKey()));
        params.put("nonce_b64", Base64.getEncoder().encodeToString(localNonce));
        params.put("udp_input_port", DEFAULT_INPUT_UDP_PORT);
        params.put("mac_screen_edge", edge.wireValue());
        params.put("monitors", serializeMonitorsList(localMonitors));

        Map<String, Object> resp = Protocol.rpcCall(
            validIp,
            validPort,
            keyRing,
            "mesh_key_exchange",
            params,
            5.0,
            HiveCrypto.localSenderId()
        );
        if (!Json.asBoolean(resp.get("ok"), false)) {
            throw new IOException("mesh_key_exchange failed: " + Json.asString(resp.get("error"), "unknown"));
        }
        Map<String, Object> res = Json.asMap(resp.get("result"));
        String remotePubB64 = Json.asString(res.get("eph_pub_b64"), "");
        if (remotePubB64.isEmpty()) {
            remotePubB64 = Json.asString(res.get("x25519_pub_b64"), "");
        }
        byte[] remotePub = Base64.getDecoder().decode(remotePubB64);
        byte[] remoteNonce = Base64.getDecoder().decode(Json.asString(res.get("nonce_b64"), ""));
        int remoteUdpPort = Json.asInt(res.get("udp_input_port"), DEFAULT_INPUT_UDP_PORT);

        byte[] shared = SessionKeyExchange.computeSharedSecret(localKp.keyPair().getPrivate(), remotePub);
        SessionKeyExchange.SessionKeys derived = SessionKeyExchange.deriveSessionKeys(
            pairToken,
            shared,
            localKp.x509PublicKey(),
            remotePub,
            localNonce,
            remoteNonce,
            System.nanoTime(),
            SessionKeyExchange.DEFAULT_SESSION_TTL_NANOS
        );
        peerSessions.put(validPeerId, derived);
        configureNativeUdpForPeer(validPeerId, derived, validIp, remoteUdpPort);

        List<MonitorRect> remoteMonitors = parseMonitorsList(res.get("monitors"), validPeerId);
        if (!remoteMonitors.isEmpty()) {
            List<MonitorRect> positionedRemote = placeRemoteMonitorsAdjacentToLocal(
                localMonitors,
                remoteMonitors,
                edge
            );
            sceneGraph.updateNodeMonitors(validPeerId, positionedRemote);
            syncSceneGraphMonitorsIfReady();
        }
        return derived;
    }

    public void activateNativeUdpCapture(String peerNodeId) throws IOException {
        NativeEngineSupervisor sup = this.supervisor;
        if (sup == null || !isNativeReady()) {
            throw new IllegalStateException("Native hive-engine is not running");
        }
        String validPeerId = Security.validateNodeId(peerNodeId);
        sup.setInputTarget(validPeerId, "display-1", "capture", false);
    }

    public void disengageNativeUdpKvm() {
        NativeEngineSupervisor sup = this.supervisor;
        if (sup != null && isNativeReady()) {
            try {
                inputRouter.setIdle(sup);
            } catch (IOException e) {
                logger.accept("Native UDP KVM disengage notice: " + e.getMessage());
            }
        }
    }

    public Map<String, Object> getInputStats() {
        NativeEngineSupervisor sup = this.supervisor;
        if (sup == null || !isNativeReady()) {
            return Map.of();
        }
        try {
            return sup.getInputStats(2000L);
        } catch (IOException e) {
            return Map.of("error", e.getMessage() != null ? e.getMessage() : "unavailable");
        }
    }

    public Map<String, Object> handleInputActivate(Map<String, Object> params) {
        String sourceNodeId = Security.validateNodeId(Json.asString(params.get("source_node_id"), ""));
        String displayId = Security.validateCliLabel(Json.asString(params.get("display_id"), "display-1"), "display_id", false);
        String mode = Json.asString(params.get("mode"), "sink");
        try {
            if ("idle".equals(mode)) {
                inputRouter.setIdle(supervisor);
            } else {
                inputRouter.activateSink(sourceNodeId, displayId, supervisor);
            }
        } catch (IOException e) {
            throw new IllegalStateException("Failed to activate native input target: " + e.getMessage(), e);
        }
        return inputRouter.getStateSnapshot();
    }

    private boolean configureNativeUdpForPeer(
        String peerNodeId,
        SessionKeyExchange.SessionKeys keys,
        String peerIp,
        int peerUdpPort
    ) {
        NativeEngineSupervisor sup = this.supervisor;
        if (sup == null || sup.getState() != EngineState.READY) {
            return false;
        }
        try {
            sup.pushSessionKeys(peerNodeId, keys);
            long epoch = sessionEpoch.getAndIncrement();
            String bindIp = allowLoopbackPeers ? "127.0.0.1" : "0.0.0.0";
            sup.configureUdpInput(
                keys.sessionIdHex(),
                bindIp,
                DEFAULT_INPUT_UDP_PORT,
                peerIp,
                peerUdpPort,
                epoch,
                allowLoopbackPeers
            );
            sup.setInputTarget(peerNodeId, "display-1", "idle", false);
            return true;
        } catch (IOException e) {
            logger.accept("Native UDP input configuration failed for " + peerNodeId + ": " + e.getMessage());
            return false;
        }
    }

    public Map<String, Object> handleTeleportOffer(Map<String, Object> params) {
        return handleTeleportOffer(params, null);
    }

    public Map<String, Object> handleTeleportOffer(Map<String, Object> params, String peerIp) {
        NativeEngineSupervisor sup = this.supervisor;
        if (sup == null || !isNativeReady()) {
            throw new IllegalStateException("Native hive-engine is not running");
        }
        String windowId = Security.validateCliLabel(Json.asString(params.get("window_id"), "win-1"), "window_id", false);
        String ownerNodeId = Security.validateNodeId(Json.asString(params.get("owner_node_id"), ""));
        String title = Json.asString(params.get("title"), "Remote Window");
        int x = Json.asInt(params.get("x"), 100);
        int y = Json.asInt(params.get("y"), 100);
        int w = Math.max(320, Json.asInt(params.get("width"), 1280));
        int h = Math.max(240, Json.asInt(params.get("height"), 720));
        int dpiMilli = Math.max(500, Math.min(4000, Json.asInt(params.get("dpi_scale_milli"), 1000)));
        int mediaPort = Json.asInt(params.get("media_port"), DEFAULT_MEDIA_UDP_PORT);
        String codec = Json.asString(params.get("codec"), "h264");
        String sessionId = Json.asString(params.get("session_id"), "");
        PeerEndpoint ownerEp = peerEndpoints.get(ownerNodeId);
        String fallbackIp = ownerEp != null ? ownerEp.ip() : (peerIp != null ? peerIp : "");
        String ownerIp = Json.asString(params.get("owner_ip"), fallbackIp);
        try {
            if (!sessionId.isEmpty() && !ownerIp.isEmpty()) {
                String bindIp = allowLoopbackPeers ? "127.0.0.1" : "0.0.0.0";
                sup.configureUdpStream(
                    sessionId,
                    bindIp,
                    mediaPort,
                    ownerIp,
                    mediaPort,
                    sessionEpoch.getAndIncrement(),
                    allowLoopbackPeers,
                    1200,
                    1
                );
                sup.startStreamPipeline("receiver", codec, w, h, 60, 15000, 0, false, 0L);
            }
            ProxyWindowSpec spec = new ProxyWindowSpec(
                windowId,
                ownerNodeId,
                title,
                x,
                y,
                w,
                h,
                dpiMilli,
                true,
                true,
                true,
                false
            );
            Map<String, Object> res = new LinkedHashMap<>(sup.createProxyWindow(spec));
            res.put("media_port", mediaPort);
            res.put("codec", codec);
            return res;
        } catch (IOException e) {
            throw new IllegalStateException("Failed to create proxy window: " + e.getMessage(), e);
        }
    }

    public Map<String, Object> handleTeleportComplete(Map<String, Object> params) {
        String windowId = Security.validateCliLabel(Json.asString(params.get("window_id"), ""), "window_id", false);
        String ownerNodeId = Security.validateNodeId(Json.asString(params.get("owner_node_id"), localNodeId));
        NativeEngineSupervisor sup = this.supervisor;
        WindowTeleportCoordinator wtc = this.teleportCoordinator;
        if (wtc == null || sup == null || !isNativeReady()) {
            return Map.of("window_id", windowId, "cleaned", false);
        }
        try {
            sup.stopStreamPipeline();
            return wtc.returnWindowHome(windowId, ownerNodeId);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to complete teleport cleanup: " + e.getMessage(), e);
        }
    }

    public Map<String, Object> teleportWindowToPeer(String windowId, String targetHint) throws IOException {
        NativeEngineSupervisor sup = this.supervisor;
        LayoutCoordinator lc = this.layoutCoordinator;
        if (sup == null || lc == null || !isNativeReady()) {
            throw new IllegalStateException("Native hive-engine is not running");
        }
        String validWinId = Security.validateCliLabel(windowId, "window_id", false);
        LayoutWindowSpec spec = lc.getTrackedWindows().get(validWinId);
        long nativeHandle = spec != null ? spec.nativeHandle() : 0L;
        String title = "Teleported Window (" + validWinId + ")";
        int w = 1280;
        int h = 720;

        String targetNodeId = null;
        PeerEndpoint targetEp = null;
        if (targetHint != null && peerEndpoints.containsKey(targetHint)) {
            targetNodeId = targetHint;
            targetEp = peerEndpoints.get(targetHint);
        } else if (!peerEndpoints.isEmpty()) {
            Map.Entry<String, PeerEndpoint> first = peerEndpoints.entrySet().iterator().next();
            targetNodeId = first.getKey();
            targetEp = first.getValue();
        }
        if (targetNodeId == null || targetEp == null) {
            throw new IllegalStateException("No connected peer endpoint for teleportation");
        }

        SessionKeyExchange.SessionKeys keys = peerSessions.get(targetNodeId);
        if (keys == null) {
            keys = initiateNativeUdpKvm(targetEp.ip(), targetEp.rpcPort(), targetNodeId, ScreenEdge.RIGHT);
        }
        String sessionId = keys.sessionIdHex();
        Map<String, Object> offer = new LinkedHashMap<>();
        offer.put("window_id", validWinId);
        offer.put("owner_node_id", localNodeId);
        offer.put("title", title);
        offer.put("width", w);
        offer.put("height", h);
        offer.put("session_id", sessionId);
        offer.put("media_port", DEFAULT_MEDIA_UDP_PORT);
        offer.put("codec", "h264");

        Map<String, Object> resp = Protocol.rpcCall(
            targetEp.ip(),
            targetEp.rpcPort(),
            keyRing,
            "mesh_teleport_offer",
            offer,
            5.0,
            HiveCrypto.localSenderId()
        );
        if (!Json.asBoolean(resp.get("ok"), false)) {
            throw new IOException("mesh_teleport_offer failed: " + Json.asString(resp.get("error"), "unknown"));
        }

        String bindIp = allowLoopbackPeers ? "127.0.0.1" : "0.0.0.0";
        sup.configureUdpStream(
            sessionId,
            bindIp,
            DEFAULT_MEDIA_UDP_PORT,
            targetEp.ip(),
            DEFAULT_MEDIA_UDP_PORT,
            sessionEpoch.getAndIncrement(),
            allowLoopbackPeers,
            1200,
            1
        );
        sup.startStreamPipeline("sender", "h264", w, h, 60, 15000, 0, false, nativeHandle);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("window_id", validWinId);
        out.put("target_node_id", targetNodeId);
        out.put("media_port", DEFAULT_MEDIA_UDP_PORT);
        out.put("codec", "h264");
        out.put("remote", Json.asMap(resp.get("result")));
        return out;
    }

    public Map<String, Object> returnTeleportedWindow(String windowId) throws IOException {
        NativeEngineSupervisor sup = this.supervisor;
        String validWinId = Security.validateCliLabel(windowId, "window_id", false);
        if (sup != null && isNativeReady()) {
            sup.stopStreamPipeline();
        }
        for (Map.Entry<String, PeerEndpoint> entry : peerEndpoints.entrySet()) {
            PeerEndpoint ep = entry.getValue();
            try {
                Protocol.rpcCall(
                    ep.ip(),
                    ep.rpcPort(),
                    keyRing,
                    "mesh_teleport_complete",
                    Map.of("window_id", validWinId, "owner_node_id", localNodeId),
                    3.0,
                    HiveCrypto.localSenderId()
                );
            } catch (IOException | RuntimeException ignored) {
                // Best-effort peer cleanup
            }
        }
        WindowTeleportCoordinator wtc = this.teleportCoordinator;
        if (wtc != null && isNativeReady()) {
            return wtc.returnWindowHome(validWinId, localNodeId);
        }
        return Map.of("window_id", validWinId, "returned", true);
    }

    public Map<String, Object> getTeleportState() throws IOException {
        Map<String, Object> out = new LinkedHashMap<>();
        WindowTeleportCoordinator wtc = this.teleportCoordinator;
        out.put("coordinator", wtc != null ? wtc.snapshot() : Map.of());
        NativeEngineSupervisor sup = this.supervisor;
        if (sup != null && isNativeReady()) {
            out.put("native", sup.getTeleportState(2000L));
        } else {
            out.put("native", Map.of());
        }
        return out;
    }

    public void onIpcEvent(IpcFrame frame) {
        int type = frame.type();
        if (type == IpcMessageType.LAYOUT_WINDOW_EVENT) {
            handleLayoutWindowEvent(frame);
            return;
        }
        if (type == IpcMessageType.LAYOUT_HOTKEY_EVENT) {
            handleLayoutHotkeyEvent(frame);
            return;
        }
        if (type == IpcMessageType.WINDOW_DRAG_EDGE_EVENT) {
            handleWindowDragEdgeEvent(frame);
            return;
        }
        if (type == IpcMessageType.PROXY_INPUT_EVENT) {
            handleProxyInputEvent(frame);
            return;
        }
        if (type == IpcMessageType.PROXY_WINDOW_CLOSED) {
            handleProxyWindowClosedEvent(frame);
            return;
        }
        if (type != IpcMessageType.INPUT_EDGE_HIT) {
            return;
        }
        try {
            Map<String, Object> body = Json.parseObject(new String(frame.payload(), StandardCharsets.UTF_8));
            boolean isEscape = Json.asBoolean(body.get("escape"), false);
            NativeEngineSupervisor sup = this.supervisor;
            if (isEscape) {
                inputRouter.setIdle(sup);
                return;
            }
            String edgeStr = Json.asString(body.get("edge"), "");
            if (edgeStr.isEmpty()) {
                return;
            }
            boolean dragging = Json.asBoolean(body.get("dragging"), false);
            if (dragging) {
                LayoutCoordinator lc = this.layoutCoordinator;
                if (lc != null) {
                    try {
                        lc.dispatchWithCrossDeviceEscape("movewindow", edgeStr);
                    } catch (IOException | RuntimeException ignored) {
                        /* best-effort drag-to-edge teleport */
                    }
                }
            }
            double normPos = Json.asDouble(body.get("normalized_pos"), 0.5);
            ScreenEdge edge = ScreenEdge.fromWire(edgeStr);
            String srcDisplayId = Json.asString(body.get("display_id"), primaryDisplayId());
            String currentMode = Json.asString(inputRouter.getStateSnapshot().get("local_mode"), "idle");
            if ("sink".equals(currentMode)) {
                Optional<GlobalSceneGraph.EdgeCrossingResult> crossing = sceneGraph.resolveEdgeCrossing(
                    localNodeId,
                    srcDisplayId,
                    edge,
                    normPos
                );
                if (crossing.isPresent()) {
                    GlobalSceneGraph.EdgeCrossingResult target = crossing.get();
                    inputRouter.setIdle(sup);
                    PeerEndpoint ep = peerEndpoints.get(target.targetNodeId());
                    if (ep != null && !localNodeId.equals(target.targetNodeId())) {
                        Map<String, Object> activateParams = new LinkedHashMap<>();
                        activateParams.put("source_node_id", localNodeId);
                        activateParams.put("display_id", target.targetDisplayId());
                        activateParams.put("mode", "idle");
                        Protocol.rpcCall(
                            ep.ip(),
                            ep.rpcPort(),
                            keyRing,
                            "mesh_input_activate",
                            activateParams,
                            2.0,
                            HiveCrypto.localSenderId()
                        );
                    }
                }
                return;
            }
            if (!"idle".equals(currentMode)) {
                return;
            }
            Optional<GlobalSceneGraph.EdgeCrossingResult> crossing = inputRouter.handleEdgeHit(
                localNodeId,
                srcDisplayId,
                edge,
                normPos,
                sup
            );
            if (crossing.isPresent()) {
                GlobalSceneGraph.EdgeCrossingResult target = crossing.get();
                PeerEndpoint ep = peerEndpoints.get(target.targetNodeId());
                if (ep != null && !localNodeId.equals(target.targetNodeId())) {
                    Map<String, Object> activateParams = new LinkedHashMap<>();
                    activateParams.put("source_node_id", localNodeId);
                    activateParams.put("display_id", target.targetDisplayId());
                    activateParams.put("mode", "sink");
                    Protocol.rpcCall(
                        ep.ip(),
                        ep.rpcPort(),
                        keyRing,
                        "mesh_input_activate",
                        activateParams,
                        2.0,
                        HiveCrypto.localSenderId()
                    );
                }
            }
        } catch (Exception e) {
            logger.accept("IPC edge event handling error: " + e.getMessage());
        }
    }

    public Map<String, Object> getLayoutState() throws IOException {
        LayoutCoordinator lc = this.layoutCoordinator;
        if (lc == null || !isNativeReady()) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ready", false);
            out.put("active_workspace", 1);
            out.put("windows", java.util.List.of());
            out.put("monitors", sceneGraph.allMonitorsSnapshot().size());
            return out;
        }
        Map<String, Object> out = new LinkedHashMap<>(lc.snapshot());
        out.put("ready", true);
        return out;
    }

    private void handleLayoutWindowEvent(IpcFrame frame) {
        LayoutCoordinator lc = this.layoutCoordinator;
        if (lc == null || !isNativeReady()) {
            return;
        }
        try {
            Map<String, Object> body = Json.parseObject(new String(frame.payload(), StandardCharsets.UTF_8));
            String op = Json.asString(body.get("op"), "");
            String windowId = Json.asString(body.get("window_id"), "");
            if (windowId.isEmpty()) {
                return;
            }
            if ("destroy".equals(op)) {
                lc.unregisterWindow(windowId);
                return;
            }
            if ("focus".equals(op)) {
                lc.focusWindow(windowId);
                return;
            }
            long nativeHandle = ((Number) body.getOrDefault("native_handle", 0L)).longValue();
            boolean floating = Json.asBoolean(body.get("floating"), false);
            LayoutWindowSpec spec = new LayoutWindowSpec(
                windowId,
                localNodeId,
                "mon-1",
                1,
                false,
                floating,
                false,
                nativeHandle,
                !tilerEnabled
            );
            lc.registerWindow(spec);
        } catch (Exception e) {
            logger.accept("Layout window event error: " + e.getMessage());
        }
    }

    private void handleLayoutHotkeyEvent(IpcFrame frame) {
        LayoutCoordinator lc = this.layoutCoordinator;
        if (lc == null || !isNativeReady() || !tilerEnabled) {
            return;
        }
        try {
            Map<String, Object> body = Json.parseObject(new String(frame.payload(), StandardCharsets.UTF_8));
            String action = Json.asString(body.get("action"), "");
            String arg = Json.asString(body.get("arg"), "");
            if (!action.isEmpty()) {
                lc.dispatchWithCrossDeviceEscape(action, arg);
            }
        } catch (Exception e) {
            logger.accept("Layout hotkey event error: " + e.getMessage());
        }
    }

    private void handleWindowDragEdgeEvent(IpcFrame frame) {
        try {
            Map<String, Object> body = Json.parseObject(new String(frame.payload(), StandardCharsets.UTF_8));
            String windowId = Json.asString(body.get("window_id"), "");
            String edge = Json.asString(body.get("edge"), "");
            if (!windowId.isEmpty() && !edge.isEmpty() && !peerEndpoints.isEmpty()) {
                teleportWindowToPeer(windowId, edge);
            }
        } catch (Exception e) {
            logger.accept("Window drag edge teleport error: " + e.getMessage());
        }
    }

    public Map<String, Object> handleProxyInput(Map<String, Object> params) {
        Map<String, Object> safeParams = params != null ? params : Map.of();
        String kind = Json.asString(safeParams.get("kind"), "").trim().toLowerCase(Locale.ROOT);
        int x = Json.asInt(safeParams.get("x"), 0);
        int y = Json.asInt(safeParams.get("y"), 0);
        int dx = Json.asInt(safeParams.get("dx"), 0);
        int dy = Json.asInt(safeParams.get("dy"), 0);
        int button = Json.asInt(safeParams.get("button"), 0);
        boolean pressed = Json.asBoolean(safeParams.get("pressed"), false);
        int keyCode = Json.asInt(safeParams.get("key_code"), 0);
        int wheelDelta = Json.asInt(safeParams.get("wheel_delta"), 0);
        int modifiers = Json.asInt(safeParams.get("modifiers"), 0);

        long tsUs = System.nanoTime() / 1000L;
        InputEvent event = switch (kind) {
            case "mouse_move", "mouse_move_abs", "move" ->
                new InputEvent(tsUs, InputEvent.Type.MOUSE_MOVE_ABS, x, y, dx, dy, 0, modifiers);
            case "mouse_move_rel" ->
                new InputEvent(tsUs, InputEvent.Type.MOUSE_MOVE_REL, x, y, dx, dy, 0, modifiers);
            case "mouse_button", "button" -> new InputEvent(
                tsUs,
                pressed ? InputEvent.Type.MOUSE_BUTTON_DOWN : InputEvent.Type.MOUSE_BUTTON_UP,
                x,
                y,
                0,
                0,
                button,
                modifiers
            );
            case "mouse_button_down" ->
                new InputEvent(tsUs, InputEvent.Type.MOUSE_BUTTON_DOWN, x, y, 0, 0, button, modifiers);
            case "mouse_button_up" ->
                new InputEvent(tsUs, InputEvent.Type.MOUSE_BUTTON_UP, x, y, 0, 0, button, modifiers);
            case "mouse_wheel", "mouse_scroll", "wheel", "scroll" -> new InputEvent(
                tsUs,
                InputEvent.Type.MOUSE_SCROLL,
                x,
                y,
                dx,
                wheelDelta != 0 ? wheelDelta : dy,
                0,
                modifiers
            );
            case "key", "keyboard" -> new InputEvent(
                tsUs,
                pressed ? InputEvent.Type.KEY_DOWN : InputEvent.Type.KEY_UP,
                0,
                0,
                0,
                0,
                keyCode,
                modifiers
            );
            case "key_down" -> new InputEvent(tsUs, InputEvent.Type.KEY_DOWN, 0, 0, 0, 0, keyCode, modifiers);
            case "key_up" -> new InputEvent(tsUs, InputEvent.Type.KEY_UP, 0, 0, 0, 0, keyCode, modifiers);
            default -> null;
        };

        boolean dispatched = false;
        NativeEngineSupervisor sup = this.supervisor;
        if (event != null && sup != null && isNativeReady()) {
            try {
                dispatched = sup.sendInputEvent(event, false);
            } catch (IOException e) {
                logger.accept("Proxy input dispatch error: " + e.getMessage());
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dispatched", dispatched);
        out.put("kind", kind);
        return out;
    }

    private void handleProxyInputEvent(IpcFrame frame) {
        try {
            Map<String, Object> body = Json.parseObject(new String(frame.payload(), StandardCharsets.UTF_8));
            String ownerNodeId = Json.asString(body.get("owner_node_id"), "");
            PeerEndpoint ep = peerEndpoints.get(ownerNodeId);
            if (ep != null && !localNodeId.equals(ownerNodeId)) {
                Protocol.rpcCall(
                    ep.ip(),
                    ep.rpcPort(),
                    keyRing,
                    "mesh_proxy_input",
                    body,
                    2.0,
                    HiveCrypto.localSenderId()
                );
            }
        } catch (Exception ignored) {
            // Best-effort proxy input back-channel
        }
    }

    private void handleProxyWindowClosedEvent(IpcFrame frame) {
        try {
            Map<String, Object> body = Json.parseObject(new String(frame.payload(), StandardCharsets.UTF_8));
            String windowId = Json.asString(body.get("window_id"), "");
            String ownerNodeId = Json.asString(body.get("owner_node_id"), localNodeId);
            if (!windowId.isEmpty()) {
                handleTeleportComplete(Map.of("window_id", windowId, "owner_node_id", ownerNodeId));
            }
        } catch (Exception e) {
            logger.accept("Proxy window close event error: " + e.getMessage());
        }
    }

    public boolean isTilerEnabled() {
        return tilerEnabled;
    }

    public Map<String, Object> setTilerEnabled(boolean enabled) throws IOException {
        this.tilerEnabled = enabled;
        String conf = null;
        if (enabled) {
            conf = getLayoutConfigText();
            if (conf.isBlank()) {
                conf = HiveConfLoader.defaultTemplate();
                if (configDir != null) {
                    SecureFiles.ensureOwnerOnlyDirectory(configDir);
                    SecureFiles.writeOwnerOnlyAtomic(configDir.resolve("hive.conf"), conf);
                }
            }
        }
        LayoutCoordinator lc = this.layoutCoordinator;
        if (lc != null) {
            lc.setDryRun(!enabled);
            if (enabled && isNativeReady() && conf != null && !conf.isBlank()) {
                lc.loadConfigText(conf);
            }
        }
        return Map.of("enabled", enabled);
    }

    public String getLayoutConfigText() throws IOException {
        if (configDir != null) {
            Path p = configDir.resolve("hive.conf");
            if (Files.exists(p)) {
                return Files.readString(p, StandardCharsets.UTF_8);
            }
        }
        LayoutCoordinator lc = this.layoutCoordinator;
        return lc != null ? lc.getLastConfigText() : "";
    }

    public Map<String, Object> loadLayoutConfig(String confText) throws IOException {
        LayoutCoordinator lc = this.layoutCoordinator;
        if (lc == null || !isNativeReady()) {
            throw new IllegalStateException("Native hive-engine is not running");
        }
        if (configDir != null) {
            SecureFiles.ensureOwnerOnlyDirectory(configDir);
            SecureFiles.writeOwnerOnlyAtomic(configDir.resolve("hive.conf"), confText);
        }
        return lc.loadConfigText(confText);
    }

    public Map<String, Object> dispatchLayout(String dispatcher, String arg) throws IOException {
        LayoutCoordinator lc = this.layoutCoordinator;
        if (lc == null || !isNativeReady()) {
            throw new IllegalStateException("Native hive-engine is not running");
        }
        return lc.dispatch(dispatcher, arg != null ? arg : "");
    }

    public Map<String, Object> syncLayoutMonitors() throws IOException {
        LayoutCoordinator lc = this.layoutCoordinator;
        if (lc == null || !isNativeReady()) {
            throw new IllegalStateException("Native hive-engine is not running");
        }
        java.util.List<Map<String, Object>> acks = lc.syncMonitorsFromSceneGraph();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("synced_monitors", acks.size());
        return out;
    }

    public Map<String, Object> getStatusSnapshot() {
        Map<String, Object> out = new LinkedHashMap<>();
        NativeEngineSupervisor sup = this.supervisor;
        out.put("native_engine_state", sup != null ? sup.getState().name() : "STOPPED");
        out.put("udp_input_port", DEFAULT_INPUT_UDP_PORT);
        out.put("pfs_sessions", peerSessions.size());
        out.put("input_router", inputRouter.getStateSnapshot());
        return out;
    }

    private String primaryDisplayId() {
        List<MonitorRect> locals = ensureLocalMonitors();
        return locals.isEmpty() ? "display-1" : selectPrimaryMonitor(locals).displayId();
    }

    private List<MonitorRect> ensureLocalMonitors() {
        List<MonitorRect> existing = new ArrayList<>();
        for (MonitorRect rect : sceneGraph.allMonitorsSnapshot()) {
            if (localNodeId.equals(rect.nodeId())) {
                existing.add(rect);
            }
        }
        if (!existing.isEmpty()) {
            return existing;
        }
        List<MonitorRect> discovered = MonitorDiscovery.discoverLocalMonitors(localNodeId, localNodeName);
        if (!discovered.isEmpty()) {
            sceneGraph.updateNodeMonitors(localNodeId, discovered);
        }
        return discovered;
    }

    private void syncSceneGraphMonitorsIfReady() {
        LayoutCoordinator lc = this.layoutCoordinator;
        if (lc != null && isNativeReady()) {
            try {
                lc.syncMonitorsFromSceneGraph();
            } catch (IOException e) {
                logger.accept("Layout monitor sync notice: " + e.getMessage());
            }
        }
    }

    private static ScreenEdge parseEdgeOrDefault(Object rawEdge, ScreenEdge fallback) {
        String s = Json.asString(rawEdge, "");
        if (s.isBlank()) {
            return fallback;
        }
        try {
            return ScreenEdge.fromWire(s);
        } catch (IllegalArgumentException ignored) {
            return fallback;
        }
    }

    private static List<Map<String, Object>> serializeMonitorsList(List<MonitorRect> monitors) {
        List<Map<String, Object>> out = new ArrayList<>(monitors.size());
        for (MonitorRect rect : monitors) {
            out.add(rect.toMap());
        }
        return out;
    }

    private static List<MonitorRect> parseMonitorsList(Object rawMonitors, String expectedNodeId) {
        if (!(rawMonitors instanceof List<?> list)) {
            return List.of();
        }
        List<MonitorRect> out = new ArrayList<>(list.size());
        for (Object item : list) {
            Map<String, Object> map = Json.asMap(item);
            if (map.isEmpty()) {
                continue;
            }
            MonitorRect parsed = MonitorRect.fromMap(map);
            out.add(new MonitorRect(
                expectedNodeId,
                parsed.displayId(),
                parsed.name(),
                parsed.xPx(),
                parsed.yPx(),
                parsed.widthPx(),
                parsed.heightPx(),
                parsed.originXMm(),
                parsed.originYMm(),
                parsed.physicalWidthMm(),
                parsed.physicalHeightMm(),
                parsed.dpiScale(),
                parsed.refreshHz(),
                parsed.primary(),
                parsed.virtualDisplay()
            ));
        }
        return out;
    }

    private static List<MonitorRect> placeRemoteMonitorsAdjacentToLocal(
        List<MonitorRect> localMonitors,
        List<MonitorRect> remoteMonitors,
        ScreenEdge edgeFromLocalToRemote
    ) {
        if (localMonitors.isEmpty() || remoteMonitors.isEmpty()) {
            return remoteMonitors;
        }
        MonitorRect localPrimary = selectPrimaryMonitor(localMonitors);
        MonitorRect remotePrimary = selectPrimaryMonitor(remoteMonitors);

        double targetOriginXMm;
        double targetOriginYMm;
        int targetXPx;
        int targetYPx;
        switch (edgeFromLocalToRemote) {
            case RIGHT -> {
                targetOriginXMm = localPrimary.originXMm() + localPrimary.physicalWidthMm();
                targetOriginYMm = localPrimary.originYMm();
                targetXPx = localPrimary.xPx() + localPrimary.widthPx();
                targetYPx = localPrimary.yPx();
            }
            case LEFT -> {
                targetOriginXMm = localPrimary.originXMm() - remotePrimary.physicalWidthMm();
                targetOriginYMm = localPrimary.originYMm();
                targetXPx = localPrimary.xPx() - remotePrimary.widthPx();
                targetYPx = localPrimary.yPx();
            }
            case DOWN -> {
                targetOriginXMm = localPrimary.originXMm();
                targetOriginYMm = localPrimary.originYMm() + localPrimary.physicalHeightMm();
                targetXPx = localPrimary.xPx();
                targetYPx = localPrimary.yPx() + localPrimary.heightPx();
            }
            case UP -> {
                targetOriginXMm = localPrimary.originXMm();
                targetOriginYMm = localPrimary.originYMm() - remotePrimary.physicalHeightMm();
                targetXPx = localPrimary.xPx();
                targetYPx = localPrimary.yPx() - remotePrimary.heightPx();
            }
            default -> {
                targetOriginXMm = localPrimary.originXMm() + localPrimary.physicalWidthMm();
                targetOriginYMm = localPrimary.originYMm();
                targetXPx = localPrimary.xPx() + localPrimary.widthPx();
                targetYPx = localPrimary.yPx();
            }
        }

        double dxMm = targetOriginXMm - remotePrimary.originXMm();
        double dyMm = targetOriginYMm - remotePrimary.originYMm();
        int dxPx = targetXPx - remotePrimary.xPx();
        int dyPx = targetYPx - remotePrimary.yPx();

        List<MonitorRect> placed = new ArrayList<>(remoteMonitors.size());
        for (MonitorRect r : remoteMonitors) {
            placed.add(new MonitorRect(
                r.nodeId(),
                r.displayId(),
                r.name(),
                r.xPx() + dxPx,
                r.yPx() + dyPx,
                r.widthPx(),
                r.heightPx(),
                r.originXMm() + dxMm,
                r.originYMm() + dyMm,
                r.physicalWidthMm(),
                r.physicalHeightMm(),
                r.dpiScale(),
                r.refreshHz(),
                r.primary(),
                r.virtualDisplay()
            ));
        }
        return placed;
    }

    private static MonitorRect selectPrimaryMonitor(List<MonitorRect> monitors) {
        for (MonitorRect rect : monitors) {
            if (rect.primary()) {
                return rect;
            }
        }
        return monitors.get(0);
    }

    @Override
    public void close() {
        synchronized (lifecycleLock) {
            started = false;
            this.layoutCoordinator = null;
            this.teleportCoordinator = null;
            NativeEngineSupervisor sup = this.supervisor;
            this.supervisor = null;
            if (sup != null) {
                sup.close();
            }
            peerSessions.clear();
        }
    }
}
